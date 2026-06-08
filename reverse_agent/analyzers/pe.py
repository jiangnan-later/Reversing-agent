from __future__ import annotations

import math
import struct
from dataclasses import dataclass


class PEAnalysisError(ValueError):
    pass


@dataclass(frozen=True)
class PESection:
    name: str
    virtual_address: int
    virtual_size: int
    raw_data_ptr: int
    raw_data_size: int
    characteristics: int
    entropy: float


@dataclass(frozen=True)
class PEImport:
    dll: str
    functions: list[str]


@dataclass(frozen=True)
class PEAnalysis:
    machine: str
    number_of_sections: int
    timestamp: int
    characteristics: int
    optional_header_magic: str
    image_base: int
    entry_point_rva: int
    subsystem: str
    sections: list[PESection]
    imports: list[PEImport]
    warnings: list[str]


class PEAnalyzer:
    MACHINE = {0x014C: "x86", 0x8664: "x64", 0xAA64: "arm64"}
    SUBSYSTEM = {2: "windows_gui", 3: "windows_cui", 9: "windows_ce_gui", 10: "efi_application"}

    def analyze(self, data: bytes) -> PEAnalysis:
        if len(data) < 0x40 or data[:2] != b"MZ":
            raise PEAnalysisError("missing DOS MZ header")
        pe_offset = self._u32(data, 0x3C)
        if pe_offset is None or pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
            raise PEAnalysisError("missing PE signature")

        coff = pe_offset + 4
        machine_raw, section_count, timestamp, _sym_ptr, _sym_count, optional_size, characteristics = struct.unpack_from("<HHIIIHH", data, coff)
        opt = coff + 20
        if opt + optional_size > len(data):
            raise PEAnalysisError("optional header exceeds file size")
        magic = self._u16(data, opt)
        if magic == 0x20B:
            optional_magic = "PE32+"
            thunk_size = 8
            entry_point = self._u32(data, opt + 16) or 0
            image_base = self._u64(data, opt + 24) or 0
            subsystem = self._u16(data, opt + 68) or 0
            data_directory_base = opt + 112
        elif magic == 0x10B:
            optional_magic = "PE32"
            thunk_size = 4
            entry_point = self._u32(data, opt + 16) or 0
            image_base = self._u32(data, opt + 28) or 0
            subsystem = self._u16(data, opt + 68) or 0
            data_directory_base = opt + 96
        else:
            raise PEAnalysisError("unsupported optional header magic")

        section_table = opt + optional_size
        sections = self._parse_sections(data, section_table, section_count)
        warnings: list[str] = []
        analysis = PEAnalysis(
            machine=self.MACHINE.get(machine_raw, "unknown"),
            number_of_sections=section_count,
            timestamp=timestamp,
            characteristics=characteristics,
            optional_header_magic=optional_magic,
            image_base=image_base,
            entry_point_rva=entry_point,
            subsystem=self.SUBSYSTEM.get(subsystem, "unknown"),
            sections=sections,
            imports=[],
            warnings=warnings,
        )
        import_rva = self._u32(data, data_directory_base + 8) or 0
        if import_rva:
            imports = self._parse_imports(data, analysis, import_rva, thunk_size, warnings)
            analysis = PEAnalysis(
                machine=analysis.machine,
                number_of_sections=analysis.number_of_sections,
                timestamp=analysis.timestamp,
                characteristics=analysis.characteristics,
                optional_header_magic=analysis.optional_header_magic,
                image_base=analysis.image_base,
                entry_point_rva=analysis.entry_point_rva,
                subsystem=analysis.subsystem,
                sections=analysis.sections,
                imports=imports,
                warnings=warnings,
            )
        return analysis

    def rva_to_offset(self, analysis: PEAnalysis, rva: int) -> int | None:
        for section in analysis.sections:
            span = max(section.virtual_size, section.raw_data_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                return section.raw_data_ptr + (rva - section.virtual_address)
        return None

    def _parse_imports(self, data: bytes, analysis: PEAnalysis, import_rva: int, thunk_size: int, warnings: list[str]) -> list[PEImport]:
        imports: list[PEImport] = []
        descriptor_offset = self.rva_to_offset(analysis, import_rva)
        if descriptor_offset is None:
            warnings.append("import directory rva is not mapped")
            return imports
        for descriptor_index in range(256):
            off = descriptor_offset + descriptor_index * 20
            if off + 20 > len(data):
                warnings.append("import descriptor exceeds file size")
                break
            original_first_thunk, _time_date, _forwarder, name_rva, first_thunk = struct.unpack_from("<IIIII", data, off)
            if not any((original_first_thunk, name_rva, first_thunk)):
                break
            dll_offset = self.rva_to_offset(analysis, name_rva)
            if dll_offset is None:
                warnings.append("import dll name rva is not mapped")
                continue
            dll = self._read_c_string(data, dll_offset)
            thunk_rva = original_first_thunk or first_thunk
            functions = self._parse_thunks(data, analysis, thunk_rva, thunk_size, warnings)
            imports.append(PEImport(dll=dll, functions=functions))
        return imports

    def _parse_thunks(self, data: bytes, analysis: PEAnalysis, thunk_rva: int, thunk_size: int, warnings: list[str]) -> list[str]:
        functions: list[str] = []
        thunk_offset = self.rva_to_offset(analysis, thunk_rva)
        if thunk_offset is None:
            warnings.append("import thunk rva is not mapped")
            return functions
        ordinal_flag = 0x8000000000000000 if thunk_size == 8 else 0x80000000
        unpack = "<Q" if thunk_size == 8 else "<I"
        for index in range(4096):
            off = thunk_offset + index * thunk_size
            if off + thunk_size > len(data):
                warnings.append("import thunk exceeds file size")
                break
            value = struct.unpack_from(unpack, data, off)[0]
            if value == 0:
                break
            if value & ordinal_flag:
                functions.append(f"#ordinal:{value & 0xFFFF}")
                continue
            hint_name_offset = self.rva_to_offset(analysis, value)
            if hint_name_offset is None or hint_name_offset + 2 > len(data):
                warnings.append("import hint/name rva is not mapped")
                continue
            functions.append(self._read_c_string(data, hint_name_offset + 2))
        return functions

    def _read_c_string(self, data: bytes, offset: int, max_length: int = 512) -> str:
        if offset >= len(data):
            return ""
        end = offset
        limit = min(len(data), offset + max_length)
        while end < limit and data[end] != 0:
            end += 1
        return data[offset:end].decode("ascii", errors="replace")

    def _parse_sections(self, data: bytes, offset: int, count: int) -> list[PESection]:
        sections: list[PESection] = []
        for index in range(count):
            off = offset + index * 40
            if off + 40 > len(data):
                break
            raw_name = data[off:off + 8].split(b"\0", 1)[0]
            name = raw_name.decode("ascii", errors="replace")
            virtual_size, virtual_address, raw_size, raw_ptr, _reloc, _line, _reloc_n, _line_n, chars = struct.unpack_from("<IIIIIIHHI", data, off + 8)
            raw = data[raw_ptr:raw_ptr + raw_size] if raw_ptr < len(data) else b""
            sections.append(PESection(
                name=name,
                virtual_address=virtual_address,
                virtual_size=virtual_size,
                raw_data_ptr=raw_ptr,
                raw_data_size=raw_size,
                characteristics=chars,
                entropy=self._entropy(raw),
            ))
        return sections

    def _entropy(self, raw: bytes) -> float:
        if not raw:
            return 0.0
        counts = [0] * 256
        for b in raw:
            counts[b] += 1
        entropy = 0.0
        total = len(raw)
        for count in counts:
            if count:
                p = count / total
                entropy -= p * math.log2(p)
        return round(entropy, 4)

    def _u16(self, data: bytes, offset: int) -> int | None:
        if offset + 2 > len(data):
            return None
        return struct.unpack_from("<H", data, offset)[0]

    def _u32(self, data: bytes, offset: int) -> int | None:
        if offset + 4 > len(data):
            return None
        return struct.unpack_from("<I", data, offset)[0]

    def _u64(self, data: bytes, offset: int) -> int | None:
        if offset + 8 > len(data):
            return None
        return struct.unpack_from("<Q", data, offset)[0]
