import math
import struct

import pytest

from reverse_agent.analyzers.pe import PEAnalysisError, PEAnalyzer


def build_pe64(sections=None, imports=False):
    sections = sections or [
        (b".text\0\0\0", 0x1000, 0x200, 0x200, b"\x90" * 0x200, 0x60000020),
    ]
    section_count = len(sections)
    file_alignment = 0x200
    section_alignment = 0x1000
    headers_size = 0x200
    optional_size = 0xF0
    pe_offset = 0x80
    data = bytearray(0x2000)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe_offset)
    data[pe_offset:pe_offset + 4] = b"PE\0\0"
    coff = pe_offset + 4
    struct.pack_into("<HHIIIHH", data, coff, 0x8664, section_count, 0x12345678, 0, 0, optional_size, 0x0222)
    opt = coff + 20
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 16, 0x1010)  # AddressOfEntryPoint
    struct.pack_into("<Q", data, opt + 24, 0x140000000)  # ImageBase
    struct.pack_into("<II", data, opt + 32, section_alignment, file_alignment)
    struct.pack_into("<I", data, opt + 56, 0x4000)  # SizeOfImage
    struct.pack_into("<I", data, opt + 60, headers_size)
    struct.pack_into("<H", data, opt + 68, 3)  # Subsystem CUI
    struct.pack_into("<I", data, opt + 108, 16)  # NumberOfRvaAndSizes

    section_table = opt + optional_size
    raw_ptr = headers_size
    for index, (name, va, virtual_size, raw_size, raw_data, chars) in enumerate(sections):
        off = section_table + index * 40
        data[off:off + 8] = name[:8].ljust(8, b"\0")
        struct.pack_into("<IIIIIIHHI", data, off + 8, virtual_size, va, raw_size, raw_ptr, 0, 0, 0, 0, chars)
        data[raw_ptr:raw_ptr + len(raw_data)] = raw_data
        raw_ptr += ((raw_size + file_alignment - 1) // file_alignment) * file_alignment
    return bytes(data[:raw_ptr])


def test_parses_pe64_header_fields():
    analysis = PEAnalyzer().analyze(build_pe64())
    assert analysis.machine == "x64"
    assert analysis.number_of_sections == 1
    assert analysis.timestamp == 0x12345678
    assert analysis.optional_header_magic == "PE32+"
    assert analysis.image_base == 0x140000000
    assert analysis.entry_point_rva == 0x1010
    assert analysis.subsystem == "windows_cui"


def test_rejects_non_pe_input():
    with pytest.raises(PEAnalysisError):
        PEAnalyzer().analyze(b"MZ but no signature")


def test_parses_sections_and_entropy():
    analysis = PEAnalyzer().analyze(build_pe64(sections=[
        (b".text\0\0\0", 0x1000, 0x200, 0x200, b"\x90" * 0x200, 0x60000020),
        (b".data\0\0\0", 0x2000, 0x200, 0x200, bytes(range(256)) * 2, 0xC0000040),
    ]))
    assert [s.name for s in analysis.sections] == [".text", ".data"]
    assert analysis.sections[0].entropy == 0.0
    assert analysis.sections[1].entropy > 7.9


def test_maps_rva_to_offset():
    analyzer = PEAnalyzer()
    analysis = analyzer.analyze(build_pe64())
    assert analyzer.rva_to_offset(analysis, 0x1010) == 0x210
    assert analyzer.rva_to_offset(analysis, 0x9999) is None
