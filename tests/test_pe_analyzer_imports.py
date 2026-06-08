import struct

from reverse_agent.analyzers.pe import PEAnalyzer
from tests.test_pe_analyzer import build_pe64


def build_pe64_with_import():
    data = bytearray(build_pe64(sections=[
        (b".text\0\0\0", 0x1000, 0x200, 0x200, b"\x90" * 0x200, 0x60000020),
        (b".idata\0\0", 0x2000, 0x400, 0x400, b"\0" * 0x400, 0x40000040),
    ]))
    # Data directory import RVA/size in PE32+ optional header: opt + 112 + index*8.
    opt = 0x80 + 4 + 20
    struct.pack_into("<II", data, opt + 112 + 8, 0x2000, 0x28)
    idata_raw = 0x400
    descriptor = idata_raw
    thunk_rva = 0x2050
    dll_name_rva = 0x2080
    hint_name_rva = 0x2090
    struct.pack_into("<IIIII", data, descriptor, thunk_rva, 0, 0, dll_name_rva, thunk_rva)
    struct.pack_into("<IIIII", data, descriptor + 20, 0, 0, 0, 0, 0)
    thunk_off = idata_raw + (thunk_rva - 0x2000)
    struct.pack_into("<Q", data, thunk_off, hint_name_rva)
    struct.pack_into("<Q", data, thunk_off + 8, 0)
    dll_off = idata_raw + (dll_name_rva - 0x2000)
    data[dll_off:dll_off + len(b"KERNEL32.dll\0")] = b"KERNEL32.dll\0"
    hint_off = idata_raw + (hint_name_rva - 0x2000)
    struct.pack_into("<H", data, hint_off, 0)
    data[hint_off + 2:hint_off + 2 + len(b"CreateFileA\0")] = b"CreateFileA\0"
    return bytes(data)


def test_parses_basic_import_directory():
    analysis = PEAnalyzer().analyze(build_pe64_with_import())
    assert len(analysis.imports) == 1
    assert analysis.imports[0].dll == "KERNEL32.dll"
    assert analysis.imports[0].functions == ["CreateFileA"]
