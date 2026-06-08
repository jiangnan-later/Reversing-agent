import struct
import zipfile

import pytest

from reverse_agent.core.identification import FileIdentifier, FileIdentificationError, FileKind


def write_minimal_pe(path, machine=0x8664):
    data = bytearray(256)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, machine)
    path.write_bytes(data)


def test_identifies_minimal_x64_pe(tmp_path):
    sample = tmp_path / "sample.exe"
    write_minimal_pe(sample)

    identity = FileIdentifier().identify(sample)

    assert identity.kind == FileKind.PE
    assert identity.architecture == "x64"
    assert identity.size == 256
    assert len(identity.sha256) == 64
    assert len(identity.sha1) == 40
    assert len(identity.md5) == 32


def test_mz_without_pe_signature_is_unknown(tmp_path):
    sample = tmp_path / "fake.exe"
    sample.write_bytes(b"MZ" + b"\0" * 100)

    identity = FileIdentifier().identify(sample)

    assert identity.kind == FileKind.UNKNOWN


def test_identifies_apk_like_zip_with_manifest(tmp_path):
    sample = tmp_path / "app.apk"
    with zipfile.ZipFile(sample, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
        zf.writestr("classes.dex", b"dex\n035\0")

    identity = FileIdentifier().identify(sample)

    assert identity.kind == FileKind.APK
    assert identity.mime_hint == "application/vnd.android.package-archive"


def test_plain_zip_is_zip_not_apk(tmp_path):
    sample = tmp_path / "archive.zip"
    with zipfile.ZipFile(sample, "w") as zf:
        zf.writestr("readme.txt", "hello")

    identity = FileIdentifier().identify(sample)

    assert identity.kind == FileKind.ZIP


def test_plain_text_is_unknown(tmp_path):
    sample = tmp_path / "note.txt"
    sample.write_text("hello", encoding="utf-8")

    identity = FileIdentifier().identify(sample)

    assert identity.kind == FileKind.UNKNOWN


def test_missing_file_raises_clear_error(tmp_path):
    with pytest.raises(FileIdentificationError):
        FileIdentifier().identify(tmp_path / "missing.bin")


def test_directory_input_raises_clear_error(tmp_path):
    with pytest.raises(FileIdentificationError):
        FileIdentifier().identify(tmp_path)
