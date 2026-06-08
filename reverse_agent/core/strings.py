from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ExtractedString:
    value: str
    encoding: str
    offset: int


class StringExtractor:
    """Extract printable ASCII and UTF-16LE strings from bytes without executing content."""

    def __init__(self, min_length: int = 4, max_strings: int = 1000):
        self.min_length = min_length
        self.max_strings = max_strings

    def extract(self, data: bytes) -> list[ExtractedString]:
        results: list[ExtractedString] = []
        results.extend(self._extract_ascii(data))
        if len(results) < self.max_strings:
            results.extend(self._extract_utf16le(data, remaining=self.max_strings - len(results)))
        return results[: self.max_strings]

    def _extract_ascii(self, data: bytes) -> list[ExtractedString]:
        out: list[ExtractedString] = []
        start: int | None = None
        buf = bytearray()
        for idx, byte in enumerate(data):
            if 0x20 <= byte <= 0x7E:
                if start is None:
                    start = idx
                buf.append(byte)
            else:
                self._flush_ascii(out, start, buf)
                if len(out) >= self.max_strings:
                    return out
                start = None
                buf = bytearray()
        self._flush_ascii(out, start, buf)
        return out[: self.max_strings]

    def _flush_ascii(self, out: list[ExtractedString], start: int | None, buf: bytearray) -> None:
        if start is not None and len(buf) >= self.min_length:
            out.append(ExtractedString(buf.decode("ascii", errors="ignore"), "ascii", start))

    def _extract_utf16le(self, data: bytes, remaining: int) -> list[ExtractedString]:
        out: list[ExtractedString] = []
        i = 0
        while i + 1 < len(data) and len(out) < remaining:
            start = i
            chars = []
            while i + 1 < len(data) and 0x20 <= data[i] <= 0x7E and data[i + 1] == 0x00:
                chars.append(chr(data[i]))
                i += 2
            if len(chars) >= self.min_length:
                out.append(ExtractedString("".join(chars), "utf-16le", start))
            if i == start:
                i += 1
        return out
