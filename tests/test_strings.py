from reverse_agent.core.strings import StringExtractor


def test_extracts_ascii_strings_with_offsets():
    data = b"\x00abc\x00hello-world\x00http://example.com/a?token=abcdef1234567890\x00"
    strings = StringExtractor(min_length=4).extract(data)
    values = [s.value for s in strings]
    assert "hello-world" in values
    assert "http://example.com/a?token=abcdef1234567890" in values
    assert "abc" not in values
    assert any(s.encoding == "ascii" and s.offset >= 0 for s in strings)


def test_extracts_utf16le_strings():
    data = b"\x00" + "WideText".encode("utf-16le") + b"\x00\x00"
    strings = StringExtractor(min_length=4).extract(data)
    assert any(s.value == "WideText" and s.encoding == "utf-16le" for s in strings)


def test_limits_number_of_strings():
    data = b"one1\x00two2\x00three3\x00"
    strings = StringExtractor(min_length=4, max_strings=2).extract(data)
    assert len(strings) == 2
