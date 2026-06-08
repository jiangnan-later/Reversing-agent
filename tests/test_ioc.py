from reverse_agent.core.ioc import IOCExtractor


def test_extracts_common_iocs_and_masks_url_secrets():
    text = """
    Contact admin@example.com or visit https://api.example.com/login?token=abcdef1234567890&user=bob
    Callback 192.168.1.10 and C:\\Users\\bob\\AppData\\evil.exe
    Registry HKCU\\Software\\Demo and domain cdn.example.org
    """

    indicators = IOCExtractor().extract(text)
    by_type = {}
    for ioc in indicators:
        by_type.setdefault(ioc.type, set()).add(ioc.value)

    assert "https://api.example.com/login?token=abcd***7890&user=bob" in by_type["url"]
    assert "abcdef1234567890" not in "\n".join(i.value for i in indicators)
    assert "admin@example.com" in by_type["email"]
    assert "192.168.1.10" in by_type["ipv4"]
    assert "cdn.example.org" in by_type["domain"]
    assert "C:\\Users\\bob\\AppData\\evil.exe" in by_type["windows_path"]
    assert "HKCU\\Software\\Demo" in by_type["registry_path"]


def test_deduplicates_indicators():
    indicators = IOCExtractor().extract("http://example.com http://example.com")
    urls = [i.value for i in indicators if i.type == "url"]
    assert urls == ["http://example.com"]


def test_filters_archive_filename_domain_false_positives():
    text = "AndroidManifest.xmlPK classes.dexdex readme.txthelloPK classes.dexPK"
    indicators = IOCExtractor().extract(text)
    domains = [i.value for i in indicators if i.type == "domain"]
    assert "androidmanifest.xml" not in domains
    assert "classes.dexdex" not in domains
    assert "readme.txthellopk" not in domains
    assert "classes.dexpk" not in domains
