from __future__ import annotations

import re
from dataclasses import dataclass

from .masker import Masker


@dataclass(frozen=True)
class Indicator:
    type: str
    value: str
    source: str


class IOCExtractor:
    """Extract defensive IOC-style indicators from text.

    These are evidence leads, not vulnerability conclusions.
    """

    URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
    EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
    IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b")
    WINDOWS_PATH_RE = re.compile(r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]*")
    REGISTRY_RE = re.compile(r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG)\\[^\s'\"<>]+", re.IGNORECASE)
    COMMON_TLDS = {
        "com", "org", "net", "io", "cn", "co", "dev", "app", "edu", "gov", "mil",
        "info", "biz", "me", "ru", "uk", "de", "jp", "kr", "xyz", "top", "site"
    }

    def __init__(self, masker: Masker | None = None):
        self.masker = masker or Masker()

    def extract(self, text: str, source: str = "strings") -> list[Indicator]:
        indicators: list[Indicator] = []
        seen: set[tuple[str, str]] = set()

        def add(kind: str, value: str) -> None:
            value = self.masker.mask_text(value)
            key = (kind, value)
            if key not in seen:
                seen.add(key)
                indicators.append(Indicator(kind, value, source))

        for m in self.URL_RE.finditer(text):
            add("url", m.group(0).rstrip(".,);]"))
        for m in self.EMAIL_RE.finditer(text):
            add("email", m.group(0))
        for m in self.IPV4_RE.finditer(text):
            ip = m.group(0)
            if self._valid_ipv4(ip):
                add("ipv4", ip)
        for m in self.WINDOWS_PATH_RE.finditer(text):
            value = m.group(0).rstrip(".,);]")
            if "\\" in value:
                add("windows_path", value)
        for m in self.REGISTRY_RE.finditer(text):
            add("registry_path", m.group(0).rstrip(".,);]"))
        for m in self.DOMAIN_RE.finditer(text):
            domain = m.group(0).lower().rstrip(".,);]")
            if self._valid_domain(domain):
                add("domain", domain)
        return indicators

    def _valid_ipv4(self, value: str) -> bool:
        parts = value.split(".")
        return len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)

    def _valid_domain(self, domain: str) -> bool:
        if "@" in domain:
            return False
        labels = domain.split(".")
        if len(labels) < 2:
            return False
        tld = labels[-1]
        if tld not in self.COMMON_TLDS:
            return False
        suspicious_suffixes = ("pk", "dex", "xml", "txt", "apk", "exe", "dll")
        if any(label.endswith(suspicious_suffixes) for label in labels):
            return False
        return True
