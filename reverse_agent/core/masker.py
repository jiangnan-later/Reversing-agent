from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


@dataclass(frozen=True)
class MaskedSecret:
    original: str
    masked: str
    sha256: str


class Masker:
    SENSITIVE_QUERY_KEYS = {"token", "password", "passwd", "session", "secret", "key", "api_key"}
    ASSIGNMENT_RE = re.compile(r"(?P<key>api_key|token|secret|password|passwd|session|key)\s*=\s*(?P<quote>['\"]?)(?P<value>[A-Za-z0-9_./+\-:]{8,})(?P=quote)", re.IGNORECASE)
    URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)

    def mask_secret(self, value: str) -> MaskedSecret:
        digest = hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()
        if len(value) <= 8:
            masked = "***"
        else:
            masked = f"{value[:4]}***{value[-4:]}"
        return MaskedSecret(original=value, masked=masked, sha256=digest)

    def mask_text(self, text: str) -> str:
        text = self.URL_RE.sub(lambda m: self._mask_url(m.group(0)), text)
        return self.ASSIGNMENT_RE.sub(lambda m: f"{m.group('key')}={m.group('quote')}{self.mask_secret(m.group('value')).masked}{m.group('quote')}", text)

    def _mask_url(self, url: str) -> str:
        try:
            parts = urlsplit(url)
            if not parts.query:
                return url
            masked_pairs = []
            for key, value in parse_qsl(parts.query, keep_blank_values=True):
                if key.lower() in self.SENSITIVE_QUERY_KEYS and value:
                    masked_pairs.append((key, self.mask_secret(value).masked))
                else:
                    masked_pairs.append((key, value))
            return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(masked_pairs, safe="*"), parts.fragment))
        except Exception:
            return url
