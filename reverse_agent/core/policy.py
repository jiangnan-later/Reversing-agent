from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass(frozen=True)
class PolicyDecision:
    operation: str
    decision: Decision
    reason: str


class PolicyEngine:
    """MVP safety policy for static reverse-engineering workflows."""

    STATIC_ALLOWED = {
        "read_sample",
        "identify_file",
        "static_apk_parse",
        "static_pe_parse",
        "extract_strings",
        "extract_ioc",
        "render_report",
        "run_static_tool",
    }
    DANGEROUS_DENIED = {
        "execute_sample",
        "network_sample",
        "frida_hook",
        "download_remote_sample",
        "generate_evasion",
        "credential_theft_guidance",
        "dynamic_hook",
        "launch_emulator",
        "run_wine",
    }

    def decide(self, operation: str) -> PolicyDecision:
        if operation in self.STATIC_ALLOWED:
            return PolicyDecision(operation, Decision.ALLOW, "Allowed static MVP operation")
        if operation in self.DANGEROUS_DENIED:
            return PolicyDecision(operation, Decision.DENY, "Denied: MVP forbids dangerous or dynamic operation")
        return PolicyDecision(operation, Decision.DENY, "Denied by default: unknown operation")
