"""Data model shared by the parsers, scanner, policy checks, renderers and CLI."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"

PRIORITY_HIGH = "high"
PRIORITY_MEDIUM = "medium"
PRIORITY_LOW = "low"

PRIORITY_ORDER = {PRIORITY_HIGH: 0, PRIORITY_MEDIUM: 1, PRIORITY_LOW: 2}


@dataclass(frozen=True)
class Finding:
    """One stable finding attached to a scanned path (and optional line)."""

    severity: str
    code: str
    path: str
    line: Optional[int]
    message: str


@dataclass(frozen=True)
class Certificate:
    """Facts extracted from one X.509 certificate."""

    path: str
    line: int
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    serial: str
    key_algorithm: str
    key_bits: Optional[int]
    curve: str
    signature_algorithm: str
    weak_key: bool
    weak_signature: bool
    sans: Tuple[str, ...]
    fingerprint: str


@dataclass(frozen=True)
class AuthorizedKey:
    """One accepted public key line from an OpenSSH authorized_keys file."""

    path: str
    line: int
    key_type: str
    key_algorithm: str
    bits: Optional[int]
    fingerprint: str
    comment: str
    options: str
    weak: bool


@dataclass(frozen=True)
class PrivateKey:
    """One PEM private key found in the scanned tree."""

    path: str
    line: int
    pem_type: str
    key_algorithm: str
    key_bits: Optional[int]
    curve: str
    encrypted: bool
    weak: bool
    mode: str
    exposed: bool
    fingerprint: str


@dataclass
class Inventory:
    """Everything scanned from the given paths plus derived findings."""

    paths: List[str]
    now: datetime
    warn_days: int
    certificates: List[Certificate] = field(default_factory=list)
    authorized_keys: List[AuthorizedKey] = field(default_factory=list)
    private_keys: List[PrivateKey] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    @property
    def errors(self) -> int:
        return sum(1 for item in self.findings if item.severity == SEVERITY_ERROR)

    @property
    def warnings(self) -> int:
        return sum(1 for item in self.findings if item.severity == SEVERITY_WARNING)

    @property
    def ok(self) -> bool:
        return not self.findings

    def counts(self) -> Dict[str, int]:
        return {
            "certificates": len(self.certificates),
            "authorized_keys": len(self.authorized_keys),
            "private_keys": len(self.private_keys),
        }


@dataclass(frozen=True)
class Step:
    """One rotation-plan action derived from a finding."""

    priority: str
    code: str
    path: str
    line: Optional[int]
    action: str


@dataclass(frozen=True)
class Options:
    """Command options shared by the subcommands."""

    now: datetime
    warn_days: int = 30
    json: bool = False
