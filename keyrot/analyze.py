"""Policy checks that turn raw key facts into findings and rotation steps."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple

from keyrot.discovery import scan_paths
from keyrot.model import (
    PRIORITY_HIGH,
    PRIORITY_LOW,
    PRIORITY_MEDIUM,
    PRIORITY_ORDER,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    Finding,
    Inventory,
    Step,
)
from keyrot.timeutil import days_between, format_timestamp

_FROM_RE = re.compile(r"""(?:^|,)\s*from\s*=\s*(?:"([^"]*)"|([^,]*))""", re.IGNORECASE)
_PERMITOPEN_RE = re.compile(r"""(?:^|,)\s*permitopen\s*=\s*(?:"([^"]*)"|([^,]*))""", re.IGNORECASE)

_PRIORITIES = {
    "cert-expired": PRIORITY_HIGH,
    "cert-expiring": PRIORITY_MEDIUM,
    "cert-not-yet-valid": PRIORITY_HIGH,
    "cert-weak-key": PRIORITY_MEDIUM,
    "cert-weak-signature": PRIORITY_MEDIUM,
    "authorized-key-weak": PRIORITY_HIGH,
    "authorized-key-reused": PRIORITY_MEDIUM,
    "authorized-key-dangerous-options": PRIORITY_LOW,
    "private-key-weak": PRIORITY_HIGH,
    "private-key-permissions": PRIORITY_HIGH,
    "private-key-exposed": PRIORITY_HIGH,
    "private-key-unencrypted": PRIORITY_LOW,
    "parse-error": PRIORITY_HIGH,
}

_ACTIONS = {
    "cert-expired": "replace the expired certificate and redeploy it now",
    "cert-expiring": "renew and deploy the certificate before it expires",
    "cert-not-yet-valid": "fix the certificate validity window before deploying it",
    "cert-weak-key": "reissue the certificate with an RSA key of 2048+ bits or an EC key of 256+ bits",
    "cert-weak-signature": "reissue the certificate with a SHA-256 (or stronger) signature",
    "authorized-key-weak": "remove the weak key from authorized_keys and issue a stronger key",
    "authorized-key-reused": "replace the shared key with a distinct key per host or role",
    "authorized-key-dangerous-options": "tighten the authorized_keys options by removing wildcard grants",
    "private-key-weak": "generate a stronger private key, deploy its public half and retire the old key",
    "private-key-permissions": "restrict the private key file to mode 0600",
    "private-key-exposed": "move the private key into a dedicated mode 0600 file outside shared bundles",
    "private-key-unencrypted": "encrypt the private key at rest or keep it in an agent or secret store",
    "parse-error": "repair or remove the unreadable key material",
}


def describe_key(algorithm: str, bits: Optional[int], curve: str) -> str:
    if algorithm == "EC":
        label = curve or "unknown curve"
        return "EC {} ({} bits)".format(label, bits) if bits else "EC {}".format(label)
    if bits is None:
        return algorithm
    return "{} {} bits".format(algorithm, bits)


def dangerous_options(options: str) -> List[str]:
    """Return reasons why an authorized_keys options string is too permissive."""

    if not options:
        return []
    reasons: List[str] = []
    for match in _FROM_RE.finditer(options):
        value = match.group(1) if match.group(1) is not None else match.group(2)
        if value.strip() == "*":
            reasons.append('from="*" matches every address')
    for match in _PERMITOPEN_RE.finditer(options):
        value = match.group(1) if match.group(1) is not None else match.group(2)
        if value.strip() in ("*", "*:*"):
            reasons.append('permitopen="{}" allows any forwarding target'.format(value.strip()))
    return reasons


def _finding_sort_key(item: Finding) -> Tuple[str, int, str, str]:
    return (item.path, item.line or 0, item.code, item.message)


def _evaluate_certificates(inventory: Inventory) -> List[Finding]:
    findings: List[Finding] = []
    for cert in inventory.certificates:
        now = inventory.now
        if cert.not_after < now:
            findings.append(
                Finding(
                    SEVERITY_ERROR,
                    "cert-expired",
                    cert.path,
                    cert.line,
                    "certificate expired on {}".format(format_timestamp(cert.not_after)),
                )
            )
        else:
            days = days_between(now, cert.not_after)
            if days <= inventory.warn_days:
                unit = "day" if days == 1 else "days"
                findings.append(
                    Finding(
                        SEVERITY_WARNING,
                        "cert-expiring",
                        cert.path,
                        cert.line,
                        "certificate expires in {} {} on {}".format(
                            days, unit, format_timestamp(cert.not_after)
                        ),
                    )
                )
        if cert.not_before > now:
            findings.append(
                Finding(
                    SEVERITY_ERROR,
                    "cert-not-yet-valid",
                    cert.path,
                    cert.line,
                    "certificate is not valid before {}".format(format_timestamp(cert.not_before)),
                )
            )
        if cert.weak_key:
            findings.append(
                Finding(
                    SEVERITY_ERROR,
                    "cert-weak-key",
                    cert.path,
                    cert.line,
                    "certificate public key is weak ({})".format(
                        describe_key(cert.key_algorithm, cert.key_bits, cert.curve)
                    ),
                )
            )
        if cert.weak_signature:
            findings.append(
                Finding(
                    SEVERITY_ERROR,
                    "cert-weak-signature",
                    cert.path,
                    cert.line,
                    "certificate uses weak signature algorithm {}".format(cert.signature_algorithm),
                )
            )
    return findings


def _evaluate_authorized_keys(inventory: Inventory) -> List[Finding]:
    findings: List[Finding] = []
    by_fingerprint: Dict[str, List[Tuple[str, int]]] = {}
    for key in inventory.authorized_keys:
        if key.weak:
            findings.append(
                Finding(
                    SEVERITY_ERROR,
                    "authorized-key-weak",
                    key.path,
                    key.line,
                    "authorized key {} is weak ({})".format(
                        key.key_type, describe_key(key.key_algorithm, key.bits, "")
                    ),
                )
            )
        reasons = dangerous_options(key.options)
        if reasons:
            findings.append(
                Finding(
                    SEVERITY_WARNING,
                    "authorized-key-dangerous-options",
                    key.path,
                    key.line,
                    "; ".join(reasons),
                )
            )
        by_fingerprint.setdefault(key.fingerprint, []).append((key.path, key.line))
    for fingerprint in sorted(by_fingerprint):
        occurrences = by_fingerprint[fingerprint]
        files = sorted({path for path, _ in occurrences})
        if len(files) < 2:
            continue
        first_path, first_line = min(occurrences)
        findings.append(
            Finding(
                SEVERITY_WARNING,
                "authorized-key-reused",
                first_path,
                first_line,
                "key {} is accepted in {} authorized_keys files: {}".format(
                    fingerprint, len(files), ", ".join(files)
                ),
            )
        )
    return findings


def _evaluate_private_keys(inventory: Inventory) -> List[Finding]:
    findings: List[Finding] = []
    seen_permissions: Set[str] = set()
    seen_exposed: Set[Tuple[str, int]] = set()
    seen_unencrypted: Set[Tuple[str, int]] = set()
    for key in inventory.private_keys:
        if key.weak:
            findings.append(
                Finding(
                    SEVERITY_ERROR,
                    "private-key-weak",
                    key.path,
                    key.line,
                    "private key is weak ({})".format(
                        describe_key(key.key_algorithm, key.key_bits, key.curve)
                    ),
                )
            )
        try:
            mode_value = int(key.mode, 8)
        except ValueError:
            mode_value = 0
        if mode_value & 0o077 and key.path not in seen_permissions:
            seen_permissions.add(key.path)
            findings.append(
                Finding(
                    SEVERITY_ERROR,
                    "private-key-permissions",
                    key.path,
                    key.line,
                    "private key file mode {} grants group or other access; use 0600".format(
                        key.mode
                    ),
                )
            )
        if key.exposed and (key.path, key.line) not in seen_exposed:
            seen_exposed.add((key.path, key.line))
            findings.append(
                Finding(
                    SEVERITY_ERROR,
                    "private-key-exposed",
                    key.path,
                    key.line,
                    "private key is stored in a shared file; keep it in a dedicated 0600 file",
                )
            )
        if not key.encrypted and (key.path, key.line) not in seen_unencrypted:
            seen_unencrypted.add((key.path, key.line))
            findings.append(
                Finding(
                    SEVERITY_WARNING,
                    "private-key-unencrypted",
                    key.path,
                    key.line,
                    "private key is not encrypted",
                )
            )
    return findings


def evaluate(inventory: Inventory) -> Inventory:
    """Add policy findings to a scanned inventory and sort them."""

    inventory.findings.extend(_evaluate_certificates(inventory))
    inventory.findings.extend(_evaluate_authorized_keys(inventory))
    inventory.findings.extend(_evaluate_private_keys(inventory))
    inventory.findings.sort(key=_finding_sort_key)
    return inventory


def build_plan(inventory: Inventory) -> List[Step]:
    """Turn each finding into a prioritized rotation step."""

    steps: List[Step] = []
    for finding in inventory.findings:
        priority = _PRIORITIES.get(finding.code, PRIORITY_LOW)
        action = _ACTIONS.get(finding.code, "investigate and resolve the finding")
        steps.append(
            Step(
                priority=priority,
                code=finding.code,
                path=finding.path,
                line=finding.line,
                action=action,
            )
        )
    steps.sort(
        key=lambda step: (PRIORITY_ORDER[step.priority], step.path, step.line or 0, step.code)
    )
    return steps


def analyze(paths: List[str], now: datetime, warn_days: int = 30) -> Inventory:
    return evaluate(scan_paths(list(paths), now, warn_days))
