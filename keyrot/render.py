"""Render inventories, findings, rotation plans and stats as text or JSON data."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from keyrot import __version__
from keyrot.analyze import build_plan, describe_key
from keyrot.model import (
    PRIORITY_HIGH,
    PRIORITY_LOW,
    PRIORITY_MEDIUM,
    Finding,
    Inventory,
    Step,
)
from keyrot.timeutil import format_timestamp


def plural(count: int, singular: str, plural_form: Optional[str] = None) -> str:
    if count == 1:
        return "{} {}".format(count, singular)
    return "{} {}".format(count, plural_form or singular + "s")


def _location(path: str, line: Optional[int]) -> str:
    if line is None:
        return path
    return "{}:{}".format(path, line)


def _certificate_line(cert: Any) -> str:
    parts = [
        "subject={}".format(cert.subject),
        "issuer={}".format(cert.issuer),
        "key={}".format(describe_key(cert.key_algorithm, cert.key_bits, cert.curve)),
        "sig={}".format(cert.signature_algorithm),
        "not_before={}".format(format_timestamp(cert.not_before)),
        "not_after={}".format(format_timestamp(cert.not_after)),
    ]
    if cert.sans:
        parts.append("sans={}".format(",".join(cert.sans)))
    parts.append("fingerprint={}".format(cert.fingerprint))
    return "{} {}".format(_location(cert.path, cert.line), " ".join(parts))


def _authorized_line(key: Any) -> str:
    parts = [
        "type={}".format(key.key_type),
        "bits={}".format(key.bits if key.bits is not None else "?"),
        "fingerprint={}".format(key.fingerprint),
    ]
    if key.comment:
        parts.append("comment={}".format(key.comment))
    if key.options:
        parts.append("options={}".format(key.options))
    return "{} {}".format(_location(key.path, key.line), " ".join(parts))


def _private_line(key: Any) -> str:
    parts = [
        "type={}".format(key.pem_type),
        "algorithm={}".format(describe_key(key.key_algorithm, key.key_bits, key.curve)),
        "encrypted={}".format("yes" if key.encrypted else "no"),
        "mode={}".format(key.mode),
        "fingerprint={}".format(key.fingerprint),
    ]
    return "{} {}".format(_location(key.path, key.line), " ".join(parts))


def render_inventory(inventory: Inventory) -> str:
    counts = inventory.counts()
    lines = [
        "Key inventory at {} (warn {} before expiry)".format(
            format_timestamp(inventory.now), plural(inventory.warn_days, "day")
        ),
        "Paths: {}".format(", ".join(inventory.paths)),
        "",
        "Certificates: {}".format(counts["certificates"]),
    ]
    if inventory.certificates:
        lines += ["- " + _certificate_line(cert) for cert in inventory.certificates]
    else:
        lines.append("(none)")
    lines += ["", "Authorized keys: {}".format(counts["authorized_keys"])]
    if inventory.authorized_keys:
        lines += ["- " + _authorized_line(key) for key in inventory.authorized_keys]
    else:
        lines.append("(none)")
    lines += ["", "Private keys: {}".format(counts["private_keys"])]
    if inventory.private_keys:
        lines += ["- " + _private_line(key) for key in inventory.private_keys]
    else:
        lines.append("(none)")
    return "\n".join(lines) + "\n"


def render_check(inventory: Inventory) -> str:
    if not inventory.findings:
        counts = inventory.counts()
        return "no findings ({}, {}, {})\n".format(
            plural(counts["certificates"], "certificate"),
            plural(counts["authorized_keys"], "authorized key"),
            plural(counts["private_keys"], "private key"),
        )
    lines = []
    for finding in inventory.findings:
        lines.append(
            "{} {} {}: {}".format(
                finding.severity,
                finding.code,
                _location(finding.path, finding.line),
                finding.message,
            )
        )
    return "\n".join(lines) + "\n"


def render_plan(inventory: Inventory) -> str:
    steps = build_plan(inventory)
    counts = inventory.counts()
    lines = [
        "Rotation plan at {} (warn {} before expiry)".format(
            format_timestamp(inventory.now), plural(inventory.warn_days, "day")
        ),
    ]
    if not steps:
        lines.append(
            "No rotation steps needed ({}, {}, {}).".format(
                plural(counts["certificates"], "certificate"),
                plural(counts["authorized_keys"], "authorized key"),
                plural(counts["private_keys"], "private key"),
            )
        )
        return "\n".join(lines) + "\n"
    summary = _priority_counts(steps)
    lines.append(
        "Steps: {} (high {}, medium {}, low {})".format(
            len(steps), summary[PRIORITY_HIGH], summary[PRIORITY_MEDIUM], summary[PRIORITY_LOW]
        )
    )
    for number, step in enumerate(steps, start=1):
        lines.append(
            "{}. [{}] {} {}".format(
                number, step.priority, step.code, _location(step.path, step.line)
            )
        )
        lines.append("   {}".format(step.action))
    return "\n".join(lines) + "\n"


def _priority_counts(steps: List[Step]) -> Dict[str, int]:
    counts = {PRIORITY_HIGH: 0, PRIORITY_MEDIUM: 0, PRIORITY_LOW: 0}
    for step in steps:
        counts[step.priority] = counts.get(step.priority, 0) + 1
    return counts


def _finding_counts(inventory: Inventory) -> Dict[str, int]:
    return {
        "certificates": len(inventory.certificates),
        "authorized_keys": len(inventory.authorized_keys),
        "private_keys": len(inventory.private_keys),
        "findings": len(inventory.findings),
        "errors": inventory.errors,
        "warnings": inventory.warnings,
    }


def _stats_lines(inventory: Inventory) -> List[str]:
    certs = inventory.certificates
    keys = inventory.authorized_keys
    privates = inventory.private_keys
    expired = sum(1 for cert in certs if cert.not_after < inventory.now)
    weak_certs = sum(1 for cert in certs if cert.weak_key)
    weak_sigs = sum(1 for cert in certs if cert.weak_signature)
    weak_keys = sum(1 for key in keys if key.weak)
    reused = sum(1 for finding in inventory.findings if finding.code == "authorized-key-reused")
    dangerous = sum(
        1 for finding in inventory.findings if finding.code == "authorized-key-dangerous-options"
    )
    weak_private = sum(1 for key in privates if key.weak)
    loose_private = sum(
        1 for finding in inventory.findings if finding.code == "private-key-permissions"
    )
    exposed_private = sum(1 for key in privates if key.exposed)
    unencrypted = sum(1 for key in privates if not key.encrypted)
    steps = build_plan(inventory)
    priorities = _priority_counts(steps)
    return [
        "Certificates: {} ({} expired, {} weak key, {} weak signature)".format(
            len(certs), expired, weak_certs, weak_sigs
        ),
        "Authorized keys: {} ({} weak, {} reused, {} dangerous options)".format(
            len(keys), weak_keys, reused, dangerous
        ),
        "Private keys: {} ({} weak, {} loose permissions, {} exposed, {} unencrypted)".format(
            len(privates), weak_private, loose_private, exposed_private, unencrypted
        ),
        "Findings: {} ({} errors, {} warnings)".format(
            len(inventory.findings), inventory.errors, inventory.warnings
        ),
        "Rotation steps: {} (high {}, medium {}, low {})".format(
            len(steps),
            priorities[PRIORITY_HIGH],
            priorities[PRIORITY_MEDIUM],
            priorities[PRIORITY_LOW],
        ),
    ]


def render_stats(inventory: Inventory) -> str:
    lines = _stats_lines(inventory)
    lines.insert(
        0,
        "Key inventory stats at {} (warn {} before expiry)".format(
            format_timestamp(inventory.now), plural(inventory.warn_days, "day")
        ),
    )
    return "\n".join(lines) + "\n"


def _finding_to_dict(finding: Finding) -> Dict[str, Any]:
    return {
        "severity": finding.severity,
        "code": finding.code,
        "path": finding.path,
        "line": finding.line,
        "message": finding.message,
    }


def _step_to_dict(step: Step) -> Dict[str, Any]:
    return {
        "priority": step.priority,
        "code": step.code,
        "path": step.path,
        "line": step.line,
        "action": step.action,
    }


def inventory_to_dict(inventory: Inventory) -> Dict[str, Any]:
    return {
        "tool": "keyrot",
        "version": __version__,
        "command": "inventory",
        "now": format_timestamp(inventory.now),
        "warn_days": inventory.warn_days,
        "paths": list(inventory.paths),
        "certificates": [
            {
                "path": cert.path,
                "line": cert.line,
                "subject": cert.subject,
                "issuer": cert.issuer,
                "not_before": format_timestamp(cert.not_before),
                "not_after": format_timestamp(cert.not_after),
                "serial": cert.serial,
                "key_algorithm": cert.key_algorithm,
                "key_bits": cert.key_bits,
                "curve": cert.curve,
                "signature_algorithm": cert.signature_algorithm,
                "weak_key": cert.weak_key,
                "weak_signature": cert.weak_signature,
                "sans": list(cert.sans),
                "fingerprint": cert.fingerprint,
            }
            for cert in inventory.certificates
        ],
        "authorized_keys": [
            {
                "path": key.path,
                "line": key.line,
                "key_type": key.key_type,
                "key_algorithm": key.key_algorithm,
                "bits": key.bits,
                "fingerprint": key.fingerprint,
                "comment": key.comment,
                "options": key.options,
                "weak": key.weak,
            }
            for key in inventory.authorized_keys
        ],
        "private_keys": [
            {
                "path": key.path,
                "line": key.line,
                "pem_type": key.pem_type,
                "key_algorithm": key.key_algorithm,
                "key_bits": key.key_bits,
                "curve": key.curve,
                "encrypted": key.encrypted,
                "weak": key.weak,
                "mode": key.mode,
                "exposed": key.exposed,
                "fingerprint": key.fingerprint,
            }
            for key in inventory.private_keys
        ],
    }


def check_to_dict(inventory: Inventory) -> Dict[str, Any]:
    return {
        "tool": "keyrot",
        "version": __version__,
        "command": "check",
        "now": format_timestamp(inventory.now),
        "warn_days": inventory.warn_days,
        "ok": inventory.ok,
        "errors": inventory.errors,
        "warnings": inventory.warnings,
        "counts": inventory.counts(),
        "findings": [_finding_to_dict(finding) for finding in inventory.findings],
    }


def plan_to_dict(inventory: Inventory) -> Dict[str, Any]:
    steps = build_plan(inventory)
    priorities = _priority_counts(steps)
    return {
        "tool": "keyrot",
        "version": __version__,
        "command": "plan",
        "now": format_timestamp(inventory.now),
        "warn_days": inventory.warn_days,
        "counts": {
            "high": priorities[PRIORITY_HIGH],
            "medium": priorities[PRIORITY_MEDIUM],
            "low": priorities[PRIORITY_LOW],
        },
        "steps": [_step_to_dict(step) for step in steps],
    }


def stats_to_dict(inventory: Inventory) -> Dict[str, Any]:
    steps = build_plan(inventory)
    priorities = _priority_counts(steps)
    return {
        "tool": "keyrot",
        "version": __version__,
        "command": "stats",
        "now": format_timestamp(inventory.now),
        "warn_days": inventory.warn_days,
        "counts": _finding_counts(inventory),
        "steps": {
            "total": len(steps),
            "high": priorities[PRIORITY_HIGH],
            "medium": priorities[PRIORITY_MEDIUM],
            "low": priorities[PRIORITY_LOW],
        },
    }
