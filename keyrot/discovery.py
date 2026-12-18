"""Walk paths, classify key material and collect raw facts plus parse errors."""

from __future__ import annotations

import os
import stat
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import List, Tuple

from keyrot.certs import parse_certificates
from keyrot.der import PemBlock, parse_pem_blocks
from keyrot.errors import DerError, InputError
from keyrot.model import (
    SEVERITY_ERROR,
    AuthorizedKey,
    Certificate,
    Finding,
    Inventory,
    PrivateKey,
)
from keyrot.privatekeys import PRIVATE_KEY_LABELS, parse_private_key_block
from keyrot.sshkeys import looks_like_key_line, parse_authorized_key_line

_PEM_EXTENSIONS = {".pem", ".crt", ".cer", ".key"}
_PEM_MARKER = "-----BEGIN "
_AUTHORIZED_NAMES = {"authorized_keys", "authorized_keys2"}


def _reason(exc: OSError) -> str:
    return exc.strerror or exc.__class__.__name__


def _authorized_name(path: str) -> bool:
    name = os.path.basename(path)
    return name in _AUTHORIZED_NAMES or name.startswith("authorized_keys.") or name.endswith(".pub")


def _mode_string(st_mode: int) -> str:
    return "{:04o}".format(stat.S_IMODE(st_mode))


_Collected = Tuple[str, int, bool]


def _walk_directory(root: str, collected: List[_Collected], errors: List[str]) -> None:
    def on_error(exc: OSError) -> None:
        errors.append("cannot read {}: {}".format(exc.filename or root, _reason(exc)))

    for current, dirnames, filenames in os.walk(root, followlinks=False, onerror=on_error):
        dirnames[:] = sorted(
            name for name in dirnames if not os.path.islink(os.path.join(current, name))
        )
        for name in sorted(filenames):
            full = os.path.join(current, name)
            try:
                info = os.lstat(full)
            except OSError as exc:
                errors.append("cannot read {}: {}".format(full, _reason(exc)))
                continue
            if stat.S_ISREG(info.st_mode):
                collected.append((full, info.st_mode, False))


def collect_files(paths: List[str]) -> List[_Collected]:
    """Expand files and directories into ``(display, mode, explicit)`` tuples."""

    collected: List[_Collected] = []
    for raw in paths:
        if not raw:
            raise InputError("empty path")
        target = Path(raw)
        try:
            info = os.lstat(str(target))
        except FileNotFoundError:
            raise InputError("cannot read {}: no such file".format(raw)) from None
        except OSError as exc:
            raise InputError("cannot read {}: {}".format(raw, _reason(exc))) from None
        if stat.S_ISLNK(info.st_mode):
            continue
        if stat.S_ISDIR(info.st_mode):
            walk_errors: List[str] = []
            _walk_directory(str(target), collected, walk_errors)
            if walk_errors:
                raise InputError(walk_errors[0])
        elif stat.S_ISREG(info.st_mode):
            collected.append((str(target), info.st_mode, True))
        else:
            raise InputError("cannot read {}: not a regular file or directory".format(raw))
    unique: List[_Collected] = []
    seen = {}
    for display, mode, explicit in collected:
        key = os.path.abspath(display)
        if key in seen:
            if explicit and not unique[seen[key]][2]:
                unique[seen[key]] = (display, mode, True)
            continue
        seen[key] = len(unique)
        unique.append((display, mode, explicit))
    return unique


def _read_text(path: str) -> str:
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        raise InputError("cannot read {}: no such file".format(path)) from None
    except OSError as exc:
        raise InputError("cannot read {}: {}".format(path, _reason(exc))) from None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("{}: not valid UTF-8 text".format(path)) from None


def _parse_pem_file(
    path: str,
    mode: str,
    blocks: List[PemBlock],
    findings: List[Finding],
    certificates: List[Certificate],
    private_keys: List[PrivateKey],
) -> None:
    non_private_blocks = any(block.label not in PRIVATE_KEY_LABELS for block in blocks)
    shared = non_private_blocks or _authorized_name(path)
    for block in blocks:
        if block.label == "CERTIFICATE":
            try:
                certificates.extend(parse_certificates([block], path))
            except DerError as exc:
                findings.append(
                    Finding(
                        severity=SEVERITY_ERROR,
                        code="parse-error",
                        path=path,
                        line=block.line,
                        message=str(exc),
                    )
                )
            continue
        if block.label not in PRIVATE_KEY_LABELS:
            continue
        try:
            parsed = parse_private_key_block(block, path, mode)
        except DerError as exc:
            findings.append(
                Finding(
                    severity=SEVERITY_ERROR,
                    code="parse-error",
                    path=path,
                    line=block.line,
                    message=str(exc),
                )
            )
            continue
        if shared:
            parsed = replace(parsed, exposed=True)
        private_keys.append(parsed)


def _parse_authorized_file(
    path: str,
    text: str,
    findings: List[Finding],
    authorized: List[AuthorizedKey],
) -> bool:
    lines = text.splitlines()
    entries = [
        (number, line)
        for number, line in enumerate(lines, start=1)
        if line.strip() and not line.strip().startswith("#")
    ]
    hint = _authorized_name(path)
    if not hint:
        if not entries or not all(looks_like_key_line(line) for _, line in entries):
            return False
    for number, line in entries:
        if not looks_like_key_line(line):
            findings.append(
                Finding(
                    severity=SEVERITY_ERROR,
                    code="parse-error",
                    path=path,
                    line=number,
                    message="not an authorized_keys entry",
                )
            )
            continue
        try:
            authorized.append(parse_authorized_key_line(line, path, number))
        except DerError as exc:
            findings.append(
                Finding(
                    severity=SEVERITY_ERROR,
                    code="parse-error",
                    path=path,
                    line=number,
                    message=str(exc),
                )
            )
    return True


def scan_paths(paths: List[str], now: datetime, warn_days: int) -> Inventory:
    """Scan every file under ``paths`` and return an inventory of raw facts."""

    inventory = Inventory(paths=list(paths), now=now, warn_days=warn_days)
    files = collect_files(list(paths))
    for path, st_mode, explicit in files:
        text = _read_text(path)
        mode = _mode_string(st_mode)
        extension = os.path.splitext(path)[1].lower()
        if _PEM_MARKER in text or extension in _PEM_EXTENSIONS:
            try:
                blocks = parse_pem_blocks(text)
            except DerError as exc:
                line = 1
                for number, raw in enumerate(text.splitlines(), start=1):
                    if raw.strip().startswith(_PEM_MARKER):
                        line = number
                        break
                inventory.findings.append(
                    Finding(
                        severity=SEVERITY_ERROR,
                        code="parse-error",
                        path=path,
                        line=line,
                        message=str(exc),
                    )
                )
                continue
            if not blocks:
                if extension in _PEM_EXTENSIONS:
                    inventory.findings.append(
                        Finding(
                            severity=SEVERITY_ERROR,
                            code="parse-error",
                            path=path,
                            line=None,
                            message="no PEM blocks found",
                        )
                    )
                elif explicit:
                    raise InputError("not a key or certificate file: {}".format(path))
                continue
            if any(
                block.label in PRIVATE_KEY_LABELS or block.label == "CERTIFICATE"
                for block in blocks
            ):
                _parse_pem_file(
                    path,
                    mode,
                    blocks,
                    inventory.findings,
                    inventory.certificates,
                    inventory.private_keys,
                )
            continue
        recognized = _parse_authorized_file(
            path, text, inventory.findings, inventory.authorized_keys
        )
        if explicit and not recognized:
            raise InputError("not a key or certificate file: {}".format(path))
    return inventory
