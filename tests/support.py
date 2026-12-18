"""Shared helpers for keyrot tests: CLI runners, DER builders and temp trees."""

from __future__ import annotations

import base64
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
NOW = "2026-12-18T00:00:00Z"
RFC3339_NOW = "2026-12-18T00:00:00+00:00"


def ensure_example_modes() -> None:
    """Git checkout applies the umask; fixtures are documented as loose 0644 keys."""

    for name in ("root/keys/bundle.pem", "root/keys/weak-rsa.pem"):
        try:
            os.chmod(str(ROOT / "examples" / name), 0o644)
        except OSError:
            pass


ensure_example_modes()


def run_tool(*args: str, timeout: float = 25.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return run_tool("-m", "keyrot", *args)


def invoke_cli(*args: str) -> Tuple[int, str, str]:
    from keyrot.cli import main

    stdout = io.StringIO()
    stderr = io.StringIO()
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(list(args))
    except SystemExit as exc:
        code = int(exc.code or 0)
    return code, stdout.getvalue(), stderr.getvalue()


class TempDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory(prefix="keyrot-test-")
        self.addCleanup(self._temp.cleanup)
        self.tmp = Path(self._temp.name)

    def write(self, name: str, content: str, mode: Optional[int] = None) -> Path:
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        if mode is not None:
            path.chmod(mode)
        return path

    def write_bytes(self, name: str, content: bytes) -> Path:
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def write_tree(self, mapping: Mapping[str, str], root: str = "tree") -> Path:
        base = self.tmp / root
        for name, content in mapping.items():
            path = base / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return base


def example(rel: str) -> str:
    return (ROOT / "examples" / rel).read_text(encoding="utf-8")


def codes(inventory: Any) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for item in inventory.findings:
        counts[item.code] = counts.get(item.code, 0) + 1
    return counts


# --- DER builders for synthetic certificates and keys ---------------------


def tlv(tag: int, value: bytes) -> bytes:
    if len(value) < 0x80:
        length = bytes([len(value)])
    else:
        raw = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + value


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def set_of(*items: bytes) -> bytes:
    return tlv(0x31, b"".join(items))


def integer(value: int, length: Optional[int] = None) -> bytes:
    if length is not None:
        return tlv(0x02, value.to_bytes(length, "big", signed=False))
    if value == 0:
        return tlv(0x02, b"\x00")
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big", signed=False)
    return tlv(0x02, raw)


def oid(dotted: str) -> bytes:
    arcs = [int(part) for part in dotted.split(".")]
    body = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        body.extend(reversed(chunk))
    return tlv(0x06, bytes(body))


def null() -> bytes:
    return b"\x05\x00"


def boolean(flag: bool) -> bytes:
    return tlv(0x01, b"\xff" if flag else b"\x00")


def octet(data: bytes) -> bytes:
    return tlv(0x04, data)


def bitstring(data: bytes) -> bytes:
    return tlv(0x03, b"\x00" + data)


def utf8(text: str) -> bytes:
    return tlv(0x0C, text.encode("utf-8"))


def printable(text: str) -> bytes:
    return tlv(0x13, text.encode("ascii"))


def utctime(text: str) -> bytes:
    return tlv(0x17, text.encode("ascii"))


def gentime(text: str) -> bytes:
    return tlv(0x18, text.encode("ascii"))


def context(number: int, content: bytes, constructed: bool = False) -> bytes:
    return tlv((0xA0 if constructed else 0x80) | number, content)


def alg(oid_text: str, params: Optional[bytes] = None) -> bytes:
    if params is None:
        return seq(oid(oid_text))
    return seq(oid(oid_text), params)


def name(pairs: Iterable[Tuple[str, str]]) -> bytes:
    return seq(*[set_of(seq(oid(key), utf8(value))) for key, value in pairs])


def rsa_spki(bits: int = 2048, exponent: int = 65537) -> bytes:
    modulus = (1 << (bits - 1)) | 1
    key = seq(integer(modulus), integer(exponent))
    return seq(alg("1.2.840.113549.1.1.1", null()), bitstring(key))


def ec_spki(curve_oid: str = "1.2.840.10045.3.1.7", point: bytes = b"\x04" + b"\x11" * 64) -> bytes:
    return seq(alg("1.2.840.10045.2.1", oid(curve_oid)), bitstring(point))


def dsa_spki(bits: int = 2048) -> bytes:
    p = (1 << (bits - 1)) | 1
    q = (1 << 159) | 1
    params = seq(integer(p), integer(q), integer(2))
    return seq(alg("1.2.840.10040.4.1", params), bitstring(integer(3)))


def ed25519_spki() -> bytes:
    return seq(alg("1.3.101.112"), bitstring(b"\x22" * 32))


def validity(not_before: str, not_after: str) -> bytes:
    def encode(text: str) -> bytes:
        return utctime(text) if len(text) == 13 else gentime(text)

    return seq(encode(not_before), encode(not_after))


def extension(oid_text: str, value: bytes, critical: Optional[bool] = None) -> bytes:
    fields = [oid(oid_text)]
    if critical is not None:
        fields.append(boolean(critical))
    fields.append(octet(value))
    return seq(*fields)


def san_extension(names: Iterable[Tuple[int, bytes]]) -> bytes:
    entries = [context(number, value) for number, value in names]
    return extension("2.5.29.17", seq(*entries))


def certificate(
    subject: str = "test.example",
    issuer: Optional[str] = None,
    not_before: str = "260101000000Z",
    not_after: str = "310101000000Z",
    spki: Optional[bytes] = None,
    sig_oid: str = "1.2.840.113549.1.1.11",
    inner_sig_oid: Optional[str] = None,
    serial: int = 1,
    sans: Optional[Iterable[Tuple[int, bytes]]] = None,
    extensions: Optional[List[bytes]] = None,
    version: Optional[int] = 2,
) -> bytes:
    fields: List[bytes] = []
    if version is not None:
        fields.append(context(0, integer(version), constructed=True))
    fields += [
        integer(serial),
        alg(inner_sig_oid or sig_oid),
        name([("2.5.4.3", issuer or subject)]),
        validity(not_before, not_after),
        name([("2.5.4.3", subject)]),
        spki if spki is not None else rsa_spki(),
    ]
    extras: List[bytes] = []
    if sans is not None:
        extras.append(san_extension(sans))
    if extensions:
        extras.extend(extensions)
    if extras:
        fields.append(context(3, seq(*extras), constructed=True))
    tbs = seq(*fields)
    return seq(tbs, alg(sig_oid), bitstring(b"\x00"))


def pem(label: str, der: bytes) -> str:
    body = base64.b64encode(der).decode("ascii")
    lines = [body[index : index + 64] for index in range(0, len(body), 64)]
    return "-----BEGIN {}-----\n{}\n-----END {}-----\n".format(label, "\n".join(lines), label)


# --- SSH wire-format builders --------------------------------------------


def ssh_string(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def ssh_string_text(text: str) -> bytes:
    return ssh_string(text.encode("ascii"))


def ssh_mpint(value: int) -> bytes:
    if value == 0:
        return ssh_string(b"")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return ssh_string(raw)


def ssh_rsa_blob(bits: int = 2048, exponent: int = 65537) -> bytes:
    modulus = (1 << (bits - 1)) | 1
    return ssh_string_text("ssh-rsa") + ssh_mpint(exponent) + ssh_mpint(modulus)


def ssh_ed25519_blob(seed: bytes = b"\x05" * 32) -> bytes:
    return ssh_string_text("ssh-ed25519") + ssh_string(seed)


def ssh_ecdsa_blob(curve: str = "nistp256", point: bytes = b"\x04" + b"\x33" * 64) -> bytes:
    return ssh_string_text("ecdsa-sha2-" + curve) + ssh_string_text(curve) + ssh_string(point)


def ssh_dss_blob(bits: int = 1024) -> bytes:
    p = (1 << (bits - 1)) | 1
    q = (1 << 159) | 1
    return ssh_string_text("ssh-dss") + ssh_mpint(p) + ssh_mpint(q) + ssh_mpint(2) + ssh_mpint(3)


def public_blob_b64(blob: bytes) -> str:
    return base64.b64encode(blob).decode("ascii")


def authorized_line(blob: bytes, comment: str = "", options: str = "") -> str:
    key_type = blob[:4]
    size = int.from_bytes(key_type, "big")
    key_name = blob[4 : 4 + size].decode("ascii")
    fields = [key_name, public_blob_b64(blob)]
    if comment:
        fields.append(comment)
    line = " ".join(fields)
    if options:
        line = options + " " + line
    return line
