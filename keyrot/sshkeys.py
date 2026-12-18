"""OpenSSH ``authorized_keys`` line parsing and public key fingerprints."""

from __future__ import annotations

import base64
import binascii
import hashlib
from typing import List, Optional, Tuple

from keyrot.errors import DerError
from keyrot.model import AuthorizedKey

_BASE_KEY_TYPES = {
    "ssh-rsa",
    "ssh-dss",
    "ssh-ed25519",
    "ssh-ed448",
    "ecdsa-sha2-nistp192",
    "ecdsa-sha2-nistp224",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
}

_ECDSA_BITS = {
    "nistp192": 192,
    "nistp224": 224,
    "nistp256": 256,
    "nistp384": 384,
    "nistp521": 521,
}


def _certificate_type(key_type: str) -> Optional[str]:
    suffix = "-cert-v01@openssh.com"
    if key_type.endswith(suffix):
        return key_type[: -len(suffix)]
    return None


def known_key_type(key_type: str) -> bool:
    if key_type in _BASE_KEY_TYPES:
        return True
    base = _certificate_type(key_type)
    return base is not None and base in _BASE_KEY_TYPES


def tokenize_line(line: str) -> List[Tuple[str, int, int]]:
    """Split a line on unquoted whitespace, keeping token spans.

    OpenSSH options are comma separated and may contain double-quoted strings;
    a backslash escapes the next character inside or outside quotes.
    """

    tokens: List[Tuple[str, int, int]] = []
    index = 0
    length = len(line)
    while index < length:
        while index < length and line[index] in " \t":
            index += 1
        if index >= length:
            break
        start = index
        quoted = False
        while index < length:
            char = line[index]
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == '"':
                quoted = not quoted
                index += 1
                continue
            if char in " \t" and not quoted:
                break
            index += 1
        tokens.append((line[start:index], start, index))
    return tokens


def find_key_start(line: str) -> Optional[Tuple[str, int, int]]:
    """Locate ``(key_type, start, end)`` after optional options, or None."""

    tokens = tokenize_line(line)
    for position, (token, start, end) in enumerate(tokens[:-1]):
        if not known_key_type(token):
            continue
        candidate = tokens[position + 1][0]
        if candidate and _decodes_as_blob(candidate):
            return token, start, end
    return None


def _decodes_as_blob(text: str) -> bool:
    try:
        base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return False
    return True


def looks_like_key_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return False
    return find_key_start(line) is not None


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def take_string(self) -> bytes:
        if self.offset + 4 > len(self.data):
            raise DerError("truncated SSH key field")
        size = int.from_bytes(self.data[self.offset : self.offset + 4], "big")
        self.offset += 4
        end = self.offset + size
        if end > len(self.data):
            raise DerError("truncated SSH key field")
        value = self.data[self.offset : end]
        self.offset = end
        return value

    def take_text(self) -> str:
        try:
            return self.take_string().decode("ascii", errors="strict")
        except UnicodeDecodeError:
            raise DerError("invalid SSH key text field") from None

    def take_int(self) -> int:
        raw = self.take_string()
        if not raw:
            return 0
        return int.from_bytes(raw, "big", signed=False)

    def finish(self) -> None:
        if self.offset != len(self.data):
            raise DerError("trailing bytes in SSH public key")


def _base_type(key_type: str) -> str:
    base = _certificate_type(key_type)
    return base if base is not None else key_type


def _decode_blob(key_type: str, blob: bytes) -> Tuple[str, Optional[int], bool]:
    """Return ``(algorithm, bits, weak)`` for a validated wire blob."""

    reader = _Reader(blob)
    declared = reader.take_text()
    if declared != key_type:
        raise DerError("key type {} does not match blob type {}".format(key_type, declared))
    if _certificate_type(key_type) is not None:
        reader.take_string()
    base = _base_type(key_type)
    if base == "ssh-rsa":
        exponent = reader.take_int()
        modulus = reader.take_int()
        bits = modulus.bit_length() if exponent > 0 else None
        reader.finish()
        return "RSA", bits, bits is not None and bits < 2048
    if base == "ssh-dss":
        p = reader.take_int()
        reader.take_int()
        reader.take_int()
        reader.take_int()
        bits = p.bit_length()
        reader.finish()
        return "DSA", bits, True
    if base.startswith("ecdsa-sha2-") or base == "sk-ecdsa-sha2-nistp256@openssh.com":
        curve = reader.take_text()
        point = reader.take_string()
        if not point or point[0] != 0x04:
            raise DerError("unsupported ECDSA point encoding")
        bits = _ECDSA_BITS.get(curve)
        if base == "sk-ecdsa-sha2-nistp256@openssh.com":
            reader.take_string()
        reader.finish()
        weak = bits is not None and bits < 256
        return "EC", bits, weak
    if base in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        key = reader.take_string()
        if base == "sk-ssh-ed25519@openssh.com":
            reader.take_string()
        if len(key) != 32:
            raise DerError("invalid Ed25519 public key length")
        reader.finish()
        return "Ed25519", 256, False
    if base == "ssh-ed448":
        key = reader.take_string()
        if len(key) != 57:
            raise DerError("invalid Ed448 public key length")
        reader.finish()
        return "Ed448", 456, False
    raise DerError("unsupported SSH key type {}".format(key_type))


def fingerprint_blob(blob: bytes) -> str:
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def inspect_public_blob(blob: bytes) -> Tuple[str, str, Optional[int], bool]:
    """Decode a self-describing SSH public key blob.

    Returns ``(key_type, algorithm, bits, weak)`` and raises ``DerError`` when
    the blob is malformed or uses an unsupported key type.
    """

    reader = _Reader(blob)
    declared = reader.take_text()
    if not known_key_type(declared):
        raise DerError("unsupported SSH key type {}".format(declared))
    algorithm, bits, weak = _decode_blob(declared, blob)
    return declared, algorithm, bits, weak


def parse_authorized_key_line(line: str, path: str, line_number: int) -> AuthorizedKey:
    """Parse one non-comment ``authorized_keys`` line."""

    found = find_key_start(line)
    if found is None:
        raise DerError("not an authorized_keys entry")
    key_type, start, end = found
    blob_start = end
    while blob_start < len(line) and line[blob_start] in " \t":
        blob_start += 1
    tokens = tokenize_line(line[blob_start:])
    if not tokens:
        raise DerError("missing key data")
    blob_token = tokens[0][0]
    blob_end = blob_start + len(blob_token)
    try:
        blob = base64.b64decode(blob_token, validate=True)
    except (binascii.Error, ValueError):
        raise DerError("invalid base64 key data") from None
    algorithm, bits, weak = _decode_blob(key_type, blob)
    options = line[:start].strip()
    comment = line[blob_end:].strip()
    return AuthorizedKey(
        path=path,
        line=line_number,
        key_type=key_type,
        key_algorithm=algorithm,
        bits=bits,
        fingerprint=fingerprint_blob(blob),
        comment=comment,
        options=options,
        weak=weak,
    )
