"""Private key PEM parsing for the common PKCS#1, SEC1, PKCS#8 and OpenSSH forms."""

from __future__ import annotations

from typing import Optional, Tuple

from keyrot.certs import curve_bits, curve_name, fingerprint_der, is_weak_key
from keyrot.der import (
    Node,
    PemBlock,
    decode_oid,
    expect,
    int_from_node,
    is_universal,
    node_oid,
    parse_der,
)
from keyrot.errors import DerError
from keyrot.model import PrivateKey
from keyrot.sshkeys import fingerprint_blob, inspect_public_blob

PRIVATE_KEY_LABELS = {
    "PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
}

_OPENSSH_MAGIC = b"openssh-key-v1\x00"


def _curve_from_params(params: Optional[Node]) -> str:
    if params is None:
        return ""
    if is_universal(params, 6):
        return curve_name(decode_oid(params.value))
    if params.tag_class == 2 and params.children and is_universal(params.children[0], 6):
        return curve_name(decode_oid(params.children[0].value))
    return ""


def _parse_rsa_pkcs1(der: bytes) -> Tuple[int, str, bool]:
    node = expect(parse_der(der), 16, "RSAPrivateKey SEQUENCE")
    if len(node.children) < 3:
        raise DerError("malformed RSAPrivateKey")
    modulus = int_from_node(node.children[1])
    bits = modulus.bit_length()
    return bits, "", is_weak_key("RSA", bits, "")


def _parse_dsa(der: bytes) -> Tuple[int, str, bool]:
    node = expect(parse_der(der), 16, "DSAPrivateKey SEQUENCE")
    if len(node.children) < 6:
        raise DerError("malformed DSAPrivateKey")
    bits = int_from_node(node.children[1]).bit_length()
    return bits, "", is_weak_key("DSA", bits, "")


def _parse_ec(der: bytes) -> Tuple[Optional[int], str, bool]:
    node = expect(parse_der(der), 16, "ECPrivateKey SEQUENCE")
    if len(node.children) < 2:
        raise DerError("malformed ECPrivateKey")
    curve = ""
    for extra in node.children[2:]:
        if extra.tag_class == 2 and extra.number == 0:
            curve = _curve_from_params(extra)
    bits = curve_bits(curve)
    return bits, curve, is_weak_key("EC", bits, curve)


def _parse_pkcs8(der: bytes) -> Tuple[str, Optional[int], str, bool]:
    node = expect(parse_der(der), 16, "PrivateKeyInfo SEQUENCE")
    if len(node.children) < 3:
        raise DerError("malformed PrivateKeyInfo")
    algorithm_node = expect(node.children[1], 16, "AlgorithmIdentifier SEQUENCE")
    if not algorithm_node.children:
        raise DerError("empty PrivateKeyInfo algorithm")
    oid = node_oid(algorithm_node.children[0])
    params = algorithm_node.children[1] if len(algorithm_node.children) > 1 else None
    inner_node = expect(node.children[2], 4, "privateKey OCTET STRING")
    inner = inner_node.value
    if oid == "1.2.840.113549.1.1.1":
        bits = _parse_rsa_pkcs1(inner)[0]
        return "RSA", bits, "", is_weak_key("RSA", bits, "")
    if oid == "1.2.840.10045.2.1":
        curve = _curve_from_params(params)
        if not curve:
            curve = _parse_ec(inner)[1]
        bits = curve_bits(curve)
        return "EC", bits, curve, is_weak_key("EC", bits, curve)
    if oid == "1.2.840.10040.4.1":
        bits = _parse_dsa(inner)[0]
        return "DSA", bits, "", is_weak_key("DSA", bits, "")
    if oid == "1.3.101.112":
        return "Ed25519", 256, "", False
    if oid == "1.3.101.113":
        return "Ed448", 456, "", False
    return "OID:" + oid, None, "", False


class _OpenSshReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def take_string(self) -> bytes:
        if self.offset + 4 > len(self.data):
            raise DerError("truncated OpenSSH private key")
        size = int.from_bytes(self.data[self.offset : self.offset + 4], "big")
        self.offset += 4
        end = self.offset + size
        if end > len(self.data):
            raise DerError("truncated OpenSSH private key")
        value = self.data[self.offset : end]
        self.offset = end
        return value

    def take_u32(self) -> int:
        if self.offset + 4 > len(self.data):
            raise DerError("truncated OpenSSH private key")
        value = int.from_bytes(self.data[self.offset : self.offset + 4], "big")
        self.offset += 4
        return value


def _parse_openssh(body: bytes) -> Tuple[str, Optional[int], str, bool, bool, str]:
    if not body.startswith(_OPENSSH_MAGIC):
        raise DerError("invalid OpenSSH private key magic")
    reader = _OpenSshReader(body[len(_OPENSSH_MAGIC) :])
    cipher = reader.take_string().decode("ascii", errors="replace")
    reader.take_string()  # kdf name
    reader.take_string()  # kdf options
    count = reader.take_u32()
    if count < 1 or count > 64:
        raise DerError("invalid OpenSSH key count")
    blobs = [reader.take_string() for _ in range(count)]
    key_type, algorithm, bits, weak = inspect_public_blob(blobs[0])
    encrypted = cipher != "none"
    fingerprint = fingerprint_blob(blobs[0])
    if not encrypted:
        private = reader.take_string()
        inner = _OpenSshReader(private)
        check_a = inner.take_u32()
        check_b = inner.take_u32()
        if check_a != check_b:
            raise DerError("OpenSSH private key check values differ")
        declared = inner.take_string()
        try:
            declared_text = declared.decode("ascii")
        except UnicodeDecodeError:
            raise DerError("invalid OpenSSH private key type") from None
        if declared_text != key_type:
            raise DerError("OpenSSH private key type does not match its public key")
    return algorithm, bits, "", weak, encrypted, fingerprint


def parse_private_key_block(block: PemBlock, path: str, mode: str) -> PrivateKey:
    """Parse one private key PEM block into a :class:`PrivateKey`."""

    label = block.label
    encrypted_headers = "DEK-Info" in block.headers or "Proc-Type" in block.headers
    if label == "ENCRYPTED PRIVATE KEY":
        return PrivateKey(
            path=path,
            line=block.line,
            pem_type=label,
            key_algorithm="encrypted",
            key_bits=None,
            curve="",
            encrypted=True,
            weak=False,
            mode=mode,
            exposed=False,
            fingerprint=fingerprint_der(block.body),
        )
    if label == "OPENSSH PRIVATE KEY":
        algorithm, bits, curve, weak, encrypted, fingerprint = _parse_openssh(block.body)
        return PrivateKey(
            path=path,
            line=block.line,
            pem_type=label,
            key_algorithm=algorithm,
            key_bits=bits,
            curve=curve,
            encrypted=encrypted,
            weak=weak,
            mode=mode,
            exposed=False,
            fingerprint=fingerprint,
        )
    if encrypted_headers:
        algorithm = {
            "RSA PRIVATE KEY": "RSA",
            "EC PRIVATE KEY": "EC",
            "DSA PRIVATE KEY": "DSA",
            "PRIVATE KEY": "encrypted",
        }.get(label, "encrypted")
        return PrivateKey(
            path=path,
            line=block.line,
            pem_type=label,
            key_algorithm=algorithm,
            key_bits=None,
            curve="",
            encrypted=True,
            weak=False,
            mode=mode,
            exposed=False,
            fingerprint=fingerprint_der(block.body),
        )
    if label == "RSA PRIVATE KEY":
        bits, curve, weak = _parse_rsa_pkcs1(block.body)
        algorithm = "RSA"
    elif label == "DSA PRIVATE KEY":
        bits, curve, weak = _parse_dsa(block.body)
        algorithm = "DSA"
    elif label == "EC PRIVATE KEY":
        bits, curve, weak = _parse_ec(block.body)
        algorithm = "EC"
    elif label == "PRIVATE KEY":
        algorithm, bits, curve, weak = _parse_pkcs8(block.body)
    else:
        raise DerError("unsupported private key block {} at line {}".format(label, block.line))
    return PrivateKey(
        path=path,
        line=block.line,
        pem_type=label,
        key_algorithm=algorithm,
        key_bits=bits,
        curve=curve,
        encrypted=False,
        weak=weak,
        mode=mode,
        exposed=False,
        fingerprint=fingerprint_der(block.body),
    )
