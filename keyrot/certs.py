"""X.509 certificate parsing on top of the DER reader.

Only the facts needed for an inventory are extracted: names, validity window,
public key strength, signature algorithm, subject alternative names and the
SHA-256 fingerprint. No signature is verified and no network is touched.
"""

from __future__ import annotations

import base64
import hashlib
from typing import List, Optional, Tuple

from keyrot.der import (
    WEAK_CURVES,
    WEAK_SIGNATURE_OIDS,
    Node,
    PemBlock,
    decode_oid,
    describe_tag,
    expect,
    int_from_node,
    is_universal,
    name_to_string,
    node_oid,
    oid_name,
    parse_der,
)
from keyrot.errors import DerError
from keyrot.model import Certificate
from keyrot.timeutil import parse_cert_time

_EC_BITS = {
    "prime192v1": 192,
    "secp224r1": 224,
    "prime256v1": 256,
    "secp384r1": 384,
    "secp521r1": 521,
}

_CURVE_BY_OID = {
    "1.2.840.10045.3.1.1": "prime192v1",
    "1.3.132.0.33": "secp224r1",
    "1.2.840.10045.3.1.7": "prime256v1",
    "1.3.132.0.34": "secp384r1",
    "1.3.132.0.35": "secp521r1",
}

_SAN_OID = "2.5.29.17"


def is_weak_key(algorithm: str, bits: Optional[int], curve: str) -> bool:
    """Return True when the key is below the documented strength baseline."""

    if algorithm == "RSA":
        return bits is not None and bits < 2048
    if algorithm == "DSA":
        return bits is None or bits < 2048
    if algorithm == "EC":
        if curve in WEAK_CURVES:
            return True
        return bits is not None and bits < 256
    return False


def fingerprint_der(der: bytes) -> str:
    digest = hashlib.sha256(der).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def curve_name(oid: str) -> str:
    return _CURVE_BY_OID.get(oid, oid)


def curve_bits(curve: str) -> Optional[int]:
    return _EC_BITS.get(curve)


def _algorithm(node: Node) -> Tuple[str, Optional[Node]]:
    expect(node, 16, "AlgorithmIdentifier SEQUENCE")
    if not node.children:
        raise DerError("empty AlgorithmIdentifier")
    oid = node_oid(node.children[0])
    params = node.children[1] if len(node.children) > 1 else None
    return oid, params


def _spki(node: Node) -> Tuple[str, Optional[int], str, bool]:
    """Return ``(algorithm, bits, curve, weak)`` from SubjectPublicKeyInfo."""

    expect(node, 16, "SubjectPublicKeyInfo SEQUENCE")
    if len(node.children) != 2:
        raise DerError("malformed SubjectPublicKeyInfo")
    oid, params = _algorithm(node.children[0])
    bit_string = expect(node.children[1], 3, "subjectPublicKey BIT STRING")
    if not bit_string.value or bit_string.value[0] != 0:
        raise DerError("unsupported BIT STRING padding in public key")
    key_bytes = bit_string.value[1:]
    name = oid_name(oid)
    if oid == "1.2.840.113549.1.1.1":
        key = parse_der(key_bytes)
        expect(key, 16, "RSAPublicKey SEQUENCE")
        if len(key.children) < 2:
            raise DerError("malformed RSAPublicKey")
        modulus = int_from_node(key.children[0])
        bits = modulus.bit_length()
        return "RSA", bits, "", is_weak_key("RSA", bits, "")
    if oid == "1.2.840.10040.4.1":
        bits: Optional[int] = None
        if params is not None and is_universal(params, 16) and params.children:
            bits = int_from_node(params.children[0]).bit_length()
        if bits is None:
            y = parse_der(key_bytes)
            bits = int_from_node(y).bit_length()
        return "DSA", bits, "", is_weak_key("DSA", bits, "")
    if oid == "1.2.840.10045.2.1":
        curve = ""
        if params is not None:
            if is_universal(params, 6):
                curve = _CURVE_BY_OID.get(decode_oid(params.value), decode_oid(params.value))
            elif is_universal(params, 16):
                curve = "explicit"
        bits = _EC_BITS.get(curve)
        if bits is None and curve not in ("", "explicit"):
            bits = None
        return "EC", bits, curve, is_weak_key("EC", bits, curve)
    if oid == "1.3.101.112":
        return "Ed25519", 256, "", False
    if oid == "1.3.101.113":
        return "Ed448", 456, "", False
    return name, None, "", False


def _validity(node: Node) -> Tuple[object, object]:
    expect(node, 16, "Validity SEQUENCE")
    if len(node.children) != 2:
        raise DerError("malformed Validity")
    values = []
    for child in node.children:
        if child.tag_class != 0 or child.number not in (23, 24):
            raise DerError(
                "expected UTCTime or GeneralizedTime, found {}".format(describe_tag(child))
            )
        parsed = parse_cert_time(child.number, child.value)
        if parsed is None:
            raise DerError("invalid certificate time value")
        values.append(parsed)
    return values[0], values[1]


def _general_names(node: Node) -> List[str]:
    expect(node, 16, "GeneralNames SEQUENCE")
    names: List[str] = []
    for item in node.children:
        if item.tag_class != 2:
            continue
        if item.number == 2:
            names.append(item.value.decode("ascii", errors="replace"))
        elif item.number == 6:
            names.append(item.value.decode("ascii", errors="replace"))
        elif item.number == 1:
            names.append(item.value.decode("ascii", errors="replace"))
        elif item.number == 7:
            if len(item.value) == 4:
                names.append(".".join(str(byte) for byte in item.value))
            elif len(item.value) == 16:
                groups = [
                    "{:02x}{:02x}".format(item.value[i], item.value[i + 1]) for i in range(0, 16, 2)
                ]
                names.append(":".join(groups))
    return names


def _extensions(node: Node) -> Tuple[str, ...]:
    expect(node, 16, "Extensions SEQUENCE")
    sans: List[str] = []
    for extension in node.children:
        expect(extension, 16, "Extension SEQUENCE")
        if len(extension.children) < 2:
            raise DerError("malformed Extension")
        oid = node_oid(extension.children[0])
        value_node = extension.children[-1]
        expect(value_node, 4, "extnValue OCTET STRING")
        if oid != _SAN_OID:
            continue
        inner = parse_der(value_node.value)
        sans.extend(_general_names(inner))
    return tuple(sans)


def parse_certificate_der(der: bytes, path: str, line: int) -> Certificate:
    """Parse one DER certificate into a :class:`Certificate`."""

    root = expect(parse_der(der), 16, "Certificate SEQUENCE")
    if len(root.children) != 3:
        raise DerError("malformed Certificate: expected 3 fields")
    tbs, outer_alg, signature = root.children
    expect(tbs, 16, "TBSCertificate SEQUENCE")
    expect(signature, 3, "signatureValue BIT STRING")
    outer_oid, _ = _algorithm(outer_alg)

    fields = list(tbs.children)
    index = 0
    if fields and fields[0].tag_class == 2 and fields[0].number == 0:
        index = 1
    if len(fields) < index + 6:
        raise DerError("malformed TBSCertificate: too few fields")
    serial_node = expect(fields[index], 2, "serialNumber INTEGER")
    serial_value = int_from_node(serial_node)
    serial = format(serial_value, "X") if serial_value >= 0 else str(serial_value)
    if len(serial) % 2:
        serial = "0" + serial
    _tbs_oid, _ = _algorithm(fields[index + 1])
    issuer = name_to_string(fields[index + 2])
    not_before, not_after = _validity(fields[index + 3])
    subject = name_to_string(fields[index + 4])
    key_algorithm, key_bits, curve, weak_key = _spki(fields[index + 5])

    sans: Tuple[str, ...] = ()
    for extra in fields[index + 6 :]:
        if extra.tag_class == 2 and extra.number == 3:
            if len(extra.children) != 1:
                raise DerError("malformed extensions wrapper")
            sans = _extensions(extra.children[0])

    signature_algorithm = oid_name(outer_oid)
    return Certificate(
        path=path,
        line=line,
        subject=subject,
        issuer=issuer,
        not_before=not_before,  # type: ignore[arg-type]
        not_after=not_after,  # type: ignore[arg-type]
        serial=serial,
        key_algorithm=key_algorithm,
        key_bits=key_bits,
        curve=curve,
        signature_algorithm=signature_algorithm,
        weak_key=weak_key,
        weak_signature=outer_oid in WEAK_SIGNATURE_OIDS,
        sans=sans,
        fingerprint=fingerprint_der(der),
    )


def parse_certificates(blocks: List[PemBlock], path: str) -> List[Certificate]:
    """Parse all ``CERTIFICATE`` blocks in order."""

    result: List[Certificate] = []
    for block in blocks:
        if block.label != "CERTIFICATE":
            continue
        result.append(parse_certificate_der(block.body, path, block.line))
    return result


def parse_certificate_block(block: PemBlock, path: str) -> Certificate:
    return parse_certificate_der(block.body, path, block.line)
