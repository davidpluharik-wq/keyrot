"""Minimal DER and PEM reader for X.509 certificates and key files.

Only definite-length DER is accepted, which is what PEM key and certificate
files contain. The reader never executes anything and imposes a nesting limit
so hostile input cannot exhaust the stack.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from keyrot.errors import DerError

MAX_DEPTH = 40
_BEGIN = re.compile(r"^-----BEGIN ([A-Z0-9 ]+)-----$")
_END = re.compile(r"^-----END ([A-Z0-9 ]+)-----$")

OID_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.10040.4.3": "dsa-with-sha1",
    "2.16.840.1.101.3.4.3.2": "dsa-with-sha256",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10045.3.1.1": "prime192v1",
    "1.3.132.0.33": "secp224r1",
    "1.2.840.10045.3.1.7": "prime256v1",
    "1.3.132.0.34": "secp384r1",
    "1.3.132.0.35": "secp521r1",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.5.29.17": "subjectAltName",
}

WEAK_SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.4",
    "1.2.840.113549.1.1.5",
    "1.2.840.10040.4.3",
    "1.2.840.10045.4.1",
}

WEAK_CURVES = {"prime192v1", "secp224r1"}


@dataclass(frozen=True)
class PemBlock:
    """One PEM block with decoded DER body and 1-based BEGIN line."""

    label: str
    headers: Dict[str, str]
    body: bytes
    line: int


@dataclass(frozen=True)
class Node:
    """One DER TLV node; constructed nodes carry parsed children."""

    tag_class: int
    constructed: bool
    number: int
    value: bytes
    children: Tuple["Node", ...]
    offset: int


def parse_pem_blocks(text: str) -> List[PemBlock]:
    """Extract PEM blocks in file order; raise ``DerError`` on malformed input."""

    lines = text.splitlines()
    blocks: List[PemBlock] = []
    index = 0
    while index < len(lines):
        begin = _BEGIN.match(lines[index].strip())
        if not begin:
            index += 1
            continue
        label = begin.group(1)
        start = index + 1
        index += 1
        headers: Dict[str, str] = {}
        payload: List[str] = []
        in_headers = True
        closed = False
        while index < len(lines):
            current = lines[index].strip()
            end = _END.match(current)
            if end and end.group(1) == label:
                index += 1
                closed = True
                break
            if in_headers:
                if current == "":
                    in_headers = False
                    index += 1
                    continue
                if ":" in current:
                    key, _, value = current.partition(":")
                    headers[key.strip()] = value.strip()
                    index += 1
                    continue
                in_headers = False
            payload.append(current)
            index += 1
        if not closed:
            raise DerError("unterminated PEM block {} at line {}".format(label, start))
        try:
            body = base64.b64decode("".join(payload), validate=True)
        except (binascii.Error, ValueError):
            raise DerError(
                "invalid base64 in {} PEM block at line {}".format(label, start)
            ) from None
        if not body:
            raise DerError("empty {} PEM block at line {}".format(label, start))
        blocks.append(PemBlock(label=label, headers=headers, body=body, line=start))
    return blocks


def _parse_node(data: bytes, offset: int, depth: int) -> Tuple[Node, int]:
    if depth > MAX_DEPTH:
        raise DerError("DER nesting is too deep at offset {}".format(offset))
    if offset + 2 > len(data):
        raise DerError("truncated DER header at offset {}".format(offset))
    first = data[offset]
    tag_class = first >> 6
    constructed = bool(first & 0x20)
    number = first & 0x1F
    cursor = offset + 1
    if number == 0x1F:
        number = 0
        count = 0
        while True:
            if cursor >= len(data):
                raise DerError("truncated DER tag at offset {}".format(offset))
            byte = data[cursor]
            cursor += 1
            count += 1
            number = (number << 7) | (byte & 0x7F)
            if not byte & 0x80:
                break
            if count > 5:
                raise DerError("DER tag number too long at offset {}".format(offset))
    if cursor >= len(data):
        raise DerError("truncated DER tag at offset {}".format(offset))
    length_byte = data[cursor]
    cursor += 1
    if length_byte < 0x80:
        length = length_byte
    else:
        count = length_byte & 0x7F
        if count == 0:
            raise DerError("indefinite length is not valid DER at offset {}".format(offset))
        if count > 4 or cursor + count > len(data):
            raise DerError("invalid DER length at offset {}".format(offset))
        length = 0
        for _ in range(count):
            length = (length << 8) | data[cursor]
            cursor += 1
    end = cursor + length
    if end > len(data):
        raise DerError(
            "truncated DER value at offset {} (needs {} bytes, has {})".format(
                offset, length, len(data) - cursor
            )
        )
    value = data[cursor:end]
    children: Tuple[Node, ...] = ()
    if constructed:
        parsed: List[Node] = []
        inner = cursor
        while inner < end:
            child, inner = _parse_node(data, inner, depth + 1)
            parsed.append(child)
        if inner != end:
            raise DerError("constructed DER value overruns its length at offset {}".format(offset))
        children = tuple(parsed)
    return Node(tag_class, constructed, number, value, children, offset), end


def parse_der(data: bytes) -> Node:
    """Parse one complete DER value; trailing bytes are an error."""

    node, end = _parse_node(data, 0, 0)
    if end != len(data):
        raise DerError("trailing data after DER value at offset {}".format(end))
    return node


def is_universal(node: Node, number: int) -> bool:
    return node.tag_class == 0 and node.number == number


def expect(node: Node, number: int, what: str) -> Node:
    if not is_universal(node, number):
        raise DerError("expected {} but found tag {}".format(what, describe_tag(node)))
    return node


def describe_tag(node: Node) -> str:
    names = {0: "universal", 1: "application", 2: "context", 3: "private"}
    return "{} {}".format(names.get(node.tag_class, "?"), node.number)


def decode_oid(value: bytes) -> str:
    """Decode the contents of an OBJECT IDENTIFIER into dotted form."""

    if not value:
        raise DerError("empty OBJECT IDENTIFIER")
    subidentifiers: List[int] = []
    current = 0
    started = False
    for byte in value:
        current = (current << 7) | (byte & 0x7F)
        started = True
        if not byte & 0x80:
            subidentifiers.append(current)
            current = 0
            started = False
    if started:
        raise DerError("truncated OBJECT IDENTIFIER")
    first = subidentifiers[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    arcs.extend(subidentifiers[1:])
    return ".".join(str(arc) for arc in arcs)


def node_oid(node: Node) -> str:
    expect(node, 6, "OBJECT IDENTIFIER")
    return decode_oid(node.value)


def oid_name(oid: str) -> str:
    return OID_NAMES.get(oid, "OID:" + oid)


def decode_string(node: Node) -> str:
    """Decode the common ASN.1 string types into text."""

    if node.tag_class != 0:
        return "(unsupported)"
    if node.number == 12:
        return node.value.decode("utf-8", errors="replace")
    if node.number in (18, 19, 22, 26):
        return node.value.decode("ascii", errors="replace")
    if node.number == 20:
        return node.value.decode("latin-1", errors="replace")
    if node.number == 30:
        return node.value.decode("utf-16-be", errors="replace")
    if node.number == 28:
        return node.value.decode("utf-32-be", errors="replace")
    return node.value.hex()


def int_from_node(node: Node) -> int:
    expect(node, 2, "INTEGER")
    if not node.value:
        raise DerError("empty INTEGER")
    return int.from_bytes(node.value, "big", signed=True)


def name_attributes(node: Node) -> List[Tuple[str, str]]:
    """Return ``(oid, value)`` pairs from an X.501 Name in encoding order."""

    expect(node, 16, "Name SEQUENCE")
    result: List[Tuple[str, str]] = []
    for rdn in node.children:
        expect(rdn, 17, "RelativeDistinguishedName SET")
        for attribute in rdn.children:
            expect(attribute, 16, "AttributeTypeAndValue SEQUENCE")
            if len(attribute.children) != 2:
                raise DerError("malformed AttributeTypeAndValue")
            oid = node_oid(attribute.children[0])
            result.append((oid, decode_string(attribute.children[1])))
    return result


def common_name(node: Node) -> Optional[str]:
    for oid, value in name_attributes(node):
        if oid == "2.5.4.3":
            return value
    return None


def name_to_string(node: Node) -> str:
    """Use the CN when present, otherwise join the attribute values."""

    attributes = name_attributes(node)
    for oid, value in attributes:
        if oid == "2.5.4.3":
            return value
    return ", ".join(value for _, value in attributes) or "(empty)"
