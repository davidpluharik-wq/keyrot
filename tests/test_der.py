from __future__ import annotations

import unittest

from keyrot.der import (
    MAX_DEPTH,
    decode_oid,
    decode_string,
    describe_tag,
    expect,
    int_from_node,
    is_universal,
    name_attributes,
    name_to_string,
    node_oid,
    oid_name,
    parse_der,
    parse_pem_blocks,
)
from keyrot.errors import DerError
from tests.support import (
    bitstring,
    certificate,
    integer,
    name,
    octet,
    oid,
    pem,
    printable,
    seq,
    set_of,
    tlv,
    utctime,
    utf8,
)


class PemBlockTests(unittest.TestCase):
    def test_single_block_has_label_body_and_line(self):
        der = certificate()
        blocks = parse_pem_blocks("# comment\n\n" + pem("CERTIFICATE", der))
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0].label, "CERTIFICATE")
        self.assertEqual(blocks[0].body, der)
        self.assertEqual(blocks[0].line, 3)
        self.assertEqual(blocks[0].headers, {})

    def test_multiple_blocks_and_headers(self):
        text = (
            "junk before\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "Proc-Type: 4,ENCRYPTED\n"
            "DEK-Info: AES-128-CBC,0011\n"
            "\n"
            "AQID\n"
            "-----END RSA PRIVATE KEY-----\n"
            "between\n" + pem("CERTIFICATE", b"\x30\x00") + "trailing\n"
        )
        blocks = parse_pem_blocks(text)
        self.assertEqual([block.label for block in blocks], ["RSA PRIVATE KEY", "CERTIFICATE"])
        self.assertEqual(blocks[0].body, b"\x01\x02\x03")
        self.assertEqual(blocks[0].headers["Proc-Type"], "4,ENCRYPTED")
        self.assertEqual(blocks[0].headers["DEK-Info"], "AES-128-CBC,0011")
        self.assertEqual(blocks[0].line, 2)
        self.assertEqual(blocks[1].line, 9)

    def test_unterminated_block_is_an_error(self):
        with self.assertRaises(DerError) as caught:
            parse_pem_blocks("-----BEGIN CERTIFICATE-----\nAQID\n")
        self.assertIn("unterminated PEM block CERTIFICATE", str(caught.exception))

    def test_mismatched_end_label_is_unterminated(self):
        with self.assertRaises(DerError):
            parse_pem_blocks("-----BEGIN CERTIFICATE-----\nAQID\n-----END PRIVATE KEY-----\n")

    def test_invalid_base64_is_an_error(self):
        with self.assertRaises(DerError) as caught:
            parse_pem_blocks(
                "-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n"
            )
        self.assertIn("invalid base64", str(caught.exception))

    def test_empty_block_is_an_error(self):
        with self.assertRaises(DerError) as caught:
            parse_pem_blocks("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n")
        self.assertIn("empty CERTIFICATE PEM block", str(caught.exception))

    def test_plain_text_has_no_blocks(self):
        self.assertEqual(parse_pem_blocks("hello\nworld\n"), [])


class DerReaderTests(unittest.TestCase):
    def test_seq_of_integers(self):
        node = parse_der(seq(integer(1), integer(256), integer(0)))
        self.assertTrue(isinstance(node.children, tuple))
        self.assertEqual(node.tag_class, 0)
        self.assertEqual(node.number, 16)
        self.assertEqual([int_from_node(child) for child in node.children], [1, 256, 0])

    def test_long_form_length(self):
        payload = b"x" * 300
        node = parse_der(octet(payload))
        self.assertEqual(node.value, payload)

    def test_constructed_context_node(self):
        node = parse_der(tlv(0xA0, integer(2) + integer(3)))
        self.assertEqual(node.tag_class, 2)
        self.assertTrue(node.constructed)
        self.assertEqual(node.number, 0)
        self.assertEqual([int_from_node(child) for child in node.children], [2, 3])

    def test_trailing_data_is_rejected(self):
        with self.assertRaises(DerError) as caught:
            parse_der(seq() + b"\x00")
        self.assertIn("trailing data", str(caught.exception))

    def test_truncated_header_and_value(self):
        for raw in (b"\x30", b"\x30\x05\x01\x02", b"\x02"):
            with self.subTest(raw=raw):
                with self.assertRaises(DerError):
                    parse_der(raw)

    def test_indefinite_length_is_rejected(self):
        with self.assertRaises(DerError) as caught:
            parse_der(b"\x30\x80\x00\x00")
        self.assertIn("indefinite length", str(caught.exception))

    def test_overlong_length_encoding_is_rejected(self):
        with self.assertRaises(DerError):
            parse_der(b"\x30\x85\x00\x00\x00\x00\x01\x00")

    def test_long_tag_number(self):
        # Multi-byte tag number: 31 followed by continuation bytes, then zero length.
        node = parse_der(b"\x1f\x81\x00\x00")
        self.assertEqual(node.number, 128)
        with self.assertRaises(DerError) as caught:
            parse_der(b"\x1f\x81")
        self.assertIn("truncated DER tag", str(caught.exception))
        with self.assertRaises(DerError):
            parse_der(b"\x1f\x81\x81\x81\x81\x81\x81\x00\x00")

    def test_deep_nesting_is_rejected(self):
        raw = b""
        for _ in range(MAX_DEPTH + 2):
            raw = tlv(0x30, raw)
        with self.assertRaises(DerError) as caught:
            parse_der(raw)
        self.assertIn("too deep", str(caught.exception))

    def test_constructed_child_overrun_is_rejected(self):
        # Length says one byte of content, which starts a child that needs two bytes.
        with self.assertRaises(DerError):
            parse_der(b"\x30\x01\x02")


class OidTests(unittest.TestCase):
    def test_decode_common_oids(self):
        self.assertEqual(decode_oid(oid("1.2.840.113549.1.1.11")[2:]), "1.2.840.113549.1.1.11")
        self.assertEqual(decode_oid(oid("2.5.29.17")[2:]), "2.5.29.17")
        self.assertEqual(decode_oid(oid("1.3.101.112")[2:]), "1.3.101.112")

    def test_first_arc_splits(self):
        self.assertEqual(decode_oid(b"\x00"), "0.0")
        self.assertEqual(decode_oid(b"\x27"), "0.39")
        self.assertEqual(decode_oid(b"\x28"), "1.0")
        self.assertEqual(decode_oid(b"\x50"), "2.0")
        self.assertEqual(decode_oid(b"\x88\x37\x03"), "2.999.3")

    def test_large_arc_uses_multiple_bytes(self):
        self.assertEqual(decode_oid(b"\x2a\x86\x48\x86\xf7\x0d"), "1.2.840.113549")

    def test_invalid_oid_values(self):
        for raw in (b"", b"\x2a\x86"):
            with self.subTest(raw=raw):
                with self.assertRaises(DerError):
                    decode_oid(raw)

    def test_node_oid_and_name(self):
        self.assertEqual(node_oid(parse_der(oid("2.5.4.3"))), "2.5.4.3")
        with self.assertRaises(DerError):
            node_oid(parse_der(integer(1)))
        self.assertEqual(oid_name("2.5.4.3"), "CN")
        self.assertEqual(oid_name("1.3.6.1.4.1.99999.1"), "OID:1.3.6.1.4.1.99999.1")


class StringAndNameTests(unittest.TestCase):
    def test_decode_string_types(self):
        self.assertEqual(decode_string(parse_der(utf8("héllo"))), "héllo")
        self.assertEqual(decode_string(parse_der(printable("hello"))), "hello")
        self.assertEqual(decode_string(parse_der(tlv(0x16, b"ia5"))), "ia5")
        self.assertEqual(decode_string(parse_der(tlv(0x14, b"latin\xe9"))), "latiné")
        self.assertEqual(decode_string(parse_der(tlv(0x1E, "hi".encode("utf-16-be")))), "hi")
        self.assertEqual(decode_string(parse_der(tlv(0x1C, "hi".encode("utf-32-be")))), "hi")
        self.assertEqual(decode_string(parse_der(tlv(0x02, b"\x01\x02"))), "0102")
        self.assertEqual(decode_string(parse_der(tlv(0x80, b"abc"))), "(unsupported)")

    def test_name_attributes_and_common_name(self):
        node = parse_der(
            seq(
                set_of(seq(oid("2.5.4.10"), utf8("Example Org"))),
                set_of(
                    seq(oid("2.5.4.3"), utf8("host.example")), seq(oid("2.5.4.6"), printable("CZ"))
                ),
            )
        )
        self.assertEqual(
            name_attributes(node),
            [("2.5.4.10", "Example Org"), ("2.5.4.3", "host.example"), ("2.5.4.6", "CZ")],
        )
        self.assertEqual(name_to_string(node), "host.example")

    def test_name_to_string_without_cn(self):
        node = parse_der(name([("2.5.4.10", "Org"), ("2.5.4.11", "Ops")]))
        self.assertEqual(name_to_string(node), "Org, Ops")
        empty = parse_der(seq())
        self.assertEqual(name_to_string(empty), "(empty)")

    def test_malformed_names_are_rejected(self):
        with self.assertRaises(DerError):
            name_attributes(parse_der(integer(1)))
        with self.assertRaises(DerError):
            name_attributes(parse_der(seq(integer(1))))
        with self.assertRaises(DerError):
            name_attributes(parse_der(seq(set_of(seq(oid("2.5.4.3"))))))


class IntegerAndTagTests(unittest.TestCase):
    def test_integer_values(self):
        self.assertEqual(int_from_node(parse_der(integer(0))), 0)
        self.assertEqual(int_from_node(parse_der(integer(127))), 127)
        self.assertEqual(int_from_node(parse_der(integer(128))), 128)
        self.assertEqual(int_from_node(parse_der(integer(65537))), 65537)
        self.assertEqual(int_from_node(parse_der(tlv(0x02, b"\xff"))), -1)
        self.assertEqual(int_from_node(parse_der(tlv(0x02, b"\x00\x80"))), 128)

    def test_invalid_integers(self):
        with self.assertRaises(DerError):
            int_from_node(parse_der(utf8("x")))
        with self.assertRaises(DerError):
            int_from_node(parse_der(tlv(0x02, b"")))

    def test_expect_and_describe_tag(self):
        node = parse_der(integer(1))
        self.assertTrue(is_universal(node, 2))
        self.assertFalse(is_universal(node, 4))
        self.assertIs(expect(node, 2, "INTEGER"), node)
        with self.assertRaises(DerError) as caught:
            expect(node, 4, "OCTET STRING")
        self.assertIn("expected OCTET STRING but found tag universal 2", str(caught.exception))
        self.assertEqual(describe_tag(parse_der(tlv(0xA0, b""))), "context 0")
        self.assertEqual(describe_tag(parse_der(tlv(0x40, b""))), "application 0")
        self.assertEqual(describe_tag(parse_der(tlv(0xC0, b""))), "private 0")

    def test_bitstring_and_octet_helpers_roundtrip(self):
        self.assertEqual(parse_der(bitstring(b"ab")).value, b"\x00ab")
        self.assertEqual(parse_der(octet(b"ab")).value, b"ab")
        self.assertEqual(parse_der(utctime("260101000000Z")).value, b"260101000000Z")


if __name__ == "__main__":
    unittest.main()
