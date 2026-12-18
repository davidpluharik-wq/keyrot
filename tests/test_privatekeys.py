from __future__ import annotations

import unittest

from keyrot.der import PemBlock, parse_pem_blocks
from keyrot.errors import DerError
from keyrot.privatekeys import PRIVATE_KEY_LABELS, parse_private_key_block
from keyrot.sshkeys import fingerprint_blob
from tests.support import (
    alg,
    bitstring,
    context,
    example,
    integer,
    null,
    octet,
    oid,
    pem,
    seq,
    ssh_ed25519_blob,
    ssh_mpint,
    ssh_rsa_blob,
    ssh_string,
    ssh_string_text,
)

CHECK = b"\x12\x34\x56\x78"


def openssh(cipher: str, blob: bytes, private: bytes = b"") -> bytes:
    body = b"openssh-key-v1\x00"
    body += ssh_string_text(cipher) + ssh_string_text("none") + ssh_string(b"")
    body += (1).to_bytes(4, "big") + ssh_string(blob)
    if cipher == "none":
        body += ssh_string(private)
    return pem("OPENSSH PRIVATE KEY", body)


def openssh_private(check: bytes = CHECK, key_type: str = "ssh-ed25519") -> bytes:
    return check + check + ssh_string_text(key_type) + ssh_string(b"\x01" * 32)


def block(label: str, der: bytes, headers: dict = None) -> PemBlock:
    return PemBlock(label=label, headers=dict(headers or {}), body=der, line=4)


def parse_block(item: PemBlock, mode: str = "0600"):
    return parse_private_key_block(item, "key.pem", mode)


class RealPrivateKeyTests(unittest.TestCase):
    def test_weak_rsa_pkcs1_fixture(self):
        items = parse_pem_blocks(example("root/keys/weak-rsa.pem"))
        self.assertEqual([item.label for item in items], ["RSA PRIVATE KEY"])
        key = parse_block(items[0], "0644")
        self.assertEqual(key.pem_type, "RSA PRIVATE KEY")
        self.assertEqual(key.key_algorithm, "RSA")
        self.assertEqual(key.key_bits, 1024)
        self.assertEqual(key.curve, "")
        self.assertTrue(key.weak)
        self.assertFalse(key.encrypted)
        self.assertEqual(key.mode, "0644")
        self.assertFalse(key.exposed)
        self.assertEqual(key.path, "key.pem")
        self.assertEqual(key.line, 1)
        self.assertTrue(key.fingerprint.startswith("SHA256:"))

    def test_bundle_ec_key(self):
        items = parse_pem_blocks(example("root/keys/bundle.pem"))
        private = [item for item in items if item.label in PRIVATE_KEY_LABELS]
        self.assertEqual(len(private), 1)
        key = parse_block(private[0], "0644")
        self.assertEqual(key.pem_type, "EC PRIVATE KEY")
        self.assertEqual(key.key_algorithm, "EC")
        self.assertEqual(key.key_bits, 256)
        self.assertEqual(key.curve, "prime256v1")
        self.assertFalse(key.weak)
        self.assertFalse(key.encrypted)
        self.assertGreater(key.line, 1)


class Pkcs1AndSec1Tests(unittest.TestCase):
    def test_rsa_pkcs1_sizes(self):
        for bits, weak in ((1024, True), (2048, False), (4096, False)):
            with self.subTest(bits=bits):
                der = seq(integer(0), integer((1 << (bits - 1)) | 1), integer(65537))
                key = parse_block(block("RSA PRIVATE KEY", der))
                self.assertEqual(key.key_algorithm, "RSA")
                self.assertEqual(key.key_bits, bits)
                self.assertEqual(key.weak, weak)
                self.assertFalse(key.encrypted)

    def test_rsa_pkcs1_malformed(self):
        for der in (
            seq(integer(0)),
            seq(integer(0), integer(3)),
            integer(1),
            seq(integer(0), integer(3), integer(5), b"\x01"),
        ):
            with self.subTest(der=der.hex()):
                with self.assertRaises(DerError):
                    parse_block(block("RSA PRIVATE KEY", der))

    def test_dsa_traditional(self):
        p = (1 << 1023) | 1
        der = seq(
            integer(0), integer(p), integer((1 << 159) | 1), integer(2), integer(3), integer(4)
        )
        key = parse_block(block("DSA PRIVATE KEY", der))
        self.assertEqual(key.key_algorithm, "DSA")
        self.assertEqual(key.key_bits, 1024)
        self.assertTrue(key.weak)
        with self.assertRaises(DerError):
            parse_block(block("DSA PRIVATE KEY", seq(integer(0), integer(p))))

    def test_ec_sec1_curves(self):
        cases = [
            ("1.3.132.0.34", "secp384r1", 384, False),
            ("1.3.132.0.33", "secp224r1", 224, True),
            ("1.2.840.10045.3.1.7", "prime256v1", 256, False),
        ]
        for curve_oid, curve, bits, weak in cases:
            with self.subTest(curve=curve):
                der = seq(
                    integer(1),
                    octet(b"\x01" * 32),
                    context(0, oid(curve_oid), constructed=True),
                    context(1, bitstring(b"\x04" + b"\x02" * 64), constructed=True),
                )
                key = parse_block(block("EC PRIVATE KEY", der))
                self.assertEqual(key.key_algorithm, "EC")
                self.assertEqual(key.key_bits, bits)
                self.assertEqual(key.curve, curve)
                self.assertEqual(key.weak, weak)

    def test_ec_sec1_without_params(self):
        der = seq(integer(1), octet(b"\x01" * 32))
        key = parse_block(block("EC PRIVATE KEY", der))
        self.assertEqual(key.curve, "")
        self.assertIsNone(key.key_bits)
        self.assertFalse(key.weak)

    def test_ec_sec1_unknown_curve_and_malformed(self):
        der = seq(integer(1), octet(b"\x01"), context(0, oid("1.2.3.4"), constructed=True))
        key = parse_block(block("EC PRIVATE KEY", der))
        self.assertEqual(key.curve, "1.2.3.4")
        self.assertIsNone(key.key_bits)
        with self.assertRaises(DerError):
            parse_block(block("EC PRIVATE KEY", seq(integer(1))))
        with self.assertRaises(DerError):
            parse_block(block("EC PRIVATE KEY", integer(1)))


class Pkcs8Tests(unittest.TestCase):
    def test_rsa_pkcs8(self):
        inner = seq(integer(0), integer((1 << 1023) | 1), integer(65537))
        der = seq(integer(0), alg("1.2.840.113549.1.1.1", null()), octet(inner))
        key = parse_block(block("PRIVATE KEY", der))
        self.assertEqual(key.key_algorithm, "RSA")
        self.assertEqual(key.key_bits, 1024)
        self.assertTrue(key.weak)
        self.assertFalse(key.encrypted)

    def test_ec_pkcs8_uses_outer_curve(self):
        inner = seq(
            integer(1),
            octet(b"\x01" * 32),
            context(0, oid("1.2.840.10045.3.1.7"), constructed=True),
        )
        der = seq(
            integer(0),
            alg("1.2.840.10045.2.1", oid("1.3.132.0.34")),
            octet(inner),
        )
        key = parse_block(block("PRIVATE KEY", der))
        self.assertEqual(key.key_algorithm, "EC")
        self.assertEqual(key.curve, "secp384r1")
        self.assertEqual(key.key_bits, 384)
        self.assertFalse(key.weak)

    def test_ec_pkcs8_falls_back_to_inner_curve(self):
        inner = seq(
            integer(1),
            octet(b"\x01" * 32),
            context(0, oid("1.2.840.10045.3.1.1"), constructed=True),
        )
        der = seq(integer(0), alg("1.2.840.10045.2.1"), octet(inner))
        key = parse_block(block("PRIVATE KEY", der))
        self.assertEqual(key.curve, "prime192v1")
        self.assertEqual(key.key_bits, 192)
        self.assertTrue(key.weak)

    def test_dsa_pkcs8(self):
        inner = seq(
            integer(0),
            integer((1 << 2047) | 1),
            integer((1 << 159) | 1),
            integer(2),
            integer(3),
            integer(4),
        )
        der = seq(integer(0), alg("1.2.840.10040.4.1"), octet(inner))
        key = parse_block(block("PRIVATE KEY", der))
        self.assertEqual(key.key_algorithm, "DSA")
        self.assertEqual(key.key_bits, 2048)
        self.assertFalse(key.weak)

    def test_eddsa_pkcs8(self):
        for curve_oid, name, bits in (
            ("1.3.101.112", "Ed25519", 256),
            ("1.3.101.113", "Ed448", 456),
        ):
            with self.subTest(name=name):
                der = seq(integer(0), alg(curve_oid), octet(octet(b"\x01" * 32)))
                key = parse_block(block("PRIVATE KEY", der))
                self.assertEqual(key.key_algorithm, name)
                self.assertEqual(key.key_bits, bits)
                self.assertFalse(key.weak)

    def test_unknown_pkcs8_algorithm(self):
        der = seq(integer(0), alg("1.2.3.4.5"), octet(b"\x01"))
        key = parse_block(block("PRIVATE KEY", der))
        self.assertEqual(key.key_algorithm, "OID:1.2.3.4.5")
        self.assertIsNone(key.key_bits)
        self.assertFalse(key.weak)

    def test_malformed_pkcs8(self):
        for der in (
            seq(integer(0)),
            seq(integer(0), seq(), octet(b"")),
            seq(integer(0), alg("1.2.840.113549.1.1.1"), integer(1)),
            seq(integer(0), alg("1.2.840.113549.1.1.1"), octet(integer(1))),
        ):
            with self.subTest(der=der.hex()):
                with self.assertRaises(DerError):
                    parse_block(block("PRIVATE KEY", der))


class EncryptedPrivateKeyTests(unittest.TestCase):
    def test_encrypted_pkcs8_label(self):
        key = parse_block(block("ENCRYPTED PRIVATE KEY", b"\x30\x00"))
        self.assertEqual(key.pem_type, "ENCRYPTED PRIVATE KEY")
        self.assertEqual(key.key_algorithm, "encrypted")
        self.assertIsNone(key.key_bits)
        self.assertTrue(key.encrypted)
        self.assertFalse(key.weak)

    def test_legacy_encrypted_labels(self):
        cases = {
            "RSA PRIVATE KEY": "RSA",
            "EC PRIVATE KEY": "EC",
            "DSA PRIVATE KEY": "DSA",
            "PRIVATE KEY": "encrypted",
        }
        for label, algorithm in cases.items():
            with self.subTest(label=label):
                item = block(
                    label, b"ciphertext", {"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"}
                )
                key = parse_block(item)
                self.assertTrue(key.encrypted)
                self.assertEqual(key.key_algorithm, algorithm)
                self.assertIsNone(key.key_bits)
                self.assertFalse(key.weak)
                self.assertTrue(key.fingerprint.startswith("SHA256:"))

    def test_only_one_header_is_enough(self):
        item = block("RSA PRIVATE KEY", b"ciphertext", {"DEK-Info": "AES-256-CBC,11"})
        self.assertTrue(parse_block(item).encrypted)

    def test_unsupported_label_is_rejected(self):
        with self.assertRaises(DerError) as caught:
            parse_block(block("EC PARAMETERS", b"\x30\x00"))
        self.assertIn("unsupported private key block", str(caught.exception))


class OpenSshPrivateKeyTests(unittest.TestCase):
    def test_unencrypted_ed25519(self):
        blob = ssh_ed25519_blob()
        text = openssh("none", blob, openssh_private())
        items = parse_pem_blocks(text)
        key = parse_block(items[0])
        self.assertEqual(key.pem_type, "OPENSSH PRIVATE KEY")
        self.assertEqual(key.key_algorithm, "Ed25519")
        self.assertEqual(key.key_bits, 256)
        self.assertFalse(key.encrypted)
        self.assertFalse(key.weak)
        self.assertEqual(key.fingerprint, fingerprint_blob(blob))

    def test_unencrypted_weak_rsa(self):
        blob = ssh_rsa_blob(1024)
        private = (
            CHECK
            + CHECK
            + ssh_string_text("ssh-rsa")
            + ssh_mpint(65537)
            + ssh_mpint((1 << 1023) | 1)
        )
        key = parse_block(parse_pem_blocks(openssh("none", blob, private))[0])
        self.assertEqual(key.key_algorithm, "RSA")
        self.assertEqual(key.key_bits, 1024)
        self.assertTrue(key.weak)
        self.assertFalse(key.encrypted)

    def test_encrypted_openssh_key_uses_public_blob(self):
        blob = ssh_rsa_blob(2048)
        text = openssh("aes256-ctr", blob)
        key = parse_block(parse_pem_blocks(text)[0])
        self.assertTrue(key.encrypted)
        self.assertEqual(key.key_algorithm, "RSA")
        self.assertEqual(key.key_bits, 2048)
        self.assertFalse(key.weak)
        self.assertEqual(key.fingerprint, fingerprint_blob(blob))

    def test_check_value_mismatch(self):
        blob = ssh_ed25519_blob()
        private = b"\x00\x00\x00\x01" + b"\x00\x00\x00\x02" + ssh_string_text("ssh-ed25519")
        with self.assertRaises(DerError) as caught:
            parse_block(parse_pem_blocks(openssh("none", blob, private))[0])
        self.assertIn("check values differ", str(caught.exception))

    def test_private_type_must_match_public_blob(self):
        blob = ssh_ed25519_blob()
        private = openssh_private(key_type="ssh-rsa")
        with self.assertRaises(DerError) as caught:
            parse_block(parse_pem_blocks(openssh("none", blob, private))[0])
        self.assertIn("does not match its public key", str(caught.exception))

    def test_bad_magic_and_truncation(self):
        for body in (b"not-openssh", b"openssh-key-v1\x00\x00\x00"):
            with self.subTest(body=body):
                with self.assertRaises(DerError):
                    parse_block(block("OPENSSH PRIVATE KEY", body))

    def test_invalid_key_count(self):
        base = (
            b"openssh-key-v1\x00"
            + ssh_string_text("none")
            + ssh_string_text("none")
            + ssh_string(b"")
        )
        for count in (0, 65, 0xFFFFFFFF):
            with self.subTest(count=count):
                body = base + count.to_bytes(4, "big")
                with self.assertRaises(DerError):
                    parse_block(block("OPENSSH PRIVATE KEY", body))

    def test_truncated_public_key_section_and_private_section(self):
        blob = ssh_ed25519_blob()
        base = (
            b"openssh-key-v1\x00"
            + ssh_string_text("none")
            + ssh_string_text("none")
            + ssh_string(b"")
        )
        no_blob = base + (1).to_bytes(4, "big")
        with self.assertRaises(DerError):
            parse_block(block("OPENSSH PRIVATE KEY", no_blob))
        missing_private = base + (1).to_bytes(4, "big") + ssh_string(blob)
        with self.assertRaises(DerError):
            parse_block(block("OPENSSH PRIVATE KEY", missing_private))

    def test_invalid_public_blob_in_openssh_key(self):
        body = (
            b"openssh-key-v1\x00"
            + ssh_string_text("none")
            + ssh_string_text("none")
            + ssh_string(b"")
            + (1).to_bytes(4, "big")
            + ssh_string(b"\x00\x00\x00\x03abc")
        )
        with self.assertRaises(DerError):
            parse_block(block("OPENSSH PRIVATE KEY", body))

    def test_non_ascii_declared_type_in_private_section(self):
        private = CHECK + CHECK + ssh_string(b"\xff\xfe")
        with self.assertRaises(DerError):
            parse_block(parse_pem_blocks(openssh("none", ssh_ed25519_blob(), private))[0])


if __name__ == "__main__":
    unittest.main()
