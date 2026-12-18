from __future__ import annotations

import base64
import hashlib
import unittest
from datetime import datetime, timezone

from keyrot.certs import (
    curve_bits,
    curve_name,
    fingerprint_der,
    is_weak_key,
    parse_certificate_block,
    parse_certificate_der,
    parse_certificates,
)
from keyrot.der import parse_pem_blocks
from keyrot.errors import DerError
from tests.support import (
    alg,
    bitstring,
    certificate,
    dsa_spki,
    ec_spki,
    ed25519_spki,
    example,
    extension,
    integer,
    octet,
    oid,
    pem,
    rsa_spki,
    seq,
    tlv,
    utctime,
    utf8,
)


def parse(der: bytes):
    return parse_certificate_der(der, "cert.pem", 1)


class RealCertificateTests(unittest.TestCase):
    def test_clean_rsa_certificate(self):
        cert = parse_certificates(
            parse_pem_blocks(example("clean/certs/leaf-rsa.pem")), "leaf-rsa.pem"
        )[0]
        self.assertEqual(cert.subject, "clean.example")
        self.assertEqual(cert.issuer, "clean.example")
        self.assertEqual(cert.key_algorithm, "RSA")
        self.assertEqual(cert.key_bits, 2048)
        self.assertEqual(cert.curve, "")
        self.assertEqual(cert.signature_algorithm, "sha256WithRSAEncryption")
        self.assertFalse(cert.weak_key)
        self.assertFalse(cert.weak_signature)
        self.assertEqual(cert.sans, ("clean.example", "www.clean.example"))
        self.assertEqual(cert.not_before, datetime(2026, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(cert.not_after, datetime(2031, 1, 1, tzinfo=timezone.utc))
        self.assertTrue(cert.fingerprint.startswith("SHA256:"))
        self.assertNotIn("=", cert.fingerprint)
        self.assertEqual(len(cert.serial) % 2, 0)

    def test_clean_ec_certificate(self):
        cert = parse_certificates(
            parse_pem_blocks(example("clean/certs/leaf-ec.pem")), "leaf-ec.pem"
        )[0]
        self.assertEqual(cert.key_algorithm, "EC")
        self.assertEqual(cert.key_bits, 256)
        self.assertEqual(cert.curve, "prime256v1")
        self.assertEqual(cert.signature_algorithm, "ecdsa-with-SHA256")
        self.assertFalse(cert.weak_key)
        self.assertEqual(cert.sans, ())

    def test_real_weak_fixtures(self):
        weak_key = parse_certificates(
            parse_pem_blocks(example("root/certs/weak-key.pem")), "weak-key.pem"
        )[0]
        self.assertTrue(weak_key.weak_key)
        self.assertFalse(weak_key.weak_signature)
        self.assertEqual(weak_key.key_bits, 1024)
        weak_sig = parse_certificates(
            parse_pem_blocks(example("root/certs/weak-signature.pem")), "weak-signature.pem"
        )[0]
        self.assertFalse(weak_sig.weak_key)
        self.assertTrue(weak_sig.weak_signature)
        self.assertEqual(weak_sig.signature_algorithm, "sha1WithRSAEncryption")

    def test_bundle_file_has_certificate_at_line_one(self):
        blocks = parse_pem_blocks(example("root/keys/bundle.pem"))
        certs = parse_certificates(blocks, "bundle.pem")
        self.assertEqual(len(certs), 1)
        self.assertEqual(certs[0].line, 1)
        self.assertEqual(certs[0].subject, "bundle.example")


class KeyStrengthTests(unittest.TestCase):
    def test_rsa_threshold(self):
        self.assertTrue(parse(certificate(spki=rsa_spki(1024))).weak_key)
        self.assertTrue(parse(certificate(spki=rsa_spki(2047))).weak_key)
        self.assertFalse(parse(certificate(spki=rsa_spki(2048))).weak_key)
        self.assertFalse(parse(certificate(spki=rsa_spki(4096))).weak_key)
        self.assertEqual(parse(certificate(spki=rsa_spki(3072))).key_bits, 3072)

    def test_dsa_threshold(self):
        self.assertTrue(parse(certificate(spki=dsa_spki(1024))).weak_key)
        self.assertFalse(parse(certificate(spki=dsa_spki(2048))).weak_key)
        self.assertEqual(parse(certificate(spki=dsa_spki(2048))).key_algorithm, "DSA")
        fallback = seq(alg("1.2.840.10040.4.1"), bitstring(integer(3)))
        cert = parse(certificate(spki=fallback))
        self.assertEqual(cert.key_bits, 2)
        self.assertTrue(cert.weak_key)

    def test_ec_curves(self):
        weak = {
            "1.2.840.10045.3.1.1": ("prime192v1", 192),
            "1.3.132.0.33": ("secp224r1", 224),
        }
        strong = {
            "1.2.840.10045.3.1.7": ("prime256v1", 256),
            "1.3.132.0.34": ("secp384r1", 384),
            "1.3.132.0.35": ("secp521r1", 521),
        }
        for curve_oid, (name, bits) in weak.items():
            with self.subTest(curve=name):
                cert = parse(certificate(spki=ec_spki(curve_oid)))
                self.assertEqual(cert.curve, name)
                self.assertEqual(cert.key_bits, bits)
                self.assertTrue(cert.weak_key)
        for curve_oid, (name, bits) in strong.items():
            with self.subTest(curve=name):
                cert = parse(certificate(spki=ec_spki(curve_oid)))
                self.assertEqual(cert.curve, name)
                self.assertEqual(cert.key_bits, bits)
                self.assertFalse(cert.weak_key)

    def test_unknown_and_explicit_ec_curves(self):
        unknown = parse(certificate(spki=ec_spki("1.2.3.4.5")))
        self.assertEqual(unknown.curve, "1.2.3.4.5")
        self.assertIsNone(unknown.key_bits)
        self.assertFalse(unknown.weak_key)
        explicit = seq(alg("1.2.840.10045.2.1", seq(integer(1))), bitstring(b"\x04" + b"\x00" * 8))
        cert = parse(certificate(spki=explicit))
        self.assertEqual(cert.curve, "explicit")
        self.assertIsNone(cert.key_bits)
        self.assertFalse(cert.weak_key)

    def test_eddsa_keys(self):
        ed = parse(certificate(spki=ed25519_spki()))
        self.assertEqual(ed.key_algorithm, "Ed25519")
        self.assertEqual(ed.key_bits, 256)
        self.assertFalse(ed.weak_key)
        ed448 = seq(alg("1.3.101.113"), bitstring(b"\x44" * 57))
        cert = parse(certificate(spki=ed448))
        self.assertEqual(cert.key_algorithm, "Ed448")
        self.assertEqual(cert.key_bits, 456)
        self.assertFalse(cert.weak_key)

    def test_unknown_key_algorithm(self):
        spki = seq(alg("1.2.3.4.6"), bitstring(b"abc"))
        cert = parse(certificate(spki=spki))
        self.assertEqual(cert.key_algorithm, "OID:1.2.3.4.6")
        self.assertIsNone(cert.key_bits)
        self.assertFalse(cert.weak_key)

    def test_helper_functions(self):
        self.assertTrue(is_weak_key("RSA", 1024, ""))
        self.assertFalse(is_weak_key("RSA", 2048, ""))
        self.assertFalse(is_weak_key("RSA", None, ""))
        self.assertTrue(is_weak_key("DSA", 1024, ""))
        self.assertTrue(is_weak_key("DSA", None, ""))
        self.assertTrue(is_weak_key("EC", 256, "prime192v1"))
        self.assertFalse(is_weak_key("EC", 256, "prime256v1"))
        self.assertEqual(curve_name("1.2.840.10045.3.1.7"), "prime256v1")
        self.assertEqual(curve_name("9.9.9"), "9.9.9")
        self.assertEqual(curve_bits("secp384r1"), 384)
        self.assertIsNone(curve_bits("unknown"))


class SignatureTests(unittest.TestCase):
    def test_weak_signature_oids(self):
        weak = {
            "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
            "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
            "1.2.840.10040.4.3": "dsa-with-sha1",
            "1.2.840.10045.4.1": "ecdsa-with-SHA1",
        }
        for signature_oid, name in weak.items():
            with self.subTest(name=name):
                cert = parse(certificate(sig_oid=signature_oid))
                self.assertTrue(cert.weak_signature)
                self.assertEqual(cert.signature_algorithm, name)

    def test_strong_signature_oids(self):
        for signature_oid, name in {
            "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
            "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
            "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
            "1.3.101.112": "Ed25519",
        }.items():
            with self.subTest(name=name):
                cert = parse(certificate(sig_oid=signature_oid))
                self.assertFalse(cert.weak_signature)
                self.assertEqual(cert.signature_algorithm, name)

    def test_outer_signature_algorithm_wins(self):
        outer_strong = parse(
            certificate(sig_oid="1.2.840.113549.1.1.11", inner_sig_oid="1.2.840.113549.1.1.5")
        )
        self.assertFalse(outer_strong.weak_signature)
        outer_weak = parse(
            certificate(sig_oid="1.2.840.113549.1.1.5", inner_sig_oid="1.2.840.113549.1.1.11")
        )
        self.assertTrue(outer_weak.weak_signature)

    def test_unknown_signature_oid(self):
        cert = parse(certificate(sig_oid="1.2.3.4.5.6"))
        self.assertEqual(cert.signature_algorithm, "OID:1.2.3.4.5.6")
        self.assertFalse(cert.weak_signature)


class ValidityAndNameTests(unittest.TestCase):
    def test_utctime_and_generalized_time(self):
        cert = parse(certificate(not_before="260101000000Z", not_after="20310101000000Z"))
        self.assertEqual(cert.not_before, datetime(2026, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(cert.not_after, datetime(2031, 1, 1, tzinfo=timezone.utc))

    def test_generalized_time_before_not_after(self):
        cert = parse(certificate(not_before="20260101000000Z", not_after="20270101000000Z"))
        self.assertEqual(cert.not_before.year, 2026)

    def test_subject_and_issuer_differ(self):
        cert = parse(certificate(subject="leaf.example", issuer="ca.example"))
        self.assertEqual(cert.subject, "leaf.example")
        self.assertEqual(cert.issuer, "ca.example")

    def test_serial_formatting(self):
        self.assertEqual(parse(certificate(serial=0)).serial, "00")
        self.assertEqual(parse(certificate(serial=15)).serial, "0F")
        self.assertEqual(parse(certificate(serial=255)).serial, "FF")
        self.assertEqual(parse(certificate(serial=256)).serial, "0100")


class SanTests(unittest.TestCase):
    def test_san_types(self):
        cert = parse(
            certificate(
                sans=[
                    (2, b"one.example"),
                    (2, b"two.example"),
                    (6, b"https://one.example/path"),
                    (1, b"ops@example.test"),
                    (7, b"\xc0\x00\x02\x0a"),
                    (7, bytes(range(16))),
                    (4, seq(utf8("ignored"))),
                    (0, b"othername"),
                    (8, b"\x2a\x00\x00\x01"),
                ]
            )
        )
        self.assertEqual(
            cert.sans,
            (
                "one.example",
                "two.example",
                "https://one.example/path",
                "ops@example.test",
                "192.0.2.10",
                "0001:0203:0405:0607:0809:0a0b:0c0d:0e0f",
            ),
        )

    def test_critical_san_extension_with_critical_flag(self):
        der_value = seq(tlv_ctx_dns("critical.example"))
        cert = parse(certificate(extensions=[extension("2.5.29.17", der_value, critical=True)]))
        self.assertEqual(cert.sans, ("critical.example",))

    def test_sans_combined_with_other_extensions(self):
        cert = parse(
            certificate(
                sans=[(2, b"sans.example")],
                extensions=[extension("2.5.29.19", seq(), critical=True)],
            )
        )
        self.assertEqual(cert.sans, ("sans.example",))

    def test_other_extensions_only(self):
        cert = parse(certificate(extensions=[extension("2.5.29.19", seq())]))
        self.assertEqual(cert.sans, ())


def tlv_ctx_dns(text: str) -> bytes:
    from tests.support import context

    return context(2, text.encode("ascii"))


class FingerprintTests(unittest.TestCase):
    def test_fingerprint_is_sha256_without_padding(self):
        der = certificate()
        expected = "SHA256:" + base64.b64encode(hashlib.sha256(der).digest()).decode(
            "ascii"
        ).rstrip("=")
        self.assertEqual(fingerprint_der(der), expected)
        self.assertEqual(parse(der).fingerprint, expected)

    def test_fingerprint_changes_with_der(self):
        first = parse(certificate(serial=1)).fingerprint
        second = parse(certificate(serial=2)).fingerprint
        self.assertNotEqual(first, second)


class MalformedCertificateTests(unittest.TestCase):
    def test_wrong_root_and_field_count(self):
        for der in (integer(1), seq(integer(1)), seq(seq(), alg("1.2.3"), bitstring(b""), seq())):
            with self.subTest(der=der.hex()):
                with self.assertRaises(DerError):
                    parse(der)

    def test_too_few_tbs_fields(self):
        tbs = seq(integer(1), alg("1.2.3"), seq(), seq())
        with self.assertRaises(DerError):
            parse(seq(tbs, alg("1.2.3"), bitstring(b"")))

    def test_bad_validity(self):
        tbs = seq(
            integer(1),
            alg("1.2.3"),
            seq(),
            seq(integer(5), integer(6)),
            seq(),
            rsa_spki(),
        )
        with self.assertRaises(DerError):
            parse(seq(tbs, alg("1.2.3"), bitstring(b"")))
        bad_time = seq(seq(utctime("bad"), utctime("260101000000Z")), seq(), rsa_spki())
        tbs2 = seq(integer(1), alg("1.2.3"), seq(), bad_time, seq(), rsa_spki())
        with self.assertRaises(DerError):
            parse(seq(tbs2, alg("1.2.3"), bitstring(b"")))
        wrong_tag = seq(integer(1), utctime("260101000000Z"))
        tbs3 = seq(integer(1), alg("1.2.3"), seq(), wrong_tag, seq(), rsa_spki())
        with self.assertRaises(DerError) as caught:
            parse(seq(tbs3, alg("1.2.3"), bitstring(b"")))
        self.assertIn("UTCTime or GeneralizedTime", str(caught.exception))

    def test_bad_spki(self):
        cases = [
            seq(integer(1)),
            seq(alg("1.2.3"), integer(1)),
            seq(alg("1.2.3"), tlv(0x03, b"")),
            seq(alg("1.2.3"), tlv(0x03, b"\x01\x00")),
            seq(alg("1.2.840.113549.1.1.1"), bitstring(b"\x01\x02")),
            seq(alg("1.2.840.113549.1.1.1"), bitstring(seq(integer(5)))),
            seq(seq(), bitstring(b"\x00")),
            seq(alg("1.2.840.113549.1.1.1"), tlv(0x03, b"\x01\x00")),
        ]
        for spki in cases:
            with self.subTest(spki=spki.hex()):
                with self.assertRaises(DerError):
                    parse(certificate(spki=spki))

    def test_bad_extensions(self):
        # [3] wrapper must hold exactly one sequence.
        base = [
            integer(1),
            alg("1.2.3"),
            seq(),
            seq(utctime("260101000000Z"), utctime("270101000000Z")),
            seq(),
            rsa_spki(),
        ]
        for wrapper in (
            b"\xa3\x02\x30\x00" + b"",
            b"\xa3\x00",
        ):
            with self.subTest(wrapper=wrapper.hex()):
                tbs = seq(*base) + wrapper if wrapper != b"\xa3\x00" else seq(*(base + [wrapper]))
                with self.assertRaises(DerError):
                    parse(seq(tbs, alg("1.2.3"), bitstring(b"")))
        with self.assertRaises(DerError):
            parse(certificate(extensions=[octet(b"x")]))
        with self.assertRaises(DerError):
            parse(
                certificate(
                    extensions=[
                        seq(oid("2.5.29.17"), utf8("not-an-octet-string")),
                    ]
                )
            )
        with self.assertRaises(DerError):
            parse(
                certificate(
                    extensions=[
                        seq(oid("2.5.29.17"), octet(integer(1))),
                    ]
                )
            )
        # Non-context GeneralName entries are ignored rather than treated as an error.
        ignored = parse(
            certificate(
                extensions=[
                    seq(oid("2.5.29.17"), octet(seq(integer(1)))),
                ]
            )
        )
        self.assertEqual(ignored.sans, ())

    def test_short_signature_value_is_rejected(self):
        tbs = seq(
            integer(1),
            alg("1.2.3"),
            seq(),
            seq(utctime("260101000000Z"), utctime("270101000000Z")),
            seq(),
            rsa_spki(),
        )
        with self.assertRaises(DerError):
            parse(seq(tbs, alg("1.2.3"), integer(1)))

    def test_parse_block_uses_block_line(self):
        block = parse_pem_blocks("# intro\n" + pem("CERTIFICATE", certificate()))[0]
        cert = parse_certificate_block(block, "x.pem")
        self.assertEqual(cert.path, "x.pem")
        self.assertEqual(cert.line, 2)


if __name__ == "__main__":
    unittest.main()
