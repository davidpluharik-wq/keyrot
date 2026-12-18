from __future__ import annotations

import base64
import hashlib
import unittest

from keyrot.errors import DerError
from keyrot.sshkeys import (
    find_key_start,
    fingerprint_blob,
    inspect_public_blob,
    known_key_type,
    looks_like_key_line,
    parse_authorized_key_line,
    tokenize_line,
)
from tests.support import (
    authorized_line,
    example,
    public_blob_b64,
    ssh_dss_blob,
    ssh_ecdsa_blob,
    ssh_ed25519_blob,
    ssh_mpint,
    ssh_rsa_blob,
    ssh_string,
    ssh_string_text,
)


class LineParsingTests(unittest.TestCase):
    def test_clean_example_file(self):
        lines = example("clean/ssh/authorized_keys").splitlines()
        first = parse_authorized_key_line(lines[1], "authorized_keys", 2)
        self.assertEqual(first.key_type, "ssh-ed25519")
        self.assertEqual(first.key_algorithm, "Ed25519")
        self.assertEqual(first.bits, 256)
        self.assertEqual(first.comment, "clean-ops@clean")
        self.assertEqual(first.options, 'from="10.0.0.0/8",no-pty')
        self.assertFalse(first.weak)
        self.assertEqual(first.fingerprint, "SHA256:yoNdICj383MxI5usAq/hgIb6r2XQ8DSE+XeZEZCeoG0")
        second = parse_authorized_key_line(lines[2], "authorized_keys", 3)
        self.assertEqual(second.key_type, "ssh-rsa")
        self.assertEqual(second.bits, 2048)
        self.assertEqual(second.options, "")
        self.assertEqual(second.comment, "clean-backup@clean")

    def test_rsa_line_with_options_and_comment(self):
        blob = ssh_rsa_blob()
        line = authorized_line(blob, comment="deploy key", options='from="10.0.0.0/8",no-pty')
        key = parse_authorized_key_line(line, "authorized_keys", 7)
        self.assertEqual(key.path, "authorized_keys")
        self.assertEqual(key.line, 7)
        self.assertEqual(key.options, 'from="10.0.0.0/8",no-pty')
        self.assertEqual(key.comment, "deploy key")
        self.assertEqual(key.fingerprint, fingerprint_blob(blob))
        self.assertEqual(key.bits, 2048)
        self.assertFalse(key.weak)

    def test_leading_whitespace_and_tabs(self):
        blob = ssh_ed25519_blob()
        line = "\t  " + authorized_line(blob, comment="tabbed")
        key = parse_authorized_key_line(line, "authorized_keys", 1)
        self.assertEqual(key.comment, "tabbed")
        self.assertEqual(key.options, "")

    def test_quoted_options_with_spaces_and_escaped_quotes(self):
        blob = ssh_ed25519_blob(b"\x07" * 32)
        data = public_blob_b64(blob)
        line = 'command="echo \\"hi there\\"",no-pty ssh-ed25519 {} ops'.format(data)
        key = parse_authorized_key_line(line, "authorized_keys", 1)
        self.assertIn('command="echo', key.options)
        self.assertEqual(key.comment, "ops")
        self.assertEqual(key.key_type, "ssh-ed25519")

    def test_option_containing_key_type_word_is_not_key_start(self):
        blob = ssh_ed25519_blob(b"\x08" * 32)
        line = 'command="ssh-rsa AAAA",no-pty ssh-ed25519 {} c'.format(public_blob_b64(blob))
        found = find_key_start(line)
        self.assertIsNotNone(found)
        self.assertEqual(found[0], "ssh-ed25519")
        key = parse_authorized_key_line(line, "authorized_keys", 1)
        self.assertEqual(key.options, 'command="ssh-rsa AAAA",no-pty')

    def test_empty_comment(self):
        key = parse_authorized_key_line(authorized_line(ssh_ed25519_blob()), "f", 1)
        self.assertEqual(key.comment, "")
        self.assertEqual(key.options, "")

    def test_multiple_spaces_between_fields(self):
        blob = ssh_ed25519_blob(b"\x09" * 32)
        line = "ssh-ed25519   {}   spaced comment".format(public_blob_b64(blob))
        key = parse_authorized_key_line(line, "f", 1)
        self.assertEqual(key.comment, "spaced comment")

    def test_looks_like_key_line(self):
        blob = ssh_ed25519_blob()
        self.assertTrue(looks_like_key_line(authorized_line(blob)))
        self.assertTrue(looks_like_key_line('from="10.0.0.0/8" ' + authorized_line(blob)))
        self.assertFalse(looks_like_key_line(""))
        self.assertFalse(looks_like_key_line("   "))
        self.assertFalse(looks_like_key_line("# ssh-ed25519 AAAA comment"))
        self.assertFalse(looks_like_key_line("hello world"))
        self.assertFalse(looks_like_key_line("ssh-rsa not-base64!!!"))
        self.assertFalse(looks_like_key_line("ssh-rsa"))
        # Valid base64 with a known key type looks like an entry; parsing then reports the damage.
        self.assertTrue(looks_like_key_line("ssh-rsa AAAA"))
        with self.assertRaises(DerError):
            parse_authorized_key_line("ssh-rsa AAAA", "f", 1)


class TokenizerTests(unittest.TestCase):
    def test_tokens_and_spans(self):
        tokens = tokenize_line('a="x y",b  c\td')
        self.assertEqual([token for token, _, _ in tokens], ['a="x y",b', "c", "d"])
        for token, start, end in tokens:
            self.assertEqual('a="x y",b  c\td'[start:end], token)

    def test_unterminated_quote_and_trailing_backslash(self):
        tokens = tokenize_line('command="unterminated rest')
        self.assertEqual(len(tokens), 1)
        tokens = tokenize_line("abc\\")
        self.assertEqual([token for token, _, _ in tokens], ["abc\\"])

    def test_tabs_and_empty_line(self):
        self.assertEqual(tokenize_line(" \t "), [])
        self.assertEqual([t for t, _, _ in tokenize_line("\ta\tb")], ["a", "b"])


class KeyTypeTests(unittest.TestCase):
    def test_known_key_types(self):
        for name in (
            "ssh-rsa",
            "ssh-dss",
            "ssh-ed25519",
            "ssh-ed448",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "sk-ssh-ed25519@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com",
            "ssh-rsa-cert-v01@openssh.com",
            "ssh-ed25519-cert-v01@openssh.com",
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        ):
            with self.subTest(name=name):
                self.assertTrue(known_key_type(name))
        for name in ("ssh-rsa-cert-v02@openssh.com", "ssh-foo", "", "ssh-ed25519-cert-v01"):
            with self.subTest(name=name):
                self.assertFalse(known_key_type(name))

    def test_rsa_sizes(self):
        strong = inspect_public_blob(ssh_rsa_blob(2048))
        self.assertEqual(strong, ("ssh-rsa", "RSA", 2048, False))
        weak = inspect_public_blob(ssh_rsa_blob(1024))
        self.assertEqual(weak, ("ssh-rsa", "RSA", 1024, True))
        key = parse_authorized_key_line(authorized_line(ssh_rsa_blob(1024)), "f", 1)
        self.assertTrue(key.weak)
        self.assertEqual(key.bits, 1024)

    def test_ed25519(self):
        result = inspect_public_blob(ssh_ed25519_blob())
        self.assertEqual(result, ("ssh-ed25519", "Ed25519", 256, False))

    def test_ed448(self):
        blob = ssh_string_text("ssh-ed448") + ssh_string(b"\x55" * 57)
        result = inspect_public_blob(blob)
        self.assertEqual(result, ("ssh-ed448", "Ed448", 456, False))
        bad = ssh_string_text("ssh-ed448") + ssh_string(b"\x55" * 32)
        with self.assertRaises(DerError):
            inspect_public_blob(bad)

    def test_ecdsa_curves(self):
        expected = {
            "nistp192": ("EC", 192, True),
            "nistp224": ("EC", 224, True),
            "nistp256": ("EC", 256, False),
            "nistp384": ("EC", 384, False),
            "nistp521": ("EC", 521, False),
        }
        for curve, (algorithm, bits, weak) in expected.items():
            with self.subTest(curve=curve):
                blob = ssh_ecdsa_blob(curve, b"\x04" + b"\x44" * (2 * bits // 8))
                result = inspect_public_blob(blob)
                self.assertEqual(result, ("ecdsa-sha2-" + curve, algorithm, bits, weak))
        key = parse_authorized_key_line(authorized_line(ssh_ecdsa_blob("nistp384")), "f", 1)
        self.assertEqual(key.key_type, "ecdsa-sha2-nistp384")
        self.assertEqual(key.bits, 384)

    def test_unknown_ecdsa_curve_is_unsupported(self):
        blob = ssh_ecdsa_blob("nistp999")
        with self.assertRaises(DerError) as caught:
            inspect_public_blob(blob)
        self.assertIn("unsupported SSH key type", str(caught.exception))
        self.assertFalse(looks_like_key_line(authorized_line(blob)))

    def test_dsa_keys_are_always_weak(self):
        result = inspect_public_blob(ssh_dss_blob(1024))
        self.assertEqual(result, ("ssh-dss", "DSA", 1024, True))
        key = parse_authorized_key_line(authorized_line(ssh_dss_blob(2048)), "f", 1)
        self.assertTrue(key.weak)
        self.assertEqual(key.bits, 2048)

    def test_security_key_types(self):
        sk_ed = (
            ssh_string_text("sk-ssh-ed25519@openssh.com")
            + ssh_string(b"\x66" * 32)
            + ssh_string_text("ssh:")
        )
        self.assertEqual(
            inspect_public_blob(sk_ed), ("sk-ssh-ed25519@openssh.com", "Ed25519", 256, False)
        )
        sk_ec = (
            ssh_string_text("sk-ecdsa-sha2-nistp256@openssh.com")
            + ssh_string_text("nistp256")
            + ssh_string(b"\x04" + b"\x77" * 64)
            + ssh_string_text("ssh:")
        )
        self.assertEqual(
            inspect_public_blob(sk_ec), ("sk-ecdsa-sha2-nistp256@openssh.com", "EC", 256, False)
        )

    def test_certificate_key_types_skip_nonce(self):
        blob = (
            ssh_string_text("ssh-rsa-cert-v01@openssh.com")
            + ssh_string(b"\x00" * 32)
            + ssh_mpint(65537)
            + ssh_mpint((1 << 1023) | 1)
        )
        result = inspect_public_blob(blob)
        self.assertEqual(result, ("ssh-rsa-cert-v01@openssh.com", "RSA", 1024, True))
        line = authorized_line(blob, comment="host cert")
        key = parse_authorized_key_line(line, "authorized_keys", 1)
        self.assertEqual(key.key_type, "ssh-rsa-cert-v01@openssh.com")
        self.assertTrue(key.weak)

    def test_ed25519_certificate_type(self):
        blob = (
            ssh_string_text("ssh-ed25519-cert-v01@openssh.com")
            + ssh_string(b"\x00" * 32)
            + ssh_string(b"\x88" * 32)
        )
        self.assertEqual(
            inspect_public_blob(blob), ("ssh-ed25519-cert-v01@openssh.com", "Ed25519", 256, False)
        )
        self.assertTrue(known_key_type("ssh-ed25519-cert-v01@openssh.com"))


class FingerprintTests(unittest.TestCase):
    def test_fingerprint_encoding(self):
        blob = ssh_ed25519_blob(b"\x01" * 32)
        expected = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode(
            "ascii"
        ).rstrip("=")
        self.assertEqual(fingerprint_blob(blob), expected)
        self.assertNotIn("=", fingerprint_blob(blob))
        key = parse_authorized_key_line(authorized_line(blob), "f", 1)
        self.assertEqual(key.fingerprint, expected)

    def test_same_key_in_two_lines_has_same_fingerprint(self):
        blob = ssh_rsa_blob(2048)
        first = parse_authorized_key_line(authorized_line(blob, "one"), "a", 1)
        second = parse_authorized_key_line(authorized_line(blob, "two", 'from="10.0.0.1"'), "b", 2)
        self.assertEqual(first.fingerprint, second.fingerprint)

    def test_different_keys_differ(self):
        first = fingerprint_blob(ssh_ed25519_blob(b"\x01" * 32))
        second = fingerprint_blob(ssh_ed25519_blob(b"\x02" * 32))
        self.assertNotEqual(first, second)


class MalformedSshKeyTests(unittest.TestCase):
    def test_not_a_key_line(self):
        for line in ("", "# comment", "hello world", "ssh-rsa", "ssh-rsa !!!", "ssh-foo AAAA"):
            with self.subTest(line=line):
                with self.assertRaises(DerError):
                    parse_authorized_key_line(line, "f", 1)

    def test_invalid_base64_after_key_type(self):
        line = "ssh-ed25519 not-base64!!!"
        self.assertIsNone(find_key_start(line))
        with self.assertRaises(DerError):
            parse_authorized_key_line(line, "f", 1)

    def test_blob_type_mismatch(self):
        blob = ssh_ed25519_blob()
        line = "ssh-rsa " + public_blob_b64(blob)
        self.assertTrue(looks_like_key_line(line))
        with self.assertRaises(DerError) as caught:
            parse_authorized_key_line(line, "f", 1)
        self.assertIn("does not match blob type", str(caught.exception))

    def test_truncated_and_trailing_blob_data(self):
        blob = ssh_ed25519_blob()
        for bad in (blob[:-1], blob + b"\x00", b"\x00\x00", b"\xff\xff\xff\xff"):
            with self.subTest(bad=bad[:8]):
                with self.assertRaises(DerError):
                    inspect_public_blob(bad)

    def test_bad_ed25519_and_rsa_fields(self):
        short_ed = ssh_string_text("ssh-ed25519") + ssh_string(b"\x01" * 31)
        with self.assertRaises(DerError):
            inspect_public_blob(short_ed)
        zero_exponent = ssh_string_text("ssh-rsa") + ssh_mpint(0) + ssh_mpint(65537)
        result = inspect_public_blob(zero_exponent)
        self.assertEqual(result, ("ssh-rsa", "RSA", None, False))
        missing_modulus = ssh_string_text("ssh-rsa") + ssh_mpint(65537)
        with self.assertRaises(DerError):
            inspect_public_blob(missing_modulus)

    def test_bad_ecdsa_point(self):
        compressed = (
            ssh_string_text("ecdsa-sha2-nistp256")
            + ssh_string_text("nistp256")
            + ssh_string(b"\x02" + b"\x00" * 32)
        )
        with self.assertRaises(DerError) as caught:
            inspect_public_blob(compressed)
        self.assertIn("point encoding", str(caught.exception))
        empty = (
            ssh_string_text("ecdsa-sha2-nistp256") + ssh_string_text("nistp256") + ssh_string(b"")
        )
        with self.assertRaises(DerError):
            inspect_public_blob(empty)
        trailing = (
            ssh_string_text("ecdsa-sha2-nistp256")
            + ssh_string_text("nistp256")
            + ssh_string(b"\x04" + b"\x00" * 64)
            + b"\x00"
        )
        with self.assertRaises(DerError):
            inspect_public_blob(trailing)

    def test_non_ascii_or_unknown_blob_type(self):
        bad_text = ssh_string(b"\xff\xfe") + b"rest"
        with self.assertRaises(DerError):
            inspect_public_blob(bad_text)
        unknown = ssh_string_text("ssh-future") + b"\x00" * 4
        with self.assertRaises(DerError):
            inspect_public_blob(unknown)


if __name__ == "__main__":
    unittest.main()
