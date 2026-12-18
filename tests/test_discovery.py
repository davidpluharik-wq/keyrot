from __future__ import annotations

import os
import stat
import unittest

from keyrot.discovery import collect_files, scan_paths
from keyrot.errors import InputError
from keyrot.timeutil import parse_timestamp
from tests.support import (
    NOW,
    ROOT,
    TempDirTestCase,
    authorized_line,
    certificate,
    integer,
    octet,
    oid,
    pem,
    seq,
    ssh_ecdsa_blob,
    ssh_ed25519_blob,
    ssh_rsa_blob,
)

NOW_DT = parse_timestamp(NOW)


def rsa_private_der(bits: int = 2048) -> bytes:
    return seq(integer(0), integer((1 << (bits - 1)) | 1), integer(65537))


class ExampleScanTests(unittest.TestCase):
    def test_clean_example_tree(self):
        inventory = scan_paths([str(ROOT / "examples/clean")], NOW_DT, 30)
        self.assertEqual(len(inventory.certificates), 2)
        self.assertEqual(len(inventory.authorized_keys), 2)
        self.assertEqual(inventory.private_keys, [])
        self.assertEqual(inventory.findings, [])
        self.assertEqual(inventory.paths, [str(ROOT / "examples/clean")])

    def test_root_example_tree_raw_scan(self):
        inventory = scan_paths([str(ROOT / "examples/root")], NOW_DT, 30)
        self.assertEqual(len(inventory.certificates), 6)
        self.assertEqual(len(inventory.authorized_keys), 7)
        self.assertEqual(len(inventory.private_keys), 2)
        self.assertEqual([finding.code for finding in inventory.findings], ["parse-error"])
        finding = inventory.findings[0]
        self.assertTrue(finding.path.endswith("broken/malformed.pem"))
        self.assertEqual(finding.line, 1)
        self.assertIn("invalid base64", finding.message)

    def test_root_private_key_exposure_and_modes(self):
        inventory = scan_paths([str(ROOT / "examples/root")], NOW_DT, 30)
        by_name = {os.path.basename(key.path): key for key in inventory.private_keys}
        self.assertTrue(by_name["bundle.pem"].exposed)
        self.assertFalse(by_name["weak-rsa.pem"].exposed)
        for name in ("bundle.pem", "weak-rsa.pem"):
            mode = "{:04o}".format(
                stat.S_IMODE((ROOT / "examples/root/keys" / name).stat().st_mode)
            )
            self.assertEqual(by_name[name].mode, mode)
            self.assertNotEqual(by_name[name].mode, "0600")


class CollectFilesTests(TempDirTestCase):
    def test_explicit_file_and_directory_dedup(self):
        first = self.write("tree/a.txt", "a")
        second = self.write("tree/sub/b.txt", "b")
        collected = collect_files([str(self.tmp / "tree"), str(first)])
        displays = [item[0] for item in collected]
        self.assertEqual(len(displays), 2)
        self.assertEqual(len(set(displays)), 2)
        explicit = {item[0]: item[2] for item in collected}
        self.assertTrue(explicit[str(first)])
        self.assertFalse(explicit[str(second)])

    def test_explicit_symlink_is_skipped_but_regular_target_via_dir(self):
        target = self.write("real/key.pem", "x")
        link = self.tmp / "link.pem"
        link.symlink_to(target)
        self.assertEqual(collect_files([str(link)]), [])
        collected = collect_files([str(self.tmp / "real"), str(link)])
        self.assertEqual([item[0] for item in collected], [str(self.tmp / "real/key.pem")])

    def test_symlinked_directories_are_not_followed(self):
        self.write("real/tree/key.pem", "x")
        (self.tmp / "alias").symlink_to(self.tmp / "real/tree", target_is_directory=True)
        collected = collect_files([str(self.tmp / "alias")])
        self.assertEqual(collected, [])

    def test_missing_empty_and_special_paths(self):
        with self.assertRaises(InputError) as caught:
            collect_files([str(self.tmp / "missing")])
        self.assertIn("no such file", str(caught.exception))
        with self.assertRaises(InputError) as caught:
            collect_files([""])
        self.assertEqual(str(caught.exception), "empty path")
        if hasattr(os, "mkfifo"):
            fifo = self.tmp / "pipe"
            os.mkfifo(str(fifo))
            with self.assertRaises(InputError) as caught:
                collect_files([str(fifo)])
            self.assertIn("not a regular file or directory", str(caught.exception))

    def test_duplicate_explicit_paths_are_deduplicated(self):
        path = self.write("key.pem", "x")
        collected = collect_files([str(path), str(path)])
        self.assertEqual(len(collected), 1)

    def test_missing_directory_is_reported_as_file_error(self):
        with self.assertRaises(InputError):
            scan_paths([str(self.tmp / "nowhere")], NOW_DT, 30)


class DetectionTests(TempDirTestCase):
    def scan(self, *paths: str, warn_days: int = 30):
        return scan_paths([str(path) for path in paths], NOW_DT, warn_days)

    def test_pem_certificate_and_private_key_in_one_file(self):
        path = self.write(
            "bundle.pem",
            pem("CERTIFICATE", certificate()) + pem("RSA PRIVATE KEY", rsa_private_der(1024)),
        )
        inventory = self.scan(path)
        self.assertEqual(len(inventory.certificates), 1)
        self.assertEqual(inventory.certificates[0].line, 1)
        self.assertEqual(len(inventory.private_keys), 1)
        key = inventory.private_keys[0]
        self.assertTrue(key.exposed)
        self.assertGreater(key.line, 1)
        self.assertEqual(key.key_algorithm, "RSA")
        self.assertEqual(key.key_bits, 1024)

    def test_multiple_certificates_and_private_keys(self):
        path = self.write(
            "bundles.pem",
            pem("CERTIFICATE", certificate(subject="a.example"))
            + "comment between\n"
            + pem("CERTIFICATE", certificate(subject="b.example"))
            + pem("EC PRIVATE KEY", seq(integer(1), octet(b"\x01")))
            + pem("PRIVATE KEY", seq(integer(0), seq(oid("1.2")), octet(b"\x05\x00"))),
        )
        inventory = self.scan(path)
        self.assertEqual(
            [cert.subject for cert in inventory.certificates], ["a.example", "b.example"]
        )
        self.assertEqual(len(inventory.private_keys), 2)
        # The second private key uses an unknown algorithm OID rather than derailing the scan.
        self.assertEqual(inventory.private_keys[1].key_algorithm, "OID:1.2")

    def test_invalid_certificate_inside_valid_pem(self):
        path = self.write("bad.pem", "intro\n" + pem("CERTIFICATE", integer(1)))
        inventory = self.scan(path)
        self.assertEqual(inventory.certificates, [])
        self.assertEqual(len(inventory.findings), 1)
        self.assertEqual(inventory.findings[0].code, "parse-error")
        self.assertEqual(inventory.findings[0].line, 2)

    def test_invalid_private_key_inside_valid_pem(self):
        path = self.write("bad.pem", pem("RSA PRIVATE KEY", integer(1)))
        inventory = self.scan(path)
        self.assertEqual(inventory.private_keys, [])
        self.assertEqual([finding.code for finding in inventory.findings], ["parse-error"])

    def test_malformed_pem_reports_marker_line(self):
        path = self.write(
            "broken.pem",
            "header\n# note\n-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----\n",
        )
        inventory = self.scan(path)
        self.assertEqual(len(inventory.findings), 1)
        self.assertEqual(inventory.findings[0].line, 3)
        self.assertIn("invalid base64", inventory.findings[0].message)

    def test_unterminated_pem(self):
        path = self.write("open.pem", "-----BEGIN CERTIFICATE-----\nAQID\n")
        inventory = self.scan(path)
        self.assertEqual(inventory.findings[0].code, "parse-error")
        self.assertEqual(inventory.findings[0].line, 1)
        self.assertIn("unterminated", inventory.findings[0].message)

    def test_empty_pem_extension_is_parse_error(self):
        for name in ("empty.pem", "empty.crt", "empty.cer", "empty.key"):
            with self.subTest(name=name):
                path = self.write("dir/" + name, "no key here\n")
                inventory = self.scan(path)
                self.assertEqual(len(inventory.findings), 1)
                self.assertEqual(inventory.findings[0].code, "parse-error")
                self.assertEqual(inventory.findings[0].message, "no PEM blocks found")
                self.assertIsNone(inventory.findings[0].line)

    def test_public_key_only_pem_is_ignored(self):
        path = self.write("public.pem", pem("PUBLIC KEY", seq(integer(1))))
        inventory = self.scan(path)
        self.assertEqual(inventory.certificates, [])
        self.assertEqual(inventory.private_keys, [])
        self.assertEqual(inventory.findings, [])

    def test_authorized_keys_named_file(self):
        good = authorized_line(ssh_ed25519_blob(b"\x01" * 32), "one@host")
        second = authorized_line(ssh_rsa_blob(2048), "two@host", 'from="10.0.0.0/8"')
        path = self.write(
            "ssh/authorized_keys",
            "# comment\n\n" + good + "\nnot a key line\n" + second + "\n",
        )
        inventory = self.scan(path)
        self.assertEqual(len(inventory.authorized_keys), 2)
        self.assertEqual(inventory.authorized_keys[0].line, 3)
        self.assertEqual(inventory.authorized_keys[1].line, 5)
        self.assertEqual(len(inventory.findings), 1)
        self.assertEqual(inventory.findings[0].code, "parse-error")
        self.assertEqual(inventory.findings[0].line, 4)
        self.assertEqual(inventory.findings[0].message, "not an authorized_keys entry")

    def test_auto_detected_authorized_key_file(self):
        key_line = authorized_line(ssh_ed25519_blob(b"\x02" * 32), "ops")
        path = self.write("notes/list.txt", "# keys\n" + key_line + "\n")
        inventory = self.scan(path)
        self.assertEqual(len(inventory.authorized_keys), 1)
        self.assertEqual(inventory.findings, [])

    def test_mixed_unrelated_file_is_ignored_in_directory(self):
        self.write(
            "docs/notes.txt",
            authorized_line(ssh_ed25519_blob(b"\x03" * 32)) + "\nplain text\n",
        )
        inventory = self.scan(self.tmp / "docs")
        self.assertEqual(inventory.authorized_keys, [])
        self.assertEqual(inventory.findings, [])

    def test_explicit_unrelated_file_is_rejected(self):
        path = self.write("README.md", "# hello\n")
        with self.assertRaises(InputError) as caught:
            self.scan(path)
        self.assertIn("not a key or certificate file", str(caught.exception))

    def test_explicit_key_like_text_file_is_accepted(self):
        path = self.write("keys.txt", authorized_line(ssh_ed25519_blob(b"\x04" * 32)) + "\n")
        inventory = self.scan(path)
        self.assertEqual(len(inventory.authorized_keys), 1)

    def test_pub_file_with_garbage_reports_parse_error(self):
        path = self.write("host.pub", "garbage here\n")
        inventory = self.scan(path)
        self.assertEqual(len(inventory.findings), 1)
        self.assertEqual(inventory.findings[0].code, "parse-error")
        self.assertEqual(inventory.findings[0].line, 1)

    def test_pub_file_with_valid_key(self):
        line = authorized_line(ssh_ecdsa_blob("nistp384"), "host")
        path = self.write("host.pub", line + "\n")
        inventory = self.scan(path)
        self.assertEqual(len(inventory.authorized_keys), 1)
        self.assertEqual(inventory.authorized_keys[0].key_type, "ecdsa-sha2-nistp384")
        self.assertEqual(inventory.authorized_keys[0].bits, 384)

    def test_authorized_keys_file_holding_private_key_is_exposed(self):
        path = self.write("authorized_keys", pem("RSA PRIVATE KEY", rsa_private_der(2048)))
        inventory = self.scan(path)
        self.assertEqual(len(inventory.private_keys), 1)
        self.assertTrue(inventory.private_keys[0].exposed)

    def test_authorized_keys_detection_variants(self):
        line = authorized_line(ssh_ed25519_blob(b"\x06" * 32))
        for name in ("authorized_keys2", "authorized_keys.bak", "sub/authorized_keys.prod"):
            with self.subTest(name=name):
                path = self.write(name, line + "\n")
                inventory = self.scan(path)
                self.assertEqual(len(inventory.authorized_keys), 1, name)

    def test_symlinked_file_inside_directory_is_skipped(self):
        real = self.write(
            "real/authorized_keys", authorized_line(ssh_ed25519_blob(b"\x07" * 32)) + "\n"
        )
        directory = self.tmp / "scan"
        directory.mkdir()
        (directory / "authorized_keys").symlink_to(real)
        inventory = self.scan(directory)
        self.assertEqual(inventory.authorized_keys, [])

    def test_invalid_utf8_is_an_input_error(self):
        path = self.write_bytes("bad.pem", b"\xff\xfe\x00")
        with self.assertRaises(InputError) as caught:
            self.scan(path)
        self.assertIn("not valid UTF-8 text", str(caught.exception))

    def test_dash_is_treated_as_a_literal_missing_path(self):
        self.write("authorized_keys", authorized_line(ssh_ed25519_blob(b"\x09" * 32)) + "\n")
        with self.assertRaises(InputError):
            self.scan("-")

    def test_modes_are_reported_octal(self):
        private_der = rsa_private_der(2048)
        path = self.write("secret.pem", pem("RSA PRIVATE KEY", private_der), mode=0o600)
        inventory = self.scan(path)
        self.assertEqual(inventory.private_keys[0].mode, "0600")
        path.chmod(0o644)
        inventory = self.scan(path)
        self.assertEqual(inventory.private_keys[0].mode, "0644")
        path.chmod(0o640)
        inventory = self.scan(path)
        self.assertEqual(inventory.private_keys[0].mode, "0640")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)

    def test_clean_inventory_ok_and_counts(self):
        self.write("a/authorized_keys", authorized_line(ssh_ed25519_blob(b"\x0a" * 32)) + "\n")
        self.write("a/cert.pem", pem("CERTIFICATE", certificate()))
        inventory = self.scan(self.tmp / "a")
        self.assertTrue(inventory.ok)
        self.assertEqual(inventory.errors, 0)
        self.assertEqual(inventory.warnings, 0)
        self.assertEqual(
            inventory.counts(),
            {"certificates": 1, "authorized_keys": 1, "private_keys": 0},
        )


if __name__ == "__main__":
    unittest.main()
