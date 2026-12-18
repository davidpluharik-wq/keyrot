from __future__ import annotations

import json
import os
import unittest

from keyrot import __version__
from keyrot.analyze import analyze
from keyrot.cli import build_parser
from keyrot.render import plan_to_dict
from keyrot.timeutil import parse_timestamp
from tests.support import (
    NOW,
    ROOT,
    TempDirTestCase,
    authorized_line,
    certificate,
    invoke_cli,
    pem,
    run_cli,
    ssh_ed25519_blob,
    ssh_rsa_blob,
)

NOW_DT = parse_timestamp(NOW)
EXAMPLES = ROOT / "examples"


class CliBasicsTests(TempDirTestCase):
    def test_version_in_process(self):
        code, out, err = invoke_cli("--version")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "keyrot 0.1.0")
        self.assertEqual(out, "keyrot 0.1.0\n")
        self.assertEqual(err, "")

    def test_version_subprocess_matches_package_version(self):
        self.assertEqual(__version__, "0.1.0")
        result = run_cli("--version")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "keyrot {}".format(__version__))
        self.assertEqual(result.stderr, "")

    def test_no_command_exits_2(self):
        code, out, err = invoke_cli()
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("a command is required", err)
        self.assertIn("inventory, check, plan, stats", err)

    def test_unknown_command_exits_2(self):
        code, out, err = invoke_cli("explain", ".")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("invalid choice", err)
        self.assertTrue(err.startswith("keyrot: "))

    def test_missing_path_exits_2(self):
        for command in ("inventory", "check", "plan", "stats"):
            with self.subTest(command=command):
                code, out, err = invoke_cli(command)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("PATH", err)

    def test_help_exits_0(self):
        code, out, err = invoke_cli("--help")
        self.assertEqual(code, 0)
        for word in ("inventory", "check", "plan", "stats", "--now", "--warn-days"):
            self.assertIn(word, out)
        self.assertEqual(err, "")

    def test_subcommand_help(self):
        for command in ("inventory", "check", "plan", "stats"):
            with self.subTest(command=command):
                code, out, err = invoke_cli(command, "--help")
                self.assertEqual(code, 0)
                self.assertIn("PATH", out)
                self.assertIn("--now", out)
                self.assertIn("--warn-days", out)
                self.assertEqual(err, "")

    def test_build_parser_prog(self):
        self.assertEqual(build_parser().prog, "keyrot")

    def test_invalid_warn_days(self):
        for value in ("abc", "-1", "1.5", ""):
            with self.subTest(value=value):
                code, out, err = invoke_cli(
                    "check", "--now", NOW, "--warn-days", value, "examples/clean"
                )
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertEqual(err, "keyrot: invalid --warn-days: {}\n".format(value))

    def test_invalid_now(self):
        for value in ("yesterday", "2026-12-18 10:00", "2026-13-01", "2026-12-18T10:00"):
            with self.subTest(value=value):
                code, out, err = invoke_cli("check", "--now", value, "examples/clean")
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("keyrot: "), err)
                self.assertNotIn("Traceback", err)


class CliExampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._previous_cwd = os.getcwd()
        os.chdir(str(ROOT))

    @classmethod
    def tearDownClass(cls) -> None:
        os.chdir(cls._previous_cwd)

    def run_example(self, *args: str):
        return invoke_cli(*args)

    def test_clean_commands_exit_0(self):
        for command in ("inventory", "check", "plan", "stats"):
            with self.subTest(command=command):
                code, out, err = self.run_example(command, "--now", NOW, "examples/clean")
                self.assertEqual(code, 0)
                self.assertEqual(err, "")
                self.assertTrue(out.endswith("\n"))
        code, out, err = self.run_example("check", "--now", NOW, "examples/clean")
        self.assertEqual(out, "no findings (2 certificates, 2 authorized keys, 0 private keys)\n")

    def test_root_inventory_plan_stats_exit_0(self):
        for command in ("inventory", "plan", "stats"):
            with self.subTest(command=command):
                code, out, err = self.run_example(command, "--now", NOW, "examples/root")
                self.assertEqual(code, 0)
                self.assertEqual(err, "")
                self.assertTrue(out.strip())

    def test_root_check_exits_1(self):
        code, out, err = self.run_example("check", "--now", NOW, "examples/root")
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(len(out.splitlines()), 18)
        self.assertEqual(out.splitlines()[0].split()[0], "error")

    def test_subprocess_check_exit_codes(self):
        clean = run_cli("check", "--now", NOW, "examples/clean")
        self.assertEqual(clean.returncode, 0)
        self.assertEqual(clean.stderr, "")
        dirty = run_cli("check", "--now", NOW, "examples/root")
        self.assertEqual(dirty.returncode, 1)
        self.assertEqual(dirty.stderr, "")
        self.assertTrue(dirty.stdout.startswith("error parse-error "))

    def test_json_before_and_after_subcommand(self):
        for command in ("inventory", "check", "plan", "stats"):
            for placement in ("before", "after"):
                with self.subTest(command=command, placement=placement):
                    if placement == "before":
                        args = ("--json", command, "--now", NOW, "examples/root")
                    else:
                        args = (command, "--json", "--now", NOW, "examples/root")
                    code, out, err = self.run_example(*args)
                    self.assertEqual(code, 1 if command == "check" else 0)
                    self.assertEqual(err, "")
                    data = json.loads(out)
                    self.assertEqual(data["command"], command)
                    self.assertEqual(data["tool"], "keyrot")
                    self.assertEqual(data["now"], NOW)

    def test_global_now_and_warn_days_before_subcommand(self):
        code, out, err = self.run_example(
            "--now", NOW, "--warn-days", "12", "check", "examples/root"
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertNotIn("cert-expiring", out)
        code, out, err = self.run_example(
            "--warn-days", "13", "check", "--now", NOW, "examples/root"
        )
        self.assertEqual(code, 1)
        self.assertIn("cert-expiring", out)

    def test_warn_days_zero_accepted(self):
        code, out, err = self.run_example(
            "check", "--now", NOW, "--warn-days", "0", "examples/clean"
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("no findings", out)

    def test_json_matches_analyze_plan(self):
        code, out, err = self.run_example("plan", "--json", "--now", NOW, "examples/root")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        expected = plan_to_dict(analyze(["examples/root"], NOW_DT, 30))
        self.assertEqual(json.loads(out), expected)

    def test_multiple_paths(self):
        code, out, err = self.run_example(
            "check", "--json", "--now", NOW, "examples/clean", "examples/root"
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(len(data["findings"]), 18)
        code, out, err = self.run_example(
            "inventory", "--json", "--now", NOW, "examples/clean", "examples/root"
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["paths"], ["examples/clean", "examples/root"])
        self.assertEqual(len(data["certificates"]), 8)

    def test_default_now_is_used_when_omitted(self):
        code, out, err = self.run_example("check", "examples/clean")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        code, out, err = self.run_example("stats", "--json", "examples/clean")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertNotEqual(data["now"], NOW)
        self.assertTrue(data["now"].endswith("Z"))

    def test_missing_path_errors_all_commands(self):
        for command in ("inventory", "check", "plan", "stats"):
            with self.subTest(command=command):
                code, out, err = self.run_example(command, "--now", NOW, "examples/does-not-exist")
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("keyrot: cannot read "))
                self.assertIn("no such file", err)

    def test_unrelated_file_errors(self):
        code, out, err = self.run_example("check", "--now", NOW, "README.md")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("not a key or certificate file: README.md", err)


class CliTempTreeTests(TempDirTestCase):
    def test_clean_empty_directory(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        code, out, err = invoke_cli("check", "--now", NOW, "--json", str(empty))
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertEqual(data["findings"], [])
        code, out, err = invoke_cli("check", "--now", NOW, str(empty))
        self.assertEqual(code, 0)
        self.assertEqual(out, "no findings (0 certificates, 0 authorized keys, 0 private keys)\n")

    def test_weak_and_reused_keys_in_temp_tree(self):
        weak = authorized_line(ssh_rsa_blob(1024), "weak@host")
        strong = authorized_line(ssh_ed25519_blob(b"\x0b" * 32), "strong@host")
        self.write("hosts/a/authorized_keys", weak + "\n")
        self.write("hosts/b/authorized_keys", weak + "\n" + strong + "\n")
        code, out, err = invoke_cli("check", "--now", NOW, "--json", str(self.tmp / "hosts"))
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        data = json.loads(out)
        codes = sorted(finding["code"] for finding in data["findings"])
        self.assertEqual(
            codes, ["authorized-key-reused", "authorized-key-weak", "authorized-key-weak"]
        )
        self.assertEqual(data["errors"], 2)
        self.assertEqual(data["warnings"], 1)
        self.assertEqual(
            data["counts"], {"certificates": 0, "authorized_keys": 3, "private_keys": 0}
        )

    def test_now_changes_expiry_result(self):
        self.write(
            "certs/expiring.pem",
            pem("CERTIFICATE", certificate(not_before="260101000000Z", not_after="261231000000Z")),
        )
        early = run_cli("check", "--now", "2026-11-01T00:00:00Z", str(self.tmp / "certs"))
        self.assertEqual(early.returncode, 0)
        self.assertIn("no findings", early.stdout)
        late = run_cli("check", "--now", "2027-01-02T00:00:00Z", str(self.tmp / "certs"))
        self.assertEqual(late.returncode, 1)
        self.assertIn("cert-expired", late.stdout)
        soon = run_cli("check", "--now", "2026-12-18T00:00:00Z", str(self.tmp / "certs"))
        self.assertEqual(soon.returncode, 1)
        self.assertIn("cert-expiring", soon.stdout)

    def test_private_key_permissions_and_unencrypted(self):
        self.write(
            "keys/k.pem",
            pem("RSA PRIVATE KEY", self._rsa_private()),
            mode=0o644,
        )
        code, out, err = invoke_cli("check", "--now", NOW, "--json", str(self.tmp / "keys"))
        self.assertEqual(code, 1)
        data = json.loads(out)
        codes = sorted(finding["code"] for finding in data["findings"])
        self.assertEqual(codes, ["private-key-permissions", "private-key-unencrypted"])
        key = data_findings = data["findings"]
        self.assertTrue(all(finding["path"].endswith("keys/k.pem") for finding in key))
        self.assertEqual(len(data_findings), 2)

    def test_parse_error_still_prints_other_results(self):
        self.write(
            "tree/authorized_keys",
            "# comment\ngarbage line\n"
            + authorized_line(ssh_ed25519_blob(b"\x0c" * 32), "ok")
            + "\n",
        )
        code, out, err = invoke_cli("check", "--now", NOW, "--json", str(self.tmp / "tree"))
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["findings"][0]["code"], "parse-error")
        self.assertEqual(data["counts"]["authorized_keys"], 1)

    def test_non_utf8_file_exits_2(self):
        self.write_bytes("tree/bad.pem", b"\x30\x82\xff\xfe")
        code, out, err = invoke_cli("check", "--now", NOW, str(self.tmp / "tree"))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("not valid UTF-8", err)

    def test_inventory_text_contains_private_key_metadata(self):
        self.write("keys/k.pem", pem("RSA PRIVATE KEY", self._rsa_private()), mode=0o600)
        code, out, err = invoke_cli("inventory", "--now", NOW, str(self.tmp / "keys"))
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("Private keys: 1", out)
        self.assertIn("type=RSA PRIVATE KEY algorithm=RSA 2048 bits encrypted=no mode=0600", out)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", out)

    def test_explicit_non_utf8_file_exits_2(self):
        path = self.write_bytes("notes.bin", b"\xff\xfe")
        code, out, err = invoke_cli("inventory", str(path))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("not valid UTF-8", err)

    @staticmethod
    def _rsa_private() -> bytes:
        from tests.support import integer, seq

        return seq(integer(0), integer((1 << 2047) | 1), integer(65537))


if __name__ == "__main__":
    unittest.main()
