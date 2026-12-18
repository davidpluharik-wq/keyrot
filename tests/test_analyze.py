from __future__ import annotations

import stat
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from keyrot.analyze import analyze, build_plan, dangerous_options, describe_key, evaluate
from keyrot.discovery import scan_paths
from keyrot.model import (
    PRIORITY_HIGH,
    PRIORITY_LOW,
    PRIORITY_MEDIUM,
    AuthorizedKey,
    Certificate,
    Finding,
    Inventory,
    PrivateKey,
)
from keyrot.timeutil import parse_timestamp
from tests.support import (
    NOW,
    ROOT,
    TempDirTestCase,
    authorized_line,
    codes,
    pem,
    ssh_rsa_blob,
)

NOW_DT = parse_timestamp(NOW)


def cert(
    path: str = "c.pem",
    line: int = 1,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    weak_key: bool = False,
    weak_signature: bool = False,
) -> Certificate:
    return Certificate(
        path=path,
        line=line,
        subject="test.example",
        issuer="test.example",
        not_before=not_before or datetime(2026, 1, 1, tzinfo=timezone.utc),
        not_after=not_after or datetime(2028, 1, 1, tzinfo=timezone.utc),
        serial="01",
        key_algorithm="RSA",
        key_bits=2048,
        curve="",
        signature_algorithm="sha256WithRSAEncryption",
        weak_key=weak_key,
        weak_signature=weak_signature,
        sans=(),
        fingerprint="SHA256:test",
    )


def auth(
    path: str = "authorized_keys",
    line: int = 1,
    fingerprint: str = "SHA256:fp",
    weak: bool = False,
    options: str = "",
    key_type: str = "ssh-rsa",
    bits: int | None = 2048,
) -> AuthorizedKey:
    return AuthorizedKey(
        path=path,
        line=line,
        key_type=key_type,
        key_algorithm="RSA",
        bits=bits,
        fingerprint=fingerprint,
        comment="",
        options=options,
        weak=weak,
    )


def private(
    path: str = "key.pem",
    line: int = 1,
    weak: bool = False,
    mode: str = "0600",
    encrypted: bool = True,
    exposed: bool = False,
    fingerprint: str = "SHA256:key",
) -> PrivateKey:
    return PrivateKey(
        path=path,
        line=line,
        pem_type="PRIVATE KEY",
        key_algorithm="RSA",
        key_bits=2048,
        curve="",
        encrypted=encrypted,
        weak=weak,
        mode=mode,
        exposed=exposed,
        fingerprint=fingerprint,
    )


def inventory(
    certificates=(), keys=(), privates=(), now: datetime = NOW_DT, warn_days: int = 30
) -> Inventory:
    return Inventory(
        paths=["tree"],
        now=now,
        warn_days=warn_days,
        certificates=list(certificates),
        authorized_keys=list(keys),
        private_keys=list(privates),
    )


class ExampleAnalysisTests(unittest.TestCase):
    def test_clean_examples_have_no_findings(self):
        result = analyze([str(ROOT / "examples/clean")], NOW_DT, 30)
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, [])
        self.assertEqual(build_plan(result), [])

    def test_root_examples_finding_mix(self):
        result = analyze([str(ROOT / "examples/root")], NOW_DT, 30)
        self.assertFalse(result.ok)
        self.assertEqual(len(result.findings), 18)
        self.assertEqual(result.errors, 11)
        self.assertEqual(result.warnings, 7)
        self.assertEqual(
            codes(result),
            {
                "parse-error": 1,
                "cert-expired": 1,
                "cert-expiring": 1,
                "cert-not-yet-valid": 1,
                "cert-weak-key": 1,
                "cert-weak-signature": 1,
                "private-key-exposed": 1,
                "private-key-permissions": 2,
                "private-key-unencrypted": 2,
                "private-key-weak": 1,
                "authorized-key-reused": 2,
                "authorized-key-weak": 2,
                "authorized-key-dangerous-options": 2,
            },
        )

    def test_root_examples_reuse_findings(self):
        result = analyze([str(ROOT / "examples/root")], NOW_DT, 30)
        reused = [f for f in result.findings if f.code == "authorized-key-reused"]
        self.assertEqual(len(reused), 2)
        base = str(ROOT / "examples/root")
        two_files = [
            f
            for f in reused
            if f.message.endswith("authorized_keys, {}/ssh/deploy/authorized_keys".format(base))
        ]
        self.assertEqual(len(two_files), 1)
        self.assertEqual(two_files[0].path, base + "/ssh/authorized_keys")
        self.assertEqual(two_files[0].line, 3)
        self.assertIn("2 authorized_keys files", two_files[0].message)
        three_files = [f for f in reused if "in 3 authorized_keys files" in f.message]
        self.assertEqual(len(three_files), 1)
        self.assertEqual(three_files[0].line, 4)
        self.assertIn(base + "/ssh/ops/authorized_keys", three_files[0].message)

    def test_root_examples_messages(self):
        result = analyze([str(ROOT / "examples/root")], NOW_DT, 30)
        by_code = {}
        for finding in result.findings:
            by_code.setdefault(finding.code, []).append(finding)
        self.assertEqual(
            by_code["cert-expired"][0].message, "certificate expired on 2026-01-01T00:00:00Z"
        )
        self.assertEqual(
            by_code["cert-expiring"][0].message,
            "certificate expires in 13 days on 2026-12-31T00:00:00Z",
        )
        self.assertEqual(
            by_code["cert-not-yet-valid"][0].message,
            "certificate is not valid before 2027-01-01T00:00:00Z",
        )
        self.assertEqual(
            by_code["cert-weak-key"][0].message, "certificate public key is weak (RSA 1024 bits)"
        )
        self.assertEqual(
            by_code["cert-weak-signature"][0].message,
            "certificate uses weak signature algorithm sha1WithRSAEncryption",
        )
        permissions = by_code["private-key-permissions"]
        self.assertEqual(len(permissions), 2)
        for finding in permissions:
            mode = "{:04o}".format(stat.S_IMODE(Path(finding.path).stat().st_mode))
            self.assertEqual(
                finding.message,
                "private key file mode {} grants group or other access; use 0600".format(mode),
            )
        self.assertEqual(
            by_code["private-key-exposed"][0].message,
            "private key is stored in a shared file; keep it in a dedicated 0600 file",
        )
        self.assertEqual(
            by_code["private-key-weak"][0].message, "private key is weak (RSA 1024 bits)"
        )
        self.assertEqual(
            by_code["authorized-key-dangerous-options"][0].message,
            'from="*" matches every address',
        )
        self.assertIn(
            'permitopen="*" allows any forwarding target',
            [f.message for f in by_code["authorized-key-dangerous-options"]],
        )

    def test_findings_are_sorted(self):
        result = analyze([str(ROOT / "examples/root")], NOW_DT, 30)
        observed = [(f.path, f.line or 0, f.code) for f in result.findings]
        self.assertEqual(observed, sorted(observed))

    def test_warn_days_boundary(self):
        narrow = analyze([str(ROOT / "examples/root")], NOW_DT, 12)
        self.assertNotIn("cert-expiring", codes(narrow))
        exact = analyze([str(ROOT / "examples/root")], NOW_DT, 13)
        self.assertEqual(codes(exact)["cert-expiring"], 1)
        wide = analyze([str(ROOT / "examples/root")], NOW_DT, 400)
        self.assertEqual(codes(wide)["cert-expiring"], 5)


class CertificatePolicyTests(unittest.TestCase):
    def run_one(self, **kwargs):
        result = evaluate(inventory(certificates=[cert(**kwargs)]))
        return codes(result), result

    def test_expiry_boundaries(self):
        self.assertEqual(
            self.run_one(not_after=NOW_DT - timedelta(seconds=1))[0], {"cert-expired": 1}
        )
        self.assertEqual(self.run_one(not_after=NOW_DT)[0], {"cert-expiring": 1})
        self.assertEqual(
            self.run_one(not_after=NOW_DT + timedelta(days=30))[0], {"cert-expiring": 1}
        )
        self.assertEqual(self.run_one(not_after=NOW_DT + timedelta(days=31))[0], {})

    def test_singular_day_message(self):
        _, result = self.run_one(not_after=NOW_DT + timedelta(days=1))
        self.assertEqual(
            result.findings[0].message,
            "certificate expires in 1 day on 2026-12-19T00:00:00Z",
        )

    def test_warn_days_zero(self):
        result = evaluate(inventory(certificates=[cert(not_after=NOW_DT)], warn_days=0))
        self.assertEqual([f.code for f in result.findings], ["cert-expiring"])
        result = evaluate(
            inventory(certificates=[cert(not_after=NOW_DT - timedelta(seconds=1))], warn_days=0)
        )
        self.assertEqual([f.code for f in result.findings], ["cert-expired"])

    def test_not_yet_valid_boundaries(self):
        self.assertEqual(self.run_one(not_before=NOW_DT)[0], {})
        self.assertEqual(
            self.run_one(not_before=NOW_DT + timedelta(seconds=1))[0],
            {"cert-not-yet-valid": 1},
        )
        _, result = self.run_one(not_before=NOW_DT + timedelta(days=2))
        self.assertEqual(
            result.findings[0].message, "certificate is not valid before 2026-12-20T00:00:00Z"
        )

    def test_weak_flags_produce_findings(self):
        self.assertEqual(self.run_one(weak_key=True)[0], {"cert-weak-key": 1})
        self.assertEqual(self.run_one(weak_signature=True)[0], {"cert-weak-signature": 1})
        self.assertEqual(
            self.run_one(weak_key=True, weak_signature=True)[0],
            {"cert-weak-key": 1, "cert-weak-signature": 1},
        )
        _, result = self.run_one(weak_key=True, not_after=NOW_DT - timedelta(days=1))
        self.assertEqual(len(result.findings), 2)

    def test_certificate_severities(self):
        _, result = self.run_one(weak_key=True)
        self.assertEqual(result.findings[0].severity, "error")
        _, result = self.run_one(not_after=NOW_DT + timedelta(days=5))
        self.assertEqual(result.findings[0].severity, "warning")


class AuthorizedKeyPolicyTests(unittest.TestCase):
    def test_weak_key_finding(self):
        result = evaluate(inventory(keys=[auth(weak=True, bits=1024)]))
        self.assertEqual(codes(result), {"authorized-key-weak": 1})
        self.assertEqual(result.findings[0].severity, "error")
        self.assertEqual(
            result.findings[0].message, "authorized key ssh-rsa is weak (RSA 1024 bits)"
        )
        strong = evaluate(inventory(keys=[auth(weak=False)]))
        self.assertTrue(strong.ok)

    def test_dangerous_options_helper(self):
        cases = {
            "": [],
            "no-pty,no-agent-forwarding": [],
            'from="10.0.0.0/8"': [],
            'from="*"': ['from="*" matches every address'],
            "from=*": ['from="*" matches every address'],
            'no-pty,FROM = "*"': ['from="*" matches every address'],
            'from="*,10.0.0.1"': [],
            'permitopen="*"': ['permitopen="*" allows any forwarding target'],
            'permitopen="*:*"': ['permitopen="*:*" allows any forwarding target'],
            'permitopen="host.example:22"': [],
            'from="*",permitopen="*"': [
                'from="*" matches every address',
                'permitopen="*" allows any forwarding target',
            ],
        }
        for options, expected in cases.items():
            with self.subTest(options=options):
                self.assertEqual(dangerous_options(options), expected)

    def test_dangerous_options_finding(self):
        result = evaluate(inventory(keys=[auth(options='from="*"')]))
        self.assertEqual(codes(result), {"authorized-key-dangerous-options": 1})
        self.assertEqual(result.findings[0].severity, "warning")

    def test_reuse_across_files(self):
        keys = [
            auth(path="b/authorized_keys", line=2, fingerprint="SHA256:reused"),
            auth(path="a/authorized_keys", line=4, fingerprint="SHA256:reused"),
            auth(path="a/authorized_keys", line=9, fingerprint="SHA256:reused"),
            auth(path="a/authorized_keys", line=1, fingerprint="SHA256:unique"),
        ]
        result = evaluate(inventory(keys=keys))
        self.assertEqual(codes(result), {"authorized-key-reused": 1})
        finding = result.findings[0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.path, "a/authorized_keys")
        self.assertEqual(finding.line, 4)
        self.assertEqual(
            finding.message,
            "key SHA256:reused is accepted in 2 authorized_keys files: a/authorized_keys, b/authorized_keys",
        )

    def test_same_key_only_in_one_file_is_not_reused(self):
        keys = [
            auth(path="a/authorized_keys", line=1, fingerprint="SHA256:same"),
            auth(path="a/authorized_keys", line=2, fingerprint="SHA256:same"),
        ]
        self.assertTrue(evaluate(inventory(keys=keys)).ok)

    def test_three_files_listed_sorted(self):
        keys = [
            auth(path="z/authorized_keys", fingerprint="SHA256:x"),
            auth(path="a/authorized_keys", fingerprint="SHA256:x"),
            auth(path="m/authorized_keys", fingerprint="SHA256:x"),
        ]
        result = evaluate(inventory(keys=keys))
        self.assertEqual(
            result.findings[0].message,
            "key SHA256:x is accepted in 3 authorized_keys files: a/authorized_keys, m/authorized_keys, z/authorized_keys",
        )


class PrivateKeyPolicyTests(unittest.TestCase):
    def test_permissions(self):
        for mode, expected in (
            ("0600", 0),
            ("0644", 1),
            ("0640", 1),
            ("0604", 1),
            ("0666", 1),
            ("0400", 0),
        ):
            with self.subTest(mode=mode):
                result = evaluate(inventory(privates=[private(mode=mode)]))
                self.assertEqual(codes(result).get("private-key-permissions", 0), expected)

    def test_permissions_reported_once_per_file(self):
        keys = [
            private(path="keys/bundle.pem", line=1, mode="0644"),
            private(path="keys/bundle.pem", line=20, mode="0644"),
        ]
        result = evaluate(inventory(privates=keys))
        self.assertEqual(codes(result), {"private-key-permissions": 1})

    def test_exposed_and_unencrypted_and_weak(self):
        result = evaluate(inventory(privates=[private(weak=True, exposed=True, encrypted=False)]))
        self.assertEqual(
            codes(result),
            {
                "private-key-weak": 1,
                "private-key-exposed": 1,
                "private-key-unencrypted": 1,
            },
        )
        severities = {f.code: f.severity for f in result.findings}
        self.assertEqual(severities["private-key-weak"], "error")
        self.assertEqual(severities["private-key-exposed"], "error")
        self.assertEqual(severities["private-key-unencrypted"], "warning")

    def test_encrypted_strong_private_key_is_clean(self):
        self.assertTrue(evaluate(inventory(privates=[private()])).ok)

    def test_exposed_reported_once_per_key_line(self):
        result = evaluate(inventory(privates=[private(exposed=True, line=3)]))
        self.assertEqual(codes(result), {"private-key-exposed": 1})
        self.assertEqual(
            result.findings[0].message,
            "private key is stored in a shared file; keep it in a dedicated 0600 file",
        )

    def test_invalid_mode_string_is_treated_as_zero(self):
        result = evaluate(inventory(privates=[private(mode="not-octal")]))
        self.assertTrue(result.ok)


class PlanTests(unittest.TestCase):
    def test_root_plan_priorities_and_order(self):
        result = analyze([str(ROOT / "examples/root")], NOW_DT, 30)
        steps = build_plan(result)
        self.assertEqual(len(steps), len(result.findings))
        priorities = [step.priority for step in steps]
        self.assertEqual(
            priorities,
            [PRIORITY_HIGH] * 9 + [PRIORITY_MEDIUM] * 5 + [PRIORITY_LOW] * 4,
        )
        self.assertEqual(steps[0].code, "parse-error")
        high_codes = [step.code for step in steps if step.priority == PRIORITY_HIGH]
        self.assertEqual(
            high_codes,
            [
                "parse-error",
                "cert-expired",
                "cert-not-yet-valid",
                "private-key-exposed",
                "private-key-permissions",
                "private-key-permissions",
                "private-key-weak",
                "authorized-key-weak",
                "authorized-key-weak",
            ],
        )
        medium_codes = [step.code for step in steps if step.priority == PRIORITY_MEDIUM]
        self.assertEqual(
            medium_codes,
            [
                "cert-expiring",
                "cert-weak-key",
                "cert-weak-signature",
                "authorized-key-reused",
                "authorized-key-reused",
            ],
        )
        low_codes = [step.code for step in steps if step.priority == PRIORITY_LOW]
        self.assertEqual(
            low_codes,
            [
                "private-key-unencrypted",
                "private-key-unencrypted",
                "authorized-key-dangerous-options",
                "authorized-key-dangerous-options",
            ],
        )
        for step in steps:
            self.assertTrue(step.action)
            self.assertIsInstance(step.action, str)

    def test_every_code_maps_to_a_priority_and_action(self):
        result = analyze([str(ROOT / "examples/root")], NOW_DT, 30)
        steps = build_plan(result)
        for step in steps:
            self.assertIn(step.priority, (PRIORITY_HIGH, PRIORITY_MEDIUM, PRIORITY_LOW))
            self.assertNotEqual(step.action, "investigate and resolve the finding")

    def test_unknown_code_falls_back_to_low_priority(self):
        result = inventory()
        result.findings.append(Finding("warning", "custom-code", "x", None, "something"))
        steps = build_plan(result)
        self.assertEqual(steps[0].priority, PRIORITY_LOW)
        self.assertEqual(steps[0].action, "investigate and resolve the finding")

    def test_plan_sorted_by_priority_then_location(self):
        result = inventory()
        result.findings.extend(
            [
                Finding("warning", "private-key-unencrypted", "b", 1, "m"),
                Finding("error", "cert-expired", "z", 5, "m"),
                Finding("error", "cert-expired", "a", 9, "m"),
                Finding("error", "cert-expired", "a", 2, "m"),
            ]
        )
        steps = build_plan(result)
        self.assertEqual(
            [(step.priority, step.path, step.line) for step in steps],
            [
                ("high", "a", 2),
                ("high", "a", 9),
                ("high", "z", 5),
                ("low", "b", 1),
            ],
        )

    def test_decode_key_description(self):
        self.assertEqual(describe_key("RSA", 2048, ""), "RSA 2048 bits")
        self.assertEqual(describe_key("EC", 256, "prime256v1"), "EC prime256v1 (256 bits)")
        self.assertEqual(describe_key("EC", None, "explicit"), "EC explicit")
        self.assertEqual(describe_key("EC", None, ""), "EC unknown curve")
        self.assertEqual(describe_key("DSA", None, ""), "DSA")


class EvaluateTests(unittest.TestCase):
    def test_parse_errors_are_kept_and_sorted_with_new_findings(self):
        result = inventory(certificates=[cert(path="a.pem", not_after=NOW_DT - timedelta(days=1))])
        result.findings.append(Finding("error", "parse-error", "z.pem", 1, "bad pem"))
        evaluate(result)
        self.assertEqual([f.path for f in result.findings], ["a.pem", "z.pem"])

    def test_ok_and_error_warning_counts(self):
        result = evaluate(inventory(certificates=[cert(weak_key=True)]))
        self.assertFalse(result.ok)
        self.assertEqual((result.errors, result.warnings), (1, 0))
        self.assertEqual(result.paths, ["tree"])

    def test_scan_paths_returns_un_evaluated_findings(self):
        tmp = TempDirTestCase()
        tmp.setUp()
        try:
            tmp.write("authorized_keys", pem("RSA PRIVATE KEY", b"\x30\x00"))
            inventory_raw = scan_paths([str(tmp.tmp)], NOW_DT, 30)
            self.assertEqual(codes(inventory_raw), {"parse-error": 1})
        finally:
            tmp.doCleanups()

    def test_analyze_missing_path_raises(self):
        from keyrot.errors import InputError

        with self.assertRaises(InputError):
            analyze([str(ROOT / "examples" / "does-not-exist")], NOW_DT, 30)

    def test_synthetic_authorized_weak_and_dangerous(self):
        line = authorized_line(ssh_rsa_blob(1024), "weak", 'from="*"')
        tmp = TempDirTestCase()
        tmp.setUp()
        try:
            tmp.write("authorized_keys", line + "\n")
            result = analyze([str(tmp.tmp)], NOW_DT, 30)
            self.assertEqual(
                codes(result), {"authorized-key-weak": 1, "authorized-key-dangerous-options": 1}
            )
            self.assertEqual(result.certificates, [])
        finally:
            tmp.doCleanups()


if __name__ == "__main__":
    unittest.main()
