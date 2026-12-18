from __future__ import annotations

import json
import stat
import unittest

from keyrot.analyze import analyze
from keyrot.model import AuthorizedKey, Finding, Inventory, PrivateKey
from keyrot.render import (
    check_to_dict,
    inventory_to_dict,
    plan_to_dict,
    plural,
    render_check,
    render_inventory,
    render_plan,
    render_stats,
    stats_to_dict,
)
from keyrot.timeutil import parse_timestamp
from tests.support import NOW, ROOT

NOW_DT = parse_timestamp(NOW)


def example_inventory(name: str, warn_days: int = 30) -> Inventory:
    return analyze([str(ROOT / "examples" / name)], NOW_DT, warn_days)


class PluralTests(unittest.TestCase):
    def test_plural(self):
        self.assertEqual(plural(0, "day"), "0 days")
        self.assertEqual(plural(1, "day"), "1 day")
        self.assertEqual(plural(2, "day"), "2 days")
        self.assertEqual(plural(2, "certificate"), "2 certificates")
        self.assertEqual(plural(3, "entry", "entries"), "3 entries")


class InventoryRenderTests(unittest.TestCase):
    def test_clean_inventory(self):
        text = render_inventory(example_inventory("clean"))
        self.assertEqual(
            text,
            "Key inventory at 2026-12-18T00:00:00Z (warn 30 days before expiry)\n"
            "Paths: {}\n"
            "\n"
            "Certificates: 2\n"
            "- {}:1 subject=clean-ec.example issuer=clean-ec.example key=EC prime256v1 (256 bits) "
            "sig=ecdsa-with-SHA256 not_before=2026-01-01T00:00:00Z not_after=2028-01-01T00:00:00Z "
            "fingerprint=SHA256:dFwKDVuj5SU8VwP2VdVteNlgugY13oEa9JPXi8Bn9Wo\n"
            "- {}:1 subject=clean.example issuer=clean.example key=RSA 2048 bits "
            "sig=sha256WithRSAEncryption not_before=2026-01-01T00:00:00Z "
            "not_after=2031-01-01T00:00:00Z sans=clean.example,www.clean.example "
            "fingerprint=SHA256:GKXgt/UTXR3OqTLGC2iQtfTEKjLnRIdt4XX7BHnfE4Y\n"
            "\n"
            "Authorized keys: 2\n"
            "- {}:2 type=ssh-ed25519 bits=256 "
            "fingerprint=SHA256:yoNdICj383MxI5usAq/hgIb6r2XQ8DSE+XeZEZCeoG0 "
            'comment=clean-ops@clean options=from="10.0.0.0/8",no-pty\n'
            "- {}:3 type=ssh-rsa bits=2048 "
            "fingerprint=SHA256:0xw6ywbeUn/w6T0F3nt90dCD5as0hzAW23iEi2l3KUE "
            "comment=clean-backup@clean\n"
            "\n"
            "Private keys: 0\n"
            "(none)\n".format(
                ROOT / "examples/clean",
                ROOT / "examples/clean/certs/leaf-ec.pem",
                ROOT / "examples/clean/certs/leaf-rsa.pem",
                ROOT / "examples/clean/ssh/authorized_keys",
                ROOT / "examples/clean/ssh/authorized_keys",
            ),
        )

    def test_root_inventory_sections(self):
        text = render_inventory(example_inventory("root"))
        self.assertTrue(
            text.startswith("Key inventory at 2026-12-18T00:00:00Z (warn 30 days before expiry)\n")
        )
        self.assertIn("Certificates: 6\n", text)
        self.assertIn("Authorized keys: 7\n", text)
        self.assertIn("Private keys: 2\n", text)
        self.assertIn("subject=expired.example", text)
        self.assertIn("sans=", render_inventory(example_inventory("clean")))
        self.assertIn('options=from="*"', text)
        self.assertIn('options=permitopen="*"', text)
        mode = "{:04o}".format(
            stat.S_IMODE((ROOT / "examples/root/keys/bundle.pem").stat().st_mode)
        )
        self.assertIn("encrypted=no mode={}".format(mode), text)
        self.assertIn("type=EC PRIVATE KEY algorithm=EC prime256v1 (256 bits)", text)
        self.assertEqual(len(text.splitlines()), 23)

    def test_empty_inventory(self):
        empty = Inventory(paths=["nothing"], now=NOW_DT, warn_days=7)
        text = render_inventory(empty)
        self.assertEqual(
            text,
            "Key inventory at 2026-12-18T00:00:00Z (warn 7 days before expiry)\n"
            "Paths: nothing\n"
            "\n"
            "Certificates: 0\n"
            "(none)\n"
            "\n"
            "Authorized keys: 0\n"
            "(none)\n"
            "\n"
            "Private keys: 0\n"
            "(none)\n",
        )

    def test_private_key_without_bits_or_options(self):
        inventory = Inventory(paths=["x"], now=NOW_DT, warn_days=30)
        inventory.private_keys.append(
            PrivateKey(
                "k.pem",
                3,
                "ENCRYPTED PRIVATE KEY",
                "encrypted",
                None,
                "",
                True,
                False,
                "0600",
                False,
                "SHA256:k",
            )
        )
        text = render_inventory(inventory)
        self.assertIn(
            "- k.pem:3 type=ENCRYPTED PRIVATE KEY algorithm=encrypted encrypted=yes mode=0600 fingerprint=SHA256:k",
            text,
        )
        inventory.authorized_keys.append(
            AuthorizedKey("a", 1, "ssh-dss", "DSA", None, "SHA256:a", "", "", True)
        )
        text = render_inventory(inventory)
        self.assertIn("- a:1 type=ssh-dss bits=? fingerprint=SHA256:a", text)
        self.assertNotIn("comment=\n", text)


class CheckRenderTests(unittest.TestCase):
    def test_clean_message(self):
        self.assertEqual(
            render_check(example_inventory("clean")),
            "no findings (2 certificates, 2 authorized keys, 0 private keys)\n",
        )

    def test_singular_counts(self):
        inventory = Inventory(paths=["x"], now=NOW_DT, warn_days=30)
        inventory.certificates.append(
            analyze([str(ROOT / "examples/clean/certs/leaf-rsa.pem")], NOW_DT, 30).certificates[0]
        )
        inventory.authorized_keys.append(
            analyze([str(ROOT / "examples/clean/ssh/authorized_keys")], NOW_DT, 30).authorized_keys[
                0
            ]
        )
        inventory.private_keys.append(
            PrivateKey(
                "k.pem", 1, "PRIVATE KEY", "RSA", 2048, "", True, False, "0600", False, "SHA256:k"
            )
        )
        self.assertEqual(
            render_check(inventory),
            "no findings (1 certificate, 1 authorized key, 1 private key)\n",
        )

    def test_root_check_lines(self):
        text = render_check(example_inventory("root"))
        lines = text.splitlines()
        self.assertEqual(len(lines), 18)
        for line in lines:
            self.assertRegex(line, r"^(error|warning) [a-z-]+ .+:\d+: .+$")
        self.assertEqual(
            lines[0],
            "error parse-error {}:1: invalid base64 in CERTIFICATE PEM block at line 1".format(
                ROOT / "examples/root/broken/malformed.pem"
            ),
        )
        self.assertIn(
            "warning cert-expiring {}:1: certificate expires in 13 days on 2026-12-31T00:00:00Z".format(
                ROOT / "examples/root/certs/expiring.pem"
            ),
            lines,
        )

    def test_finding_without_line(self):
        inventory = Inventory(paths=["x"], now=NOW_DT, warn_days=30)
        inventory.findings.append(
            Finding("error", "parse-error", "note.pem", None, "no PEM blocks found")
        )
        self.assertEqual(
            render_check(inventory), "error parse-error note.pem: no PEM blocks found\n"
        )


class PlanRenderTests(unittest.TestCase):
    def test_clean_plan(self):
        self.assertEqual(
            render_plan(example_inventory("clean")),
            "Rotation plan at 2026-12-18T00:00:00Z (warn 30 days before expiry)\n"
            "No rotation steps needed (2 certificates, 2 authorized keys, 0 private keys).\n",
        )

    def test_root_plan(self):
        text = render_plan(example_inventory("root"))
        lines = text.splitlines()
        self.assertEqual(
            lines[0], "Rotation plan at 2026-12-18T00:00:00Z (warn 30 days before expiry)"
        )
        self.assertEqual(lines[1], "Steps: 18 (high 9, medium 5, low 4)")
        self.assertEqual(
            lines[2],
            "1. [high] parse-error {}:1".format(ROOT / "examples/root/broken/malformed.pem"),
        )
        self.assertTrue(lines[3].startswith("   repair or remove the unreadable key material"))
        self.assertEqual(len(lines), 2 + 18 * 2)
        numbered = lines[2::2]
        for index, line in enumerate(numbered, start=1):
            self.assertRegex(line, r"^{}\. \[(high|medium|low)\] [a-z-]+ .+:\d+$".format(index))
        self.assertTrue(lines[-1].startswith("   tighten the authorized_keys options"))

    def test_empty_plan_singular_counts(self):
        inventory = Inventory(paths=["x"], now=NOW_DT, warn_days=1)
        self.assertEqual(
            render_plan(inventory),
            "Rotation plan at 2026-12-18T00:00:00Z (warn 1 day before expiry)\n"
            "No rotation steps needed (0 certificates, 0 authorized keys, 0 private keys).\n",
        )


class StatsRenderTests(unittest.TestCase):
    def test_clean_stats(self):
        self.assertEqual(
            render_stats(example_inventory("clean")),
            "Key inventory stats at 2026-12-18T00:00:00Z (warn 30 days before expiry)\n"
            "Certificates: 2 (0 expired, 0 weak key, 0 weak signature)\n"
            "Authorized keys: 2 (0 weak, 0 reused, 0 dangerous options)\n"
            "Private keys: 0 (0 weak, 0 loose permissions, 0 exposed, 0 unencrypted)\n"
            "Findings: 0 (0 errors, 0 warnings)\n"
            "Rotation steps: 0 (high 0, medium 0, low 0)\n",
        )

    def test_root_stats(self):
        self.assertEqual(
            render_stats(example_inventory("root")),
            "Key inventory stats at 2026-12-18T00:00:00Z (warn 30 days before expiry)\n"
            "Certificates: 6 (1 expired, 1 weak key, 1 weak signature)\n"
            "Authorized keys: 7 (2 weak, 2 reused, 2 dangerous options)\n"
            "Private keys: 2 (1 weak, 2 loose permissions, 1 exposed, 2 unencrypted)\n"
            "Findings: 18 (11 errors, 7 warnings)\n"
            "Rotation steps: 18 (high 9, medium 5, low 4)\n",
        )


class JsonRenderTests(unittest.TestCase):
    def test_inventory_dict_matches_schema(self):
        data = inventory_to_dict(example_inventory("clean"))
        self.assertEqual(
            list(data),
            [
                "tool",
                "version",
                "command",
                "now",
                "warn_days",
                "paths",
                "certificates",
                "authorized_keys",
                "private_keys",
            ],
        )
        self.assertEqual(data["tool"], "keyrot")
        self.assertEqual(data["version"], "0.1.0")
        self.assertEqual(data["command"], "inventory")
        self.assertEqual(data["now"], "2026-12-18T00:00:00Z")
        self.assertEqual(data["warn_days"], 30)
        self.assertEqual(data["paths"], [str(ROOT / "examples/clean")])
        self.assertEqual(len(data["certificates"]), 2)
        self.assertEqual(
            list(data["certificates"][0]),
            [
                "path",
                "line",
                "subject",
                "issuer",
                "not_before",
                "not_after",
                "serial",
                "key_algorithm",
                "key_bits",
                "curve",
                "signature_algorithm",
                "weak_key",
                "weak_signature",
                "sans",
                "fingerprint",
            ],
        )
        self.assertEqual(data["certificates"][1]["sans"], ["clean.example", "www.clean.example"])
        self.assertEqual(len(data["authorized_keys"]), 2)
        self.assertEqual(
            list(data["authorized_keys"][0]),
            [
                "path",
                "line",
                "key_type",
                "key_algorithm",
                "bits",
                "fingerprint",
                "comment",
                "options",
                "weak",
            ],
        )
        self.assertEqual(data["private_keys"], [])
        json.dumps(data)

    def test_root_inventory_private_key_shape(self):
        data = inventory_to_dict(example_inventory("root"))
        self.assertEqual(len(data["certificates"]), 6)
        self.assertEqual(len(data["authorized_keys"]), 7)
        self.assertEqual(len(data["private_keys"]), 2)
        self.assertEqual(
            list(data["private_keys"][0]),
            [
                "path",
                "line",
                "pem_type",
                "key_algorithm",
                "key_bits",
                "curve",
                "encrypted",
                "weak",
                "mode",
                "exposed",
                "fingerprint",
            ],
        )
        exposed = [key for key in data["private_keys"] if key["pem_type"] == "EC PRIVATE KEY"][0]
        self.assertTrue(exposed["exposed"])
        mode = "{:04o}".format(
            stat.S_IMODE((ROOT / "examples/root/keys" / "bundle.pem").stat().st_mode)
        )
        self.assertEqual(exposed["mode"], mode)
        self.assertFalse(exposed["encrypted"])
        json.dumps(data)

    def test_check_dict(self):
        clean = check_to_dict(example_inventory("clean"))
        self.assertEqual(
            list(clean),
            [
                "tool",
                "version",
                "command",
                "now",
                "warn_days",
                "ok",
                "errors",
                "warnings",
                "counts",
                "findings",
            ],
        )
        self.assertTrue(clean["ok"])
        self.assertEqual(clean["findings"], [])
        self.assertEqual(
            clean["counts"], {"certificates": 2, "authorized_keys": 2, "private_keys": 0}
        )
        root = check_to_dict(example_inventory("root"))
        self.assertFalse(root["ok"])
        self.assertEqual((root["errors"], root["warnings"]), (11, 7))
        self.assertEqual(len(root["findings"]), 18)
        self.assertEqual(
            list(root["findings"][0]),
            ["severity", "code", "path", "line", "message"],
        )
        json.dumps(root)

    def test_plan_dict(self):
        data = plan_to_dict(example_inventory("root"))
        self.assertEqual(
            list(data), ["tool", "version", "command", "now", "warn_days", "counts", "steps"]
        )
        self.assertEqual(data["command"], "plan")
        self.assertEqual(data["counts"], {"high": 9, "medium": 5, "low": 4})
        self.assertEqual(len(data["steps"]), 18)
        self.assertEqual(list(data["steps"][0]), ["priority", "code", "path", "line", "action"])
        empty = plan_to_dict(example_inventory("clean"))
        self.assertEqual(empty["counts"], {"high": 0, "medium": 0, "low": 0})
        self.assertEqual(empty["steps"], [])
        json.dumps(data)

    def test_stats_dict(self):
        data = stats_to_dict(example_inventory("root"))
        self.assertEqual(
            list(data), ["tool", "version", "command", "now", "warn_days", "counts", "steps"]
        )
        self.assertEqual(data["command"], "stats")
        self.assertEqual(
            data["counts"],
            {
                "certificates": 6,
                "authorized_keys": 7,
                "private_keys": 2,
                "findings": 18,
                "errors": 11,
                "warnings": 7,
            },
        )
        self.assertEqual(data["steps"], {"total": 18, "high": 9, "medium": 5, "low": 4})
        json.dumps(data)

    def test_renderers_do_not_mutate_inventory(self):
        inventory = example_inventory("root")
        before = list(inventory.findings)
        render_inventory(inventory)
        render_check(inventory)
        render_plan(inventory)
        render_stats(inventory)
        self.assertEqual(inventory.findings, before)


if __name__ == "__main__":
    unittest.main()
