"""Examples, README output and packaging documentation stay in sync."""

from __future__ import annotations

import ast
import json
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Dict

from keyrot import __version__
from tests.support import NOW, ROOT, run_tool

EXAMPLES = ROOT / "examples"
EXPECTED_UNIT_TESTS = 279
EXAMPLE_FILES = [
    "clean/certs/leaf-ec.pem",
    "clean/certs/leaf-rsa.pem",
    "clean/ssh/authorized_keys",
    "root/broken/malformed.pem",
    "root/certs/expired.pem",
    "root/certs/expiring.pem",
    "root/certs/not-yet-valid.pem",
    "root/certs/weak-key.pem",
    "root/certs/weak-signature.pem",
    "root/keys/bundle.pem",
    "root/keys/weak-rsa.pem",
    "root/ssh/authorized_keys",
    "root/ssh/deploy/authorized_keys",
    "root/ssh/ops/authorized_keys",
]

MIT_TEXT = (
    "MIT License\n"
    "\n"
    "Copyright (c) 2026 David Pluhařík\n"
    "\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    'of this software and associated documentation files (the "Software"), to deal\n'
    "in the Software without restriction, including without limitation the rights\n"
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
    "copies of the Software, and to permit persons to whom the Software is\n"
    "furnished to do so, subject to the following conditions:\n"
    "\n"
    "The above copyright notice and this permission notice shall be included in all\n"
    "copies or substantial portions of the Software.\n"
    "\n"
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n'
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
    "SOFTWARE.\n"
)


def normalized(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def example_bytes(directory: Path) -> Dict[str, bytes]:
    return {name: (directory / name).read_bytes() for name in EXAMPLE_FILES}


class DemoGeneratorTests(unittest.TestCase):
    def test_make_demo_check_passes(self):
        proc = run_tool("tools/make_demo.py", "--check")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertEqual(proc.stdout, "examples/ is up to date (14 files)\n")
        self.assertEqual(proc.stderr, "")

    def test_example_directory_shape(self):
        names = sorted(
            path.relative_to(EXAMPLES).as_posix() for path in EXAMPLES.rglob("*") if path.is_file()
        )
        self.assertEqual(names, EXAMPLE_FILES)
        directories = [path for path in EXAMPLES.rglob("*") if path.is_dir()]
        self.assertEqual(len(directories), 10)
        clean = sorted(p.name for p in (EXAMPLES / "clean").rglob("*") if p.is_file())
        self.assertEqual(clean, ["authorized_keys", "leaf-ec.pem", "leaf-rsa.pem"])
        root = sorted(p.name for p in (EXAMPLES / "root").rglob("*") if p.is_file())
        self.assertEqual(len(root), 11)
        self.assertEqual(root.count("authorized_keys"), 3)
        bundle = (EXAMPLES / "root/keys/bundle.pem").read_text(encoding="utf-8")
        self.assertEqual(bundle.count("-----BEGIN CERTIFICATE-----"), 1)
        self.assertEqual(bundle.count("-----BEGIN EC PRIVATE KEY-----"), 1)
        malformed = (EXAMPLES / "root/broken/malformed.pem").read_text(encoding="utf-8")
        self.assertIn("not-valid-base64!!!", malformed)

    def test_root_private_key_modes_are_intentionally_loose(self):
        for name in ("root/keys/bundle.pem", "root/keys/weak-rsa.pem"):
            mode = stat.S_IMODE((EXAMPLES / name).stat().st_mode)
            # Git only stores 0644/0755, so checkout applies the umask; the fixture
            # is loose as long as group or other bits are set.
            self.assertTrue(mode & 0o077, name)
            self.assertFalse(mode & 0o111, name)

    def test_generator_writes_and_checks_temporary_directory(self):
        with tempfile.TemporaryDirectory(prefix="keyrot-demo-test-") as tmp:
            out = Path(tmp) / "examples"
            proc = run_tool("tools/make_demo.py", "--out", str(out))
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertEqual(proc.stdout, "wrote 14 files to {}\n".format(out))
            self.assertEqual(proc.stderr, "")
            self.assertEqual(example_bytes(out), example_bytes(EXAMPLES))
            check = run_tool("tools/make_demo.py", "--out", str(out), "--check")
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
            self.assertEqual(check.stdout, "examples/ is up to date (14 files)\n")

    def test_generator_is_deterministic(self):
        with tempfile.TemporaryDirectory(prefix="keyrot-demo-a-") as first:
            with tempfile.TemporaryDirectory(prefix="keyrot-demo-b-") as second:
                for directory in (first, second):
                    proc = run_tool("tools/make_demo.py", "--out", directory)
                    self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
                    self.assertEqual(proc.stderr, "")
                self.assertEqual(example_bytes(Path(first)), example_bytes(Path(second)))

    def test_check_detects_missing_changed_or_extra_files(self):
        for case in ("missing_file", "changed_file", "extra_file", "empty_directory"):
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory(prefix="keyrot-demo-stale-") as tmp:
                    copy = Path(tmp) / "examples"
                    if case != "empty_directory":
                        copy.mkdir()
                        for name in EXAMPLE_FILES:
                            source = EXAMPLES / name
                            target = copy / name
                            target.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(str(source), str(target))
                    if case == "missing_file":
                        (copy / "root/ssh/ops/authorized_keys").unlink()
                        wanted = "root/ssh/ops/authorized_keys"
                    elif case == "changed_file":
                        path = copy / "root/broken/malformed.pem"
                        path.write_text(
                            path.read_text(encoding="utf-8") + "extra\n", encoding="utf-8"
                        )
                        wanted = "root/broken/malformed.pem"
                    elif case == "extra_file":
                        extra = copy / "clean/extra.pem"
                        extra.write_text("x\n", encoding="utf-8")
                        wanted = "clean/extra.pem"
                    else:
                        wanted = None
                    proc = run_tool("tools/make_demo.py", "--out", str(copy), "--check")
                    self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                    self.assertEqual(proc.stderr, "")
                    self.assertTrue(proc.stdout.startswith("examples/ is out of date: "))
                    if wanted is None:
                        self.assertIn("clean/certs/leaf-ec.pem", proc.stdout)
                    else:
                        self.assertIn(wanted, proc.stdout)

    def test_check_missing_directory_or_regular_file(self):
        with tempfile.TemporaryDirectory(prefix="keyrot-demo-missing-") as tmp:
            missing = Path(tmp) / "examples-not-here"
            proc = run_tool("tools/make_demo.py", "--out", str(missing), "--check")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stderr, "")
            self.assertTrue(proc.stdout.startswith("examples/ is out of date: "))
            regular = Path(tmp) / "file"
            regular.write_text("x", encoding="utf-8")
            proc = run_tool("tools/make_demo.py", "--out", str(regular), "--check")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stderr, "")
            self.assertTrue(proc.stdout.startswith("examples/ is out of date: "))


class DocumentationTests(unittest.TestCase):
    def readme(self) -> str:
        return (ROOT / "README.md").read_text(encoding="utf-8")

    def test_check_readme_script_matches_current_output(self):
        proc = run_tool("scripts/check_readme.py")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "8 of 8 documented command blocks match real output\n")
        self.assertEqual(proc.stderr, "")

    def test_readme_documents_sections_and_behavior(self):
        text = normalized(self.readme())
        for phrase in (
            "# keyrot",
            "## Purpose",
            "## Problem",
            "## Features",
            "## How it works",
            "## Requirements",
            "## Installation",
            "## Quick start",
            "## CLI reference",
            "## Finding codes",
            "## JSON output",
            "## Configuration",
            "## Security notes",
            "## Limitations",
            "## Development",
            "## License",
            "keyrot inventory --now {} examples/clean".format(NOW),
            "keyrot check --now {} examples/clean".format(NOW),
            "keyrot check --now {} examples/root".format(NOW),
            "keyrot plan --now {} examples/root".format(NOW),
            "keyrot stats --now {} examples/root".format(NOW),
            "--json",
            "--now",
            "--warn-days",
            "--version",
            "Python 3.9",
            "No third-party packages",
            "MIT",
            "0.1.0",
            "Deterministic output",
            "13 finding codes",
            "cert-expired",
            "cert-expiring",
            "cert-not-yet-valid",
            "cert-weak-key",
            "cert-weak-signature",
            "authorized-key-weak",
            "authorized-key-reused",
            "authorized-key-dangerous-options",
            "private-key-weak",
            "private-key-permissions",
            "private-key-exposed",
            "private-key-unencrypted",
            "parse-error",
            "Exit codes",
            "Read-only and offline",
            "The checked-in test suite has {} tests.".format(EXPECTED_UNIT_TESTS),
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("@@" + "media", text)
        self.assertNotIn("TO" + "DO", text)

    def test_readme_console_blocks_are_only_the_checked_ones(self):
        text = self.readme()
        blocks = text.split("```console\n")[1:]
        self.assertEqual(len(blocks), 8)
        commands = [block.splitlines()[0] for block in blocks]
        self.assertEqual(
            commands,
            [
                "$ keyrot inventory --now {} examples/clean".format(NOW),
                "$ keyrot check --now {} examples/clean".format(NOW),
                "$ keyrot plan --now {} examples/clean".format(NOW),
                "$ keyrot inventory --now {} examples/root".format(NOW),
                "$ keyrot check --now {} examples/root".format(NOW),
                "$ keyrot plan --now {} examples/root".format(NOW),
                "$ keyrot stats --now {} examples/root".format(NOW),
                "$ keyrot --version",
            ],
        )

    def test_readme_json_example_matches_cli(self):
        text = self.readme()
        parts = text.split("```json\n")
        blocks = [part.split("```")[0] for part in parts[1:]]
        self.assertEqual(len(blocks), 1)
        documented = json.loads(blocks[0])
        proc = run_tool("-m", "keyrot", "inventory", "--json", "--now", NOW, "examples/clean")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertEqual(json.loads(proc.stdout), documented)
        self.assertEqual(
            list(documented),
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
        self.assertEqual(documented["tool"], "keyrot")
        self.assertEqual(documented["command"], "inventory")
        self.assertEqual(documented["now"], NOW)
        self.assertEqual(documented["paths"], ["examples/clean"])
        self.assertEqual(len(documented["certificates"]), 2)
        self.assertEqual(len(documented["authorized_keys"]), 2)
        self.assertEqual(documented["private_keys"], [])

    def test_changelog_is_current(self):
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertTrue(
            text.startswith("# Changelog\n\n## 0.1.0 — 2026-12-18\n\nInitial release.\n")
        )
        flat = normalized(text)
        for phrase in (
            "`keyrot inventory PATH...`",
            "`keyrot check PATH...`",
            "`keyrot plan PATH...`",
            "`keyrot stats PATH...`",
            "13 finding codes",
            "`--json`",
            "`--now`",
            "`--warn-days`",
            "Exit codes: 0 clean or completed, 1 findings reported by `check`, 2 usage, I/O or encoding errors",
            "matrix for Python 3.9, 3.11, 3.13 and 3.14",
            "Python 3.9+, zero runtime dependencies, {} unit tests; MIT licensed.".format(
                EXPECTED_UNIT_TESTS
            ),
            "Read-only and offline",
        ):
            self.assertIn(phrase, flat, phrase)
        self.assertEqual(
            text.rstrip("\n").splitlines()[-1],
            "- Read-only and offline: reads key material only, writes nothing, starts no subprocesses and opens no sockets.",
        )

    def test_ci_workflow_shape(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for phrase in (
            'python-version: ["3.9", "3.11", "3.13", "3.14"]',
            "actions/checkout@v7",
            "actions/setup-python@v7",
            "python -m pip install -e .",
            "python -m unittest discover -s tests -t . -v",
            "keyrot --version",
            "NOW=2026-12-18T00:00:00Z",
            'keyrot --now "$NOW" inventory examples/clean > /dev/null',
            'keyrot --now "$NOW" --json inventory examples/root > /dev/null',
            'keyrot --now "$NOW" check examples/clean > /dev/null',
            'keyrot --now "$NOW" --json check examples/clean > /dev/null',
            'keyrot --now "$NOW" plan examples/clean > /dev/null',
            'keyrot --now "$NOW" --json plan examples/root > /dev/null',
            'keyrot --now "$NOW" stats examples/clean > /dev/null',
            'keyrot --now "$NOW" --json stats examples/root > /dev/null',
            'keyrot --now "$NOW" check examples/root > /dev/null 2>&1',
            'keyrot --now "$NOW" --json check examples/root > /dev/null 2>&1',
            'keyrot --now "$NOW" inventory examples/missing > /dev/null 2>&1',
            'keyrot --now "$NOW" check README.md > /dev/null 2>&1',
            'keyrot --now "$NOW" check examples/clean --warn-days -1 > /dev/null 2>&1',
            "test $? -eq 1",
            "test $? -eq 2",
            'python-version: "3.12"',
            "python tools/make_demo.py --check",
            "python scripts/check_readme.py",
            "ruff==0.17.7",
            "ruff check .",
            "ruff format --check .",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("pip install pytest", text)

    def test_publish_script_metadata(self):
        path = ROOT / "publish.sh"
        text = path.read_text(encoding="utf-8")
        for phrase in (
            'REPO="davidpluharik-wq/keyrot"',
            "v0.1.0",
            "Offline SSH and TLS key inventory and rotation planner: finds authorized_keys reuse, certificate expiry, weak key types and loose private-key permissions.",
            '"ssh","tls","x509","security","audit","inventory","rotation","cli"',
            "8 topics",
            "repository exists",
            "already exists",
            "set -euo pipefail",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("git push --force", text)
        self.assertEqual(text.count('"names":'), 1)
        self.assertTrue(path.stat().st_mode & 0o111)
        proc = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)


class PackagingTests(unittest.TestCase):
    def pyproject(self) -> str:
        return (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    def test_readme_is_shipped_as_project_readme(self):
        pyproject = self.pyproject()
        self.assertIn('readme = "README.md"', pyproject)
        self.assertIn('keyrot = "keyrot.cli:main"', pyproject)
        self.assertIn('license-files = ["LICENSE"]', pyproject)
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        for phrase in (
            "include LICENSE",
            "include README.md",
            "include CHANGELOG.md",
            "include keyrot/py.typed",
            "recursive-include tests *.py",
            "recursive-include scripts *.py",
            "recursive-include tools *.py",
        ):
            self.assertIn(phrase, manifest, phrase)
        for name in EXAMPLE_FILES:
            self.assertIn("include examples/" + name, manifest, name)
        self.assertNotIn("recursive-include examples", manifest)

    def test_pyproject_metadata(self):
        pyproject = self.pyproject()
        for phrase in (
            'name = "keyrot"',
            'version = "0.1.0"',
            'requires-python = ">=3.9"',
            'license = "MIT"',
            "David Pluhařík",
            "https://github.com/davidpluharik-wq/keyrot",
            "Offline SSH and TLS key inventory and rotation planner",
            "line-length = 100",
            'target-version = "py39"',
            'select = ["E", "F", "I", "B"]',
            'ignore = ["E501"]',
            'known-first-party = ["keyrot"]',
            'keyrot = ["py.typed"]',
            'packages = ["keyrot"]',
            '"ssh"',
            '"tls"',
            '"x509"',
            '"security"',
            '"audit"',
            '"cli"',
        ):
            self.assertIn(phrase, pyproject, phrase)

    def test_no_runtime_dependencies_declared(self):
        pyproject = self.pyproject()
        self.assertNotIn("dependencies =", pyproject)
        self.assertNotIn("[project.optional-dependencies]", pyproject)

    def test_package_imports_only_stdlib(self):
        allowed = {
            "__future__",
            "argparse",
            "base64",
            "binascii",
            "dataclasses",
            "datetime",
            "hashlib",
            "json",
            "keyrot",
            "os",
            "pathlib",
            "re",
            "stat",
            "sys",
            "typing",
        }
        for path in sorted((ROOT / "keyrot").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for name in names:
                    self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_package_module_list(self):
        names = sorted(path.name for path in (ROOT / "keyrot").glob("*.py"))
        self.assertEqual(
            names,
            [
                "__init__.py",
                "__main__.py",
                "analyze.py",
                "certs.py",
                "cli.py",
                "der.py",
                "discovery.py",
                "errors.py",
                "model.py",
                "privatekeys.py",
                "render.py",
                "sshkeys.py",
                "timeutil.py",
            ],
        )

    def test_tools_and_scripts_import_only_stdlib(self):
        allowed = {
            "__future__",
            "argparse",
            "os",
            "pathlib",
            "subprocess",
            "sys",
            "typing",
        }
        for directory in ("tools", "scripts"):
            for path in sorted((ROOT / directory).glob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    names = []
                    if isinstance(node, ast.Import):
                        names = [alias.name.split(".")[0] for alias in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        names = [node.module.split(".")[0]]
                    for name in names:
                        self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_tests_import_only_stdlib_or_package(self):
        allowed = {
            "__future__",
            "ast",
            "base64",
            "contextlib",
            "datetime",
            "hashlib",
            "io",
            "json",
            "keyrot",
            "os",
            "pathlib",
            "re",
            "shutil",
            "stat",
            "subprocess",
            "sys",
            "tempfile",
            "tests",
            "typing",
            "unittest",
        }
        for path in sorted((ROOT / "tests").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for name in names:
                    self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_version_is_consistent(self):
        self.assertEqual(__version__, "0.1.0")
        init = (ROOT / "keyrot" / "__init__.py").read_text(encoding="utf-8")
        self.assertIn('__version__ = "0.1.0"', init)
        self.assertTrue((ROOT / "keyrot" / "py.typed").is_file())
        self.assertEqual((ROOT / "keyrot" / "py.typed").read_bytes(), b"")
        self.assertEqual((ROOT / "LICENSE").read_text(encoding="utf-8"), MIT_TEXT)


if __name__ == "__main__":
    unittest.main()
