#!/usr/bin/env python3
"""Verify that every console block in README.md matches real output."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
NOW = "2026-12-18T00:00:00Z"


def console_blocks(text: str) -> List[str]:
    parts = text.split("```console\n")
    return [part.split("```")[0] for part in parts[1:]]


def ensure_example_modes() -> None:
    """Checked-in key fixtures are documented as 0644; git checkout applies the umask."""

    for name in ("root/keys/bundle.pem", "root/keys/weak-rsa.pem"):
        try:
            os.chmod(str(ROOT / "examples" / name), 0o644)
        except OSError:
            pass


def run(*args: str, expect: int) -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "keyrot", *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    if proc.returncode != expect:
        raise SystemExit(
            "command exited {}, expected {}: keyrot {}\n{}".format(
                proc.returncode, expect, " ".join(args), proc.stderr
            )
        )
    return proc.stdout


def expected_blocks() -> List[Tuple[str, str]]:
    specs = [
        (
            "clean-inventory",
            ("inventory", "--now", NOW, "examples/clean"),
            0,
            "$ keyrot inventory --now {} examples/clean\n".format(NOW),
        ),
        (
            "clean-check",
            ("check", "--now", NOW, "examples/clean"),
            0,
            "$ keyrot check --now {} examples/clean\n".format(NOW),
        ),
        (
            "clean-plan",
            ("plan", "--now", NOW, "examples/clean"),
            0,
            "$ keyrot plan --now {} examples/clean\n".format(NOW),
        ),
        (
            "root-inventory",
            ("inventory", "--now", NOW, "examples/root"),
            0,
            "$ keyrot inventory --now {} examples/root\n".format(NOW),
        ),
        (
            "root-check",
            ("check", "--now", NOW, "examples/root"),
            1,
            "$ keyrot check --now {} examples/root\n".format(NOW),
        ),
        (
            "root-plan",
            ("plan", "--now", NOW, "examples/root"),
            0,
            "$ keyrot plan --now {} examples/root\n".format(NOW),
        ),
        (
            "root-stats",
            ("stats", "--now", NOW, "examples/root"),
            0,
            "$ keyrot stats --now {} examples/root\n".format(NOW),
        ),
        (
            "version",
            ("--version",),
            0,
            "$ keyrot --version\n",
        ),
    ]
    return [(label, command + run(*args, expect=expect)) for label, args, expect, command in specs]


def _closest(blocks: List[str], wanted: str) -> str:
    def score(block: str) -> int:
        return len(set(block.splitlines()) & set(wanted.splitlines()))

    return max(blocks, key=score)


def main() -> int:
    ensure_example_modes()
    documented = console_blocks(README.read_text(encoding="utf-8"))
    expected = expected_blocks()
    failures = 0
    checked = 0
    for label, wanted in expected:
        if wanted not in documented:
            failures += 1
            print("DRIFT  {}".format(label))
            closest = _closest(documented, wanted)
            for real, shown in zip(wanted.splitlines(), closest.splitlines()):
                if real != shown:
                    print("   real:   {}".format(real))
                    print("   README: {}".format(shown))
            continue
        checked += 1
    print("{} of {} documented command blocks match real output".format(checked, len(expected)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
