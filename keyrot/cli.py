"""Command line interface for keyrot."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, Optional, Sequence

from keyrot import __version__
from keyrot.analyze import analyze
from keyrot.errors import InputError, KeyrotError
from keyrot.model import Options
from keyrot.render import (
    check_to_dict,
    inventory_to_dict,
    plan_to_dict,
    render_check,
    render_inventory,
    render_plan,
    render_stats,
    stats_to_dict,
)
from keyrot.timeutil import parse_timestamp, utc_now


class CliParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        sys.stderr.write("keyrot: {}\n".format(message))
        raise SystemExit(2)


def dump_json(data: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(data, indent=2) + "\n")


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="emit JSON instead of text",
    )
    parser.add_argument(
        "--now",
        metavar="TIMESTAMP",
        default=argparse.SUPPRESS,
        help="reference time for expiry checks (ISO 8601 with timezone or date; default now)",
    )
    parser.add_argument(
        "--warn-days",
        metavar="N",
        default=argparse.SUPPRESS,
        help="warn when a certificate expires within N days (default 30)",
    )


def build_parser() -> CliParser:
    parser = CliParser(
        prog="keyrot",
        description=(
            "Inventory SSH and TLS key material offline and plan rotations: finds "
            "authorized_keys reuse, certificate expiry, weak keys and loose private-key "
            "permissions."
        ),
    )
    parser.add_argument("--version", action="version", version="keyrot {}".format(__version__))
    _add_common(parser)
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    inventory = subparsers.add_parser(
        "inventory",
        parents=[_common_parent()],
        help="print every certificate, authorized key and private key found",
        description=(
            "Print the full inventory grouped by certificates, authorized_keys entries "
            "and private keys. Always exits 0 unless the input cannot be read."
        ),
    )
    inventory.add_argument("paths", metavar="PATH", nargs="+", help="file or directory to scan")
    inventory.set_defaults(func=cmd_inventory)

    check = subparsers.add_parser(
        "check",
        parents=[_common_parent()],
        help="print findings and exit 1 when any finding is reported",
        description=(
            "Print one line per finding and exit 1 when at least one finding is "
            "reported, 0 when there are none."
        ),
    )
    check.add_argument("paths", metavar="PATH", nargs="+", help="file or directory to scan")
    check.set_defaults(func=cmd_check)

    plan = subparsers.add_parser(
        "plan",
        parents=[_common_parent()],
        help="print prioritized rotation steps derived from the findings",
        description=(
            "Print prioritized high, medium and low rotation steps derived from the "
            "findings. Always exits 0 unless the input cannot be read."
        ),
    )
    plan.add_argument("paths", metavar="PATH", nargs="+", help="file or directory to scan")
    plan.set_defaults(func=cmd_plan)

    stats = subparsers.add_parser(
        "stats",
        parents=[_common_parent()],
        help="print inventory, finding and rotation-step counts",
        description="Print counts of certificates, authorized keys, private keys, findings and steps.",
    )
    stats.add_argument("paths", metavar="PATH", nargs="+", help="file or directory to scan")
    stats.set_defaults(func=cmd_stats)

    return parser


def _common_parent() -> CliParser:
    parent = CliParser(add_help=False)
    _add_common(parent)
    return parent


def _options(args: argparse.Namespace) -> Options:
    raw_warn = getattr(args, "warn_days", "30")
    try:
        warn_days = int(str(raw_warn))
    except ValueError:
        raise InputError("invalid --warn-days: {}".format(raw_warn)) from None
    if warn_days < 0:
        raise InputError("invalid --warn-days: {}".format(raw_warn))
    raw_now = getattr(args, "now", None)
    now = parse_timestamp(raw_now) if raw_now is not None else utc_now()
    return Options(now=now, warn_days=warn_days, json=bool(getattr(args, "json", False)))


def _analyze(args: argparse.Namespace) -> Any:
    options = _options(args)
    return analyze(args.paths, options.now, options.warn_days)


def cmd_inventory(args: argparse.Namespace) -> int:
    inventory = _analyze(args)
    if getattr(args, "json", False):
        dump_json(inventory_to_dict(inventory))
    else:
        sys.stdout.write(render_inventory(inventory))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    inventory = _analyze(args)
    if getattr(args, "json", False):
        dump_json(check_to_dict(inventory))
    else:
        sys.stdout.write(render_check(inventory))
    return 0 if inventory.ok else 1


def cmd_plan(args: argparse.Namespace) -> int:
    inventory = _analyze(args)
    if getattr(args, "json", False):
        dump_json(plan_to_dict(inventory))
    else:
        sys.stdout.write(render_plan(inventory))
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    inventory = _analyze(args)
    if getattr(args, "json", False):
        dump_json(stats_to_dict(inventory))
    else:
        sys.stdout.write(render_stats(inventory))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not getattr(args, "command", None):
        parser.error("a command is required (inventory, check, plan, stats)")
    try:
        return int(args.func(args))
    except KeyrotError as exc:
        sys.stderr.write("keyrot: {}\n".format(exc))
        return 2
