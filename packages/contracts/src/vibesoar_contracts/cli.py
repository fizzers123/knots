"""``vs-contracts``: write the generated artifacts of this package."""

import argparse
import sys
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OPENAPI = PACKAGE_ROOT / "openapi.json"
DEFAULT_FIXTURES = PACKAGE_ROOT.parent / "contracts-ts" / "src" / "fixtures.json"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="vs-contracts")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, default in (("openapi", DEFAULT_OPENAPI), ("fixtures", DEFAULT_FIXTURES)):
        cmd = sub.add_parser(name, help=f"write {default.name}")
        cmd.add_argument("--out", type=Path, default=default)
    args = parser.parse_args(argv)

    if args.command == "openapi":
        from vibesoar_contracts.openapi import render_openapi

        text = render_openapi()
    else:
        from vibesoar_contracts.fixtures import render_fixtures

        text = render_fixtures()
    out: Path = args.out
    out.write_text(text, encoding="utf-8")
    sys.stdout.write(f"wrote {out}\n")
