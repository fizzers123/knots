"""The site file (OS-002): the owner's own values, read from one untracked file.

``infra/site/site.env`` holds what must never be in a tracked file: the hosts' addresses,
the public names and domain, the proxy, the users, the git server. It is git-ignored and
must be private to its owner (mode 0600); ``infra/site/site.env.example`` documents every
key with placeholders. A reader asks for a key by name: a key the file does not hold is an
error that names the key, so a forgotten line is never read as "empty".

Messages name the file, the key and the line number, never a value: the values are what
must not leak into a log. A value is plain text (letters, digits and ``. _ : / @ , ~ + = %
-``), so a Makefile or a shell can use it without quoting surprises. Standard library only,
so it runs before ``make setup``.

    python3 -I scripts/homelab/site_file.py get KNOTS_SITE_PROXY        # the value, or an error
    python3 -I scripts/homelab/site_file.py get --optional KNOTS_SITE_PROXY   # empty without a file
    python3 -I scripts/homelab/site_file.py check                       # every example key there
"""

from __future__ import annotations

import argparse
import re
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SITE_DIR = ROOT / "infra" / "site"
SITE_FILE = SITE_DIR / "site.env"
EXAMPLE = SITE_DIR / "site.env.example"

KEY = re.compile(r"KNOTS_SITE_[A-Z0-9_]+")
SAFE_VALUE = re.compile(r"[A-Za-z0-9._:/@,~+=%-]*")
PUBLIC_KEYS = "KNOTS_SITE_PUBLIC_KEYS"
LIST_KEYS = frozenset({"KNOTS_SITE_LOCAL_USERS", PUBLIC_KEYS})
OTHERS_MAY_READ = stat.S_IRWXG | stat.S_IRWXO

EXIT_REFUSED = 2


class SiteError(Exception):
    """A site file that cannot be used, or a key it does not hold. The message never holds
    a value."""


def shown(path: Path) -> str:
    """A path as a message names it: relative to the repository when inside it, so a
    message never carries the absolute path and with it the local user's name."""
    absolute = path.resolve()
    if absolute.is_relative_to(ROOT):
        return str(absolute.relative_to(ROOT))
    return path.name


def parse(text: str, source: Path) -> dict[str, str]:
    """``KEY=VALUE`` lines; blank lines and lines starting with ``#`` are skipped."""
    values: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, separator, value = stripped.partition("=")
        if not separator or KEY.fullmatch(key) is None:
            raise SiteError(f"{shown(source)}:{number}: not a KNOTS_SITE_<NAME>=<value> line")
        if SAFE_VALUE.fullmatch(value) is None:
            raise SiteError(
                f"{shown(source)}:{number}: {key} has a character outside letters, digits and "
                ". _ : / @ , ~ + = % - (no quotes, no spaces)"
            )
        if key in values:
            raise SiteError(f"{shown(source)}:{number}: {key} is set twice")
        values[key] = value
    return values


def require_private(path: Path) -> None:
    """The site file names the owner's machines: only its owner reads it (NFR-07's spirit
    for the owner's own data)."""
    mode = path.stat().st_mode
    if not stat.S_ISREG(mode):
        raise SiteError(f"{shown(path)} is not a regular file")
    if mode & OTHERS_MAY_READ:
        raise SiteError(f"{shown(path)} is readable by others: chmod 600 {shown(path)}")


def load(path: Path = SITE_FILE) -> dict[str, str]:
    """The owner's site file. Refused when it is missing, not private or malformed."""
    if not path.exists():
        raise SiteError(f"{shown(path)} is missing: copy {shown(EXAMPLE)} and chmod 600")
    require_private(path)
    return parse(path.read_text(encoding="utf-8"), path)


def load_example(path: Path = EXAMPLE) -> dict[str, str]:
    """The committed example: placeholders only, so it need not be private."""
    return parse(path.read_text(encoding="utf-8"), path)


def value(values: dict[str, str], key: str, source: Path = SITE_FILE) -> str:
    """One key's value; an error that names the key when the file does not hold it."""
    if key not in values:
        raise SiteError(f"{shown(source)} has no {key}: add it as in {shown(EXAMPLE)}")
    return values[key]


def missing_keys(values: dict[str, str], example: dict[str, str]) -> list[str]:
    return sorted(set(example) - set(values))


def public_keys(values: dict[str, str]) -> frozenset[str]:
    """The keys whose values the owner has made public on purpose (``KNOTS_SITE_PUBLIC_KEYS``,
    OS-003), such as a git login that is also the public repository's account. Only a key the
    file holds may be named, and never this key itself, so a typo never makes a value public
    unseen. A named item that is no site key is refused by its position, since it may be a
    value pasted by mistake."""
    named = [item for item in values.get(PUBLIC_KEYS, "").split(",") if item]
    for position, key in enumerate(named, start=1):
        if KEY.fullmatch(key) is None:
            raise SiteError(f"{PUBLIC_KEYS}: item {position} is not a KNOTS_SITE_<NAME> key")
        if key == PUBLIC_KEYS:
            raise SiteError(f"{PUBLIC_KEYS} names itself: list the keys whose values are public")
        if key not in values:
            raise SiteError(f"{PUBLIC_KEYS} names {key}, which the file does not hold")
    return frozenset(named)


def private_values(values: dict[str, str]) -> dict[str, list[str]]:
    """Every non-empty value per key, a list key split at its commas: what a scan of the
    tracked files must never find (OS-003). The one skip of the scans: the keys
    :func:`public_keys` names, and ``KNOTS_SITE_PUBLIC_KEYS`` itself, which holds key names."""
    skipped = public_keys(values) | {PUBLIC_KEYS}
    found: dict[str, list[str]] = {}
    for key, raw in values.items():
        if key in skipped:
            continue
        items = raw.split(",") if key in LIST_KEYS else [raw]
        kept = [item for item in items if item]
        if kept:
            found[key] = kept
    return found


def _get(path: Path, key: str, optional: bool) -> str:
    if KEY.fullmatch(key) is None:
        raise SiteError(f"not a site key: {key}")
    if optional and not path.exists():
        return ""
    return value(load(path), key, path)


def _check(path: Path) -> list[str]:
    return missing_keys(load(path), load_example())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--file", type=Path, default=SITE_FILE)
    commands = parser.add_subparsers(dest="command", required=True)
    get = commands.add_parser("get", help="print one key's value")
    get.add_argument("key")
    get.add_argument("--optional", action="store_true", help="print nothing without a file")
    commands.add_parser("check", help="name every key of the example the file lacks")
    args = parser.parse_args(argv)
    path: Path = args.file
    try:
        if args.command == "get":
            sys.stdout.write(_get(path, args.key, args.optional) + "\n")
            return 0
        missing = _check(path)
    except SiteError as error:
        sys.stderr.write(f"site file: {error}\n")
        return EXIT_REFUSED
    for key in missing:
        sys.stderr.write(f"site file: {shown(path)} has no {key}\n")
    if missing:
        return EXIT_REFUSED
    sys.stdout.write(f"site file: {shown(path)} holds every key of the example\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
