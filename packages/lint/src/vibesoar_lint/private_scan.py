"""VL-11 (OS-003): no value of the owner's site in the repository.

KNOTS is published as open source, so a file git would publish must hold none of the
owner's own values. They come from two untracked files in a site folder (``infra/site/`` by
default):

- ``site.env``, read through OS-002's ``scripts/homelab/site_file.py`` (``load`` and
  ``private_values``, not a copy): every non-empty value per key, a list key split at its
  commas, and every address inside ``KNOTS_SITE_LAN_RANGE``. The keys the owner names in
  ``KNOTS_SITE_PUBLIC_KEYS`` hold values made public on purpose; ``private_values`` leaves
  them out, the one skip this rule and OS-002's check share;
- ``private-words.txt``, the deny list: one name, email or word per line that the owner never
  wants published, ``#`` lines and blank lines skipped.

Both must be private to their owner (mode 0600). A value matches as a whole word, ignoring
case: a letter, digit or ``_`` on either side makes it part of another word, so a short user
name inside a field name is no finding. A site value that equals the example's placeholder
for the same key, where that placeholder is a documentation address or a ``.example`` name,
is public by definition and skipped; any other value is looked for.

The scan reads every file ``git ls-files --cached --others --exclude-standard`` names: the
content of each file, each path and each symlink's target. A finding names the file, the
line and the key or the deny list's line, never the value; a path that holds a value is
printed with the value masked. Without a site file the deny list alone is used; with neither,
the scan says so and passes, because a stranger's checkout holds nothing private.
"""

import ipaddress
import os
import re
from collections.abc import Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, replace
from enum import StrEnum
from functools import partial
from importlib.util import module_from_spec, spec_from_file_location
from multiprocessing import get_context
from pathlib import Path
from types import ModuleType
from typing import Final, Protocol, cast

from vibesoar_lint.findings import Finding, RuleText
from vibesoar_lint.tools import git

RULE: Final = RuleText(
    id="VL-11",
    title="A private value of the owner's site in the repository",
    fix=(
        'Name the value by its role ("the test host\'s address", "the owner") or write the '
        "example's placeholder (a documentation address such as 192.0.2.10, a `.example` "
        "name); a script reads the real value from the site file "
        "(`python3 -I scripts/homelab/site_file.py get <KEY>`). Never quote the value, not "
        "even as a do-not-use example."
    ),
    example="infra/site/site.env.example",
)
SITE_DIR: Final = "infra/site"
SITE_FILE: Final = "site.env"
EXAMPLE_FILE: Final = "site.env.example"
WORDS_FILE: Final = "private-words.txt"
LAN_KEY: Final = "KNOTS_SITE_LAN_RANGE"
PUBLIC_KEYS: Final = "KNOTS_SITE_PUBLIC_KEYS"
COMMENT_MARK: Final = "#"
OWN_CHECKOUT: Final = Path(__file__).resolve().parents[4]
SITE_READER: Final = OWN_CHECKOUT / "scripts" / "homelab" / "site_file.py"
SITE_READER_NAME: Final = "vibesoar_lint_site_file"
WORD_CHARACTER: Final = "A-Za-z0-9_"
EXAMPLE_SUFFIX: Final = ".example"
DOCUMENTATION_NETWORKS: Final = tuple(
    ipaddress.ip_network(network)
    for network in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
IPV4_CANDIDATE: Final = re.compile(r"(?<![0-9.])\d{1,3}(?:\.\d{1,3}){3}(?![0-9])")
IPV6_CANDIDATE: Final = re.compile(
    r"(?<![0-9A-Fa-f:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Fa-f:])"
)
LAN_LABEL: Final = f"an address inside {LAN_KEY}"
UNKNOWN_LABEL: Final = "a value"
IPV4_VERSION: Final = 4
ENCODING: Final = "utf-8"
READ_ERRORS: Final = "surrogateescape"
SCAN_WORKERS: Final = 4
SCAN_CHUNK: Final = 64
WORKER_START: Final = "forkserver"

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class PrivateScanError(ValueError):
    """A site file or deny list that cannot be used. The message never holds a value."""


class SiteReader(Protocol):
    """The part of OS-002's ``scripts/homelab/site_file.py`` this rule calls."""

    SiteError: type[Exception]

    def load(self, path: Path) -> dict[str, str]: ...

    def load_example(self, path: Path) -> dict[str, str]: ...

    def private_values(self, values: dict[str, str]) -> dict[str, list[str]]: ...

    def public_keys(self, values: dict[str, str]) -> frozenset[str]: ...

    def require_private(self, path: Path) -> None: ...


def site_reader(path: Path = SITE_READER) -> SiteReader:
    """OS-002's reader, loaded from this checkout by its path: the homelab scripts are plain
    files, not a package, and run before ``make setup``."""
    spec = spec_from_file_location(SITE_READER_NAME, path)
    if spec is None or spec.loader is None:
        raise PrivateScanError(f"the site file reader {path.name} cannot be loaded")
    module: ModuleType = module_from_spec(spec)
    spec.loader.exec_module(module)
    return cast(SiteReader, module)


class Place(StrEnum):
    """Where in a published file a value was found."""

    CONTENT = "this line holds"
    PATH = "the file's path holds"
    TARGET = "the symlink's target holds"


@dataclass(frozen=True)
class Needles:
    """What the scan looks for: one pattern of every value with each value's label (by its
    lower case), and the LAN."""

    pattern: re.Pattern[str] | None
    labels: dict[str, str]
    lan: Network | None

    def __bool__(self) -> bool:
        return self.pattern is not None or self.lan is not None

    def label(self, match: re.Match[str]) -> str:
        return self.labels.get(match.group().lower(), UNKNOWN_LABEL)


@dataclass(frozen=True)
class Sources:
    """The site folder's files that were there, for the note the report prints."""

    site_file: bool
    words_file: bool
    public_keys: int = 0


NOTHING: Final = Needles(None, {}, None)


def needles_of(values: Iterable[tuple[str, str]], lan: Network | None) -> Needles:
    """One alternation, longest value first, so a host name wins over the domain inside it;
    of two equal values the first label is kept."""
    labels: dict[str, str] = {}
    for label, text in values:
        labels.setdefault(text.lower(), label)
    if not labels:
        return Needles(None, {}, lan)
    alternatives = "|".join(re.escape(text) for text in sorted(labels, key=len, reverse=True))
    pattern = re.compile(
        f"(?<![{WORD_CHARACTER}])(?:{alternatives})(?![{WORD_CHARACTER}])", re.IGNORECASE
    )
    return Needles(pattern, labels, lan)


def within(network: Network, documented: Network) -> bool:
    return (
        network.version == documented.version
        and int(documented.network_address) <= int(network.network_address)
        and int(network.broadcast_address) <= int(documented.broadcast_address)
    )


def is_documentation(placeholder: str) -> bool:
    """A documentation address or network, or a ``.example`` name: public by definition."""
    if placeholder.lower().endswith(EXAMPLE_SUFFIX):
        return True
    try:
        network = ipaddress.ip_network(placeholder, strict=False)
    except ValueError:
        return False
    return any(within(network, documented) for documented in DOCUMENTATION_NETWORKS)


def value_label(key: str, index: int, count: int) -> str:
    if count == 1:
        return f"the value of {key}"
    return f"value {index + 1} of {key}"


def lan_network(text: str) -> Network:
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError as error:
        raise PrivateScanError(
            f"{LAN_KEY} is not a network (a CIDR such as 192.0.2.0/24)"
        ) from error


def left_as_placeholder(items: list[str], placeholder: str | None) -> bool:
    """The owner left the example's documentation placeholder in place: nothing private."""
    return placeholder is not None and items == [placeholder] and is_documentation(placeholder)


def site_needles(
    values: dict[str, list[str]], example: dict[str, str]
) -> tuple[list[tuple[str, str]], Network | None]:
    """Every value to look for with its label, and the LAN."""
    found: list[tuple[str, str]] = []
    lan: Network | None = None
    for key, items in values.items():
        if left_as_placeholder(items, example.get(key)):
            continue
        found += [(value_label(key, i, len(items)), item) for i, item in enumerate(items)]
        if key == LAN_KEY:
            lan = lan_network(items[0])
    return found, lan


def deny_list(path: Path) -> list[tuple[str, str]]:
    """The deny list's entries, each labelled by its line in the file."""
    entries: list[tuple[str, str]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        entry = line.strip()
        if entry and not entry.startswith(COMMENT_MARK):
            entries.append((f"line {number} of the deny list {WORDS_FILE}", entry))
    return entries


def load_needles(site_dir: Path, reader: SiteReader | None = None) -> tuple[Needles, Sources]:
    """The values of the site folder's two files. A file that is there but readable by
    others, or malformed, is refused: the scan never runs on half its values."""
    site_path, words_path = site_dir / SITE_FILE, site_dir / WORDS_FILE
    sources = Sources(site_path.exists(), words_path.exists())
    if not sources.site_file and not sources.words_file:
        return NOTHING, sources
    read = reader or site_reader()
    found: list[tuple[str, str]] = []
    lan: Network | None = None
    try:
        if sources.site_file:
            example_path = site_dir / EXAMPLE_FILE
            example = read.load_example(example_path) if example_path.exists() else {}
            values = read.load(site_path)
            found, lan = site_needles(read.private_values(values), example)
            sources = replace(sources, public_keys=len(read.public_keys(values)))
        if sources.words_file:
            read.require_private(words_path)
            found += deny_list(words_path)
    except read.SiteError as error:
        raise PrivateScanError(str(error)) from error
    return needles_of(found, lan), sources


def lan_addresses(text: str, lan: Network) -> Iterator[re.Match[str]]:
    candidates = IPV4_CANDIDATE if lan.version == IPV4_VERSION else IPV6_CANDIDATE
    for match in candidates.finditer(text):
        try:
            address = ipaddress.ip_address(match.group())
        except ValueError:
            continue
        inside = int(lan.network_address) <= int(address) <= int(lan.broadcast_address)
        if address.version == lan.version and inside:
            yield match


def hits(text: str, needles: Needles) -> Iterator[tuple[int, int, str]]:
    """Each place a value is, as start, end and label."""
    if needles.pattern is not None:
        for match in needles.pattern.finditer(text):
            yield match.start(), match.end(), needles.label(match)
    if needles.lan is not None:
        for match in lan_addresses(text, needles.lan):
            yield match.start(), match.end(), LAN_LABEL


def masked(path: str, needles: Needles) -> str:
    """The path as a message may print it: every value in it replaced by its label."""
    spans: list[tuple[int, int, str]] = []
    for start, end, label in sorted(hits(path, needles)):
        if spans and start < spans[-1][1]:
            first_start, first_end, first_label = spans[-1]
            spans[-1] = (first_start, max(first_end, end), first_label)
        else:
            spans.append((start, end, label))
    shown = path
    for start, end, label in reversed(spans):
        shown = f"{shown[:start]}<{label}>{shown[end:]}"
    return shown


def line_of(text: str, start: int) -> int:
    return text.count("\n", 0, start) + 1


def message(place: Place, label: str) -> str:
    return f"{place.value} {label}, a private value of the owner's site (never printed)"


def place_findings(shown: str, text: str, needles: Needles, place: Place) -> list[Finding]:
    """One finding per line and label: a value twice on one line is one finding."""
    lines = sorted(
        {
            (line_of(text, start) if place is Place.CONTENT else 0, label)
            for start, _, label in hits(text, needles)
        }
    )
    return [Finding(shown, line, RULE, message(place, label)) for line, label in lines]


def file_findings(root: Path, needles: Needles, path: str) -> list[Finding]:
    full = root / path
    shown = masked(path, needles)
    found = place_findings(shown, path, needles, Place.PATH)
    if full.is_symlink():
        return found + place_findings(shown, os.readlink(full), needles, Place.TARGET)
    if full.is_file():
        text = full.read_bytes().decode(ENCODING, READ_ERRORS)
        found += place_findings(shown, text, needles, Place.CONTENT)
    return found


def published_paths(root: Path) -> list[str]:
    """What git would publish: the tracked files and the untracked ones it does not ignore."""
    listed = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    return sorted({path for path in listed.decode(ENCODING, READ_ERRORS).split("\0") if path})


def private_findings(root: Path, needles: Needles) -> list[Finding]:
    if not needles:
        return []
    paths = published_paths(root)
    reading = partial(file_findings, root, needles)
    with ProcessPoolExecutor(SCAN_WORKERS, mp_context=get_context(WORKER_START)) as pool:
        found = [f for chunk in pool.map(reading, paths, chunksize=SCAN_CHUNK) for f in chunk]
    return sorted(found)


def public_part(sources: Sources) -> str:
    """How many keys the owner made public, never which values."""
    if sources.public_keys == 0:
        return ""
    keys = "1 key" if sources.public_keys == 1 else f"{sources.public_keys} keys"
    return f" ({keys} made public by {PUBLIC_KEYS} skipped)"


def sources_note(sources: Sources, site_dir: str) -> str:
    site, words = f"{site_dir}/{SITE_FILE}", f"{site_dir}/{WORDS_FILE}"
    public = public_part(sources)
    if sources.site_file and sources.words_file:
        return f"{RULE.id}: looked for the values of {site}{public} and {words}"
    if sources.site_file:
        return f"{RULE.id}: looked for the values of {site}{public}; there is no {words}"
    if sources.words_file:
        return f"{RULE.id}: there is no {site}, so it looked for the deny list {words} only"
    return (
        f"{RULE.id}: there is no {site} and no {words}: nothing private to look for, so the "
        "scan passes"
    )
