"""KL-13: an IP address, a domain, a mail address or a file hash written into the code of
content that acts or decides: an act or decide notebook, a legacy flow of a decision
stage, a connector action script. The value must come from the input or a parameter.

Not read: the notebook's ``parameters`` cell and a function's parameter defaults (both are
parameters, which the run can override), and docstrings (text that does not act)."""

import ast
import ipaddress
import re
from collections.abc import Iterator
from typing import Final

from knots.lint import _paved as p
from knots.lint._model import Content, ContentKind, Hit, Rule, Severity
from knots.lint._walk import Tree, docstring_nodes, string_constants, trees, unique
from knots.notebook import DECISION_STAGES

INDICATOR: Final = "KL-13"
ACTING_KINDS: Final = frozenset({"act", "decide"})

IPV4: Final = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.])")
IPV6: Final = re.compile(r"(?<![\w:.])[0-9A-Fa-f]*(?::[0-9A-Fa-f]*){2,7}(?:/\d{1,3})?(?![\w:.])")
HEX_DIGIT: Final = re.compile(r"[0-9A-Fa-f]")
HASH: Final = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{32,128}(?![0-9A-Za-z])")
HASH_LENGTHS: Final = frozenset({32, 40, 64, 128})
URL_HOST: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://(?:[^\s/@]+@)?[A-Za-z0-9\[]")
MAIL: Final = re.compile(r"[\w.+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}(?![\w.-])")
HOST: Final = re.compile(
    r"(?<![\w.@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,63})(?![\w.-])"
)
TLDS: Final = frozenset(
    {
        "example",
        "test",
        "invalid",
        "localhost",
        "local",
        "internal",
        "corp",
        "lan",
        "home",
        "intranet",
        "onion",
        "arpa",
        "com",
        "net",
        "org",
        "edu",
        "gov",
        "mil",
        "int",
        "info",
        "biz",
        "io",
        "co",
        "xyz",
        "top",
        "online",
        "site",
        "bank",
        "ch",
        "li",
        "de",
        "at",
        "fr",
        "it",
        "eu",
        "uk",
        "nl",
        "be",
        "lu",
        "es",
        "pt",
        "se",
        "dk",
        "fi",
        "ie",
        "cz",
        "hu",
        "ro",
        "gr",
        "ru",
        "cn",
        "jp",
        "kr",
        "us",
        "ca",
        "au",
        "nz",
        "br",
        "mx",
        "za",
        "tr",
        "ua",
        "il",
        "sg",
        "hk",
        "tw",
        "ae",
        "sa",
        "ir",
        "kp",
        "by",
        "su",
        "ws",
        "tk",
        "cc",
        "ly",
    }
)
"""The top-level domains KL-13 recognises: the reserved names (RFC 2606, RFC 6762), the
common generic ones and the country codes a Swiss bank's traffic meets. Left out on
purpose: country codes that are also file extensions or field paths (``py``, ``sh``,
``md``, ``rs``, ``ps``, ``pl``, ``id``, ``so``, ``in``), so ``report.csv``, ``run.sh``
and ``user.id`` are never a domain."""


def acting(content: Content) -> bool:
    if content.kind is ContentKind.ACTION_SCRIPT:
        return True
    notebook = content.notebook
    meta = notebook.metadata.get("knots") if notebook is not None else None
    if not isinstance(meta, dict):
        return False
    if content.kind is ContentKind.NOTEBOOK:
        return meta.get("kind") in ACTING_KINDS
    return meta.get("stage") in DECISION_STAGES


def check(content: Content) -> list[Hit]:
    if not acting(content):
        return []
    parameters = content.notebook.parameters_cell if content.notebook is not None else None
    read = [tree for tree in trees(content) if parameters is None or tree.cell != parameters.index]
    return unique(hit for tree in read for hit in _literals(tree))


def _parameter_defaults(module: ast.Module) -> set[int]:
    found: set[int] = set()
    for node in ast.walk(module):
        if isinstance(node, ast.arguments):
            for default in [*node.defaults, *(d for d in node.kw_defaults if d is not None)]:
                found.update(id(inner) for inner in ast.walk(default))
    return found


def _literals(tree: Tree) -> Iterator[Hit]:
    skipped = docstring_nodes(tree.module) | _parameter_defaults(tree.module)
    for constant, text in string_constants(tree.module):
        if id(constant) in skipped:
            continue
        label = indicator(text)
        if label is not None:
            yield Hit(
                INDICATOR,
                tree.at(constant),
                f"a string literal in code that acts or decides holds {label}",
            )


def indicator(text: str) -> str | None:
    """What kind of indicator ``text`` holds, or ``None``. Never the value."""
    if _address(text):
        return "an IP address or network"
    if any(len(m.group(0)) in HASH_LENGTHS for m in HASH.finditer(text)):
        return "a file hash"
    if MAIL.search(text):
        return "a mail address"
    if URL_HOST.search(text):
        return "a URL with a host"
    if any(m.group(1).lower() in TLDS for m in HOST.finditer(text)):
        return "a domain name"
    return None


def _address(text: str) -> bool:
    for match in (*IPV4.finditer(text), *IPV6.finditer(text)):
        candidate = match.group(0)
        if not HEX_DIGIT.search(candidate):
            continue
        try:
            ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            continue
        return True
    return False


RULE: Final = Rule(
    id=INDICATOR,
    source="AN-072",
    severity=Severity.BLOCKING,
    title="An IP, domain or hash literal in code that acts or decides",
    applies_to=p.EVERYTHING,
    fix=(
        "Take the value from the input or a parameter, never from the code: in a decide or "
        "act notebook read it from the item (knots.batch()) or the parameters cell "
        "(knots.parameters()); in a script from ctx.params. A list of networks or domains "
        "the bank maintains belongs in a parameter, where a run can override it and a "
        "review sees it."
    ),
    example=p.DECIDE_EXAMPLE,
    script_example=p.SCRIPT_EXAMPLE,
    why=(
        "An indicator written into the code that acts blocks, isolates or scores the same "
        "value for every run, outside the ticket's evidence, and only a code change and a "
        "promotion remove it."
    ),
    origin="AN-072",
    bad=p.decide(
        "import knots\n\n"
        "for item in knots.batch():\n"
        '    if item.get("ip") == "203.0.113.47":\n'
        '        knots.emit_verdict(str(item.get("id")), "malicious")\n'
    ),
    good=p.decide(
        "import knots\n\n"
        'blocked = set(knots.parameters().get("blockedAddresses", []))\n'
        "for item in knots.batch():\n"
        '    if item.get("ip") in blocked:\n'
        '        knots.emit_verdict(str(item.get("id")), "malicious")\n'
    ),
)
