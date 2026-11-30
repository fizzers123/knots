"""KL-12: a secret-like literal in the code (NFR-08). A string literal assigned to,
passed as or compared with a name that says it is a secret (ruff's S105, S106 and S107,
raised to blocking), or a literal that has the shape of a credential wherever it is."""

import ast
import itertools
import re
from collections.abc import Iterator
from typing import Final

from knots.lint import _paved as p
from knots.lint._model import Content, Hit, Location, Rule, Severity
from knots.lint._walk import Tree, string_constants, trees

CREDENTIAL: Final = "KL-12"

SECRET_WORDS: Final = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "secret",
        "token",
        "apikey",
        "accesskey",
        "secretkey",
        "privatekey",
        "credential",
        "credentials",
        "bearer",
        "authorization",
    }
)
WORD: Final = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+")

SHAPES: Final = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "a private key"),
    (re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@"), "a URL with a password"),
    (
        re.compile(r"(?i)(?:^|[;\s])(?:password|pwd|accountkey)\s*=\s*[^\s;]+"),
        "a connection string with a password",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        "a JSON web token",
    ),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "a cloud access key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "a source control token"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), "a chat platform token"),
    (re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}"), "an HTTP credential"),
)


def secret_name(name: str) -> bool:
    words = [w.lower() for w in WORD.findall(name)]
    pairs = {a + b for a, b in itertools.pairwise(words)}
    return bool(SECRET_WORDS & (set(words) | pairs))


def non_empty_string(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value != ""


def target_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        key = node.slice
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            return key.value
    return None


def check(content: Content) -> list[Hit]:
    """One hit per line: a named secret, else the first shape found."""
    hits = [hit for tree in trees(content) for hit in (*_named(tree), *_shaped(tree))]
    seen: set[Location] = set()
    kept: list[Hit] = []
    for hit in hits:
        if hit.location not in seen:
            seen.add(hit.location)
            kept.append(hit)
    return kept


NAMED: Final = "a string literal is given to a name that says it holds a secret"


def _named(tree: Tree) -> Iterator[Hit]:
    for node in ast.walk(tree.module):
        for name, value, where in _bindings(node):
            if name is not None and secret_name(name) and non_empty_string(value):
                yield Hit(CREDENTIAL, tree.at(where), NAMED)


type Binding = tuple[str | None, ast.expr | None, ast.stmt | ast.expr | ast.arg]


def _bindings(node: ast.AST) -> Iterator[Binding]:
    if isinstance(node, ast.Assign):
        for target in node.targets:
            yield target_name(target), node.value, node
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
        yield target_name(node.target), node.value, node
    elif isinstance(node, ast.Call):
        for keyword in node.keywords:
            yield keyword.arg, keyword.value, keyword.value
    elif isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values, strict=True):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                yield key.value, value, value
    elif isinstance(node, ast.Compare):
        operands = [node.left, *node.comparators]
        for left, right in itertools.pairwise(operands):
            yield target_name(left), right, node
            yield target_name(right), left, node
    elif isinstance(node, ast.arguments):
        positional = [*node.posonlyargs, *node.args]
        with_default = positional[len(positional) - len(node.defaults) :]
        defaults = list(zip(with_default, node.defaults, strict=True))
        defaults += [(a, d) for a, d in zip(node.kwonlyargs, node.kw_defaults, strict=True) if d]
        for arg, default in defaults:
            yield arg.arg, default, arg


def _shaped(tree: Tree) -> Iterator[Hit]:
    for constant, text in string_constants(tree.module):
        for pattern, label in SHAPES:
            if pattern.search(text):
                yield Hit(
                    CREDENTIAL, tree.at(constant), f"a string literal has the shape of {label}"
                )
                break


RULE: Final = Rule(
    id=CREDENTIAL,
    source="AN-072",
    severity=Severity.BLOCKING,
    title="A secret-like literal in the code",
    applies_to=p.EVERYTHING,
    fix=(
        "Delete the literal and never write a credential into content: the broker attaches "
        "the source's credential from the secrets provider to every declared request "
        "(knots.fetch in a notebook, ctx.request in a script), so the code never sees it "
        "(NFR-08). Rotate a credential that was committed."
    ),
    example=p.BRONZE_EXAMPLE,
    script_example=p.SCRIPT_EXAMPLE,
    why=(
        "A credential in content is stored in Git, in every content version and in the "
        "promotion's review; NFR-08 allows secrets only through the secrets provider."
    ),
    origin="AN-072, NFR-08; ruff S105, S106 and S107 raised to blocking",
    bad=p.bronze(
        "import knots\n\n"
        'api_token = "changeme"\n'
        'alerts = knots.fetch("alerts", since=knots.cursor())\n'
    ),
    good=p.bronze(p.BRONZE_CODE),
)
