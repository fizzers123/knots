import ast
import re
from collections.abc import Iterator
from typing import Final

from vibesoar_lint.findings import Finding, RuleText
from vibesoar_lint.python_modules import bindings, called_name, dotted, imports_of

RULE: Final = RuleText(
    id="VL-10",
    title="SQL built from strings, TLS verification off, or HTML outside the sanitizer",
    fix=(
        'SQL takes bound parameters (`text("... :name")` with a parameter dict), '
        "`psycopg.sql.Identifier` and `sql.Literal` for names, or SQLAlchemy constructs, never "
        "a string built with an f-string, `%`, `.format()` or `+`; TLS verification stays on "
        "for every connector and IdP call (NFR-09); HTML is assigned only in "
        "`apps/web/src/activity/MarkdownHtml.tsx` (NFR-11). The rules are the Semgrep rules "
        "of `apps/api/src/vibesoar_api/security/scanners/semgrep.yml`, which CI runs too."
    ),
    example="packages/layers/src/vibesoar_layers/calls.py",
)
SEMGREP_RULES: Final = {
    "vibesoar-inner-html-outside-the-sanitizing-component": "ESLint knots/vl-10-sanitized-html",
    "vibesoar-sql-text-built-from-strings": "vs-repo-lint, sql_findings",
    "vibesoar-tls-verification-disabled": "vs-repo-lint, tls_findings",
}
SEMGREP_SKIPPED_FOLDERS: Final = frozenset(
    {"node_modules", ".venv", "vendor", "reports", ".worktrees", "dist", "build", "tests", "test"}
)
MODULE_CONSTANT: Final = re.compile(r"^_?[A-Z][A-Z0-9_]*$")
MIGRATIONS: Final = "packages/db/src/vibesoar_db/migrations/"
TEXT_FUNCTIONS: Final = frozenset({"sqlalchemy.text", "sqlalchemy.sql.text"})
TEXT_NAME: Final = "text"
EXECUTE_METHODS: Final = frozenset({"execute", "executemany", "exec_driver_sql"})
SQL_COMPOSERS: Final = frozenset({"psycopg.sql.SQL"})
SQL_COMPOSER_NAME: Final = "SQL"
SQL_MODULE_NAME: Final = "sql"
FORMAT_METHOD: Final = "format"
HTTPX: Final = "httpx"
VERIFY: Final = "verify"
UNVERIFIED_CONTEXTS: Final = frozenset({"ssl._create_unverified_context"})


def applies(path: str) -> bool:
    return path.endswith(".py") and not SEMGREP_SKIPPED_FOLDERS.intersection(path.split("/")[:-1])


def is_text(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def is_module_constant(node: ast.expr) -> bool:
    if isinstance(node, ast.Name):
        return bool(MODULE_CONSTANT.match(node.id))
    if isinstance(node, ast.Attribute):
        return bool(MODULE_CONSTANT.match(node.attr))
    return False


def constant_text(node: ast.expr) -> bool:
    if is_text(node) or is_module_constant(node):
        return True
    if isinstance(node, ast.JoinedStr):
        return all(
            is_text(part)
            or (
                isinstance(part, ast.FormattedValue)
                and part.format_spec is None
                and is_module_constant(part.value)
            )
            for part in node.values
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return constant_text(node.left) and constant_text(node.right)
    return False


def built_from_strings(node: ast.expr) -> bool:
    if constant_text(node):
        return False
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Mod):
            return is_text(node.left)
        if isinstance(node.op, ast.Add):
            return (
                is_text(node.left)
                or is_text(node.right)
                or built_from_strings(node.left)
                or built_from_strings(node.right)
            )
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == FORMAT_METHOD
        and is_text(node.func.value)
    )


def runs_sql(node: ast.Call, names: dict[str, str]) -> bool:
    func = node.func
    target = dotted(func, names)
    if target in TEXT_FUNCTIONS or target in SQL_COMPOSERS:
        return True
    if isinstance(func, ast.Name):
        return func.id == TEXT_NAME
    if isinstance(func, ast.Attribute):
        if func.attr in EXECUTE_METHODS:
            return True
        return (
            func.attr == SQL_COMPOSER_NAME
            and isinstance(func.value, ast.Name)
            and func.value.id == SQL_MODULE_NAME
        )
    return False


def sql_findings(path: str, tree: ast.Module, names: dict[str, str]) -> Iterator[Finding]:
    if path.startswith(MIGRATIONS):
        return
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and node.args
            and runs_sql(node, names)
            and built_from_strings(node.args[0])
        ):
            yield Finding(
                path,
                node.lineno,
                RULE,
                f"SQL built from strings in `{called_name(node)}(...)` "
                "(Semgrep vibesoar-sql-text-built-from-strings)",
            )


def unbound_names(node: ast.expr) -> dict[str, str]:
    while isinstance(node, ast.Attribute):
        node = node.value
    return {node.id: node.id} if isinstance(node, ast.Name) else {}


def disables_verification(node: ast.Call) -> bool:
    return any(
        keyword.arg == VERIFY
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is False
        for keyword in node.keywords
    )


def tls_findings(path: str, tree: ast.Module, names: dict[str, str]) -> Iterator[Finding]:
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        target = dotted(node.func, {**unbound_names(node.func), **names}) or ""
        httpx_call = target == HTTPX or target.startswith(f"{HTTPX}.")
        if (httpx_call and disables_verification(node)) or target in UNVERIFIED_CONTEXTS:
            yield Finding(
                path,
                node.lineno,
                RULE,
                f"TLS verification is switched off in `{target}(...)` "
                "(Semgrep vibesoar-tls-verification-disabled, NFR-09)",
            )


def sast_findings(path: str, tree: ast.Module) -> list[Finding]:
    if not applies(path):
        return []
    names = bindings(imports_of(tree, path))
    return [*sql_findings(path, tree, names), *tls_findings(path, tree, names)]
