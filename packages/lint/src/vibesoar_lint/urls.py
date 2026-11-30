import ast
import re
from typing import Final

from vibesoar_lint.findings import Finding, RuleText
from vibesoar_lint.python_modules import string_constants

RULE: Final = RuleText(
    id="VL-4",
    title="An absolute URL in the API or the worker",
    fix=(
        "Read the address from configuration: a field of the module's settings "
        "(`apps/api/src/vibesoar_api/auth/settings.py`) or a connector's configuration, "
        "which the connector SDK resolves; never a literal host in the code."
    ),
    example="apps/api/src/vibesoar_api/auth/settings.py",
)
ROOTS: Final = ("apps/api/src/", "apps/worker/src/")
ALLOWED: Final = {
    "apps/api/src/vibesoar_api/auth/settings.py": (
        "configuration: the local defaults of the OIDC settings, overridden by the environment"
    ),
    "apps/worker/src/vibesoar_worker/connectors/replay.py": (
        "the mock world: the in-process replay world's base URL, never resolved"
    ),
    "apps/worker/src/vibesoar_worker/connectors/scenarios.py": (
        "the mock world: the demo mock world's default address on the loopback interface"
    ),
}
ABSOLUTE: Final = re.compile(r"(?:^|[^\w+.-])(?:https?|wss?)://[^\s/\"'`<>{}$]", re.IGNORECASE)


def applies(path: str) -> bool:
    return path.startswith(ROOTS) and path not in ALLOWED


def url_findings(path: str, tree: ast.Module) -> list[Finding]:
    if not applies(path):
        return []
    return [
        Finding(
            path,
            constant.line,
            RULE,
            "an absolute URL with a host in the code; nothing may leave without a "
            "configured connector (NFR-01, NFR-02)",
        )
        for constant in string_constants(tree)
        if ABSOLUTE.search(constant.text)
    ]
