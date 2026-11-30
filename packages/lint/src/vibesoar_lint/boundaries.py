import ast
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Final

from vibesoar_lint.findings import Finding, RuleText
from vibesoar_lint.python_modules import Imported, bindings, called_name, dotted, imports_of

RULE: Final = RuleText(
    id="VL-5",
    title="An import across an architecture boundary",
    fix=(
        "Keep to the boundary the message names: the API hands work to the worker through "
        "the durable queue (a Procrastinate job) and never starts a process or a kernel; only "
        "the kernel package starts a kernel host; apps read policy through "
        "`vibesoar_policy.active_policy()`, never a rule table or `BASELINE`; the mock "
        "connectors answer in process, without a network library; the lint engine stays pure "
        "(no I/O, the standard library and the SDK only)."
    ),
    example="apps/api/src/vibesoar_api/tickets/listing.py",
)

API_SOURCES: Final = "apps/api/src/vibesoar_api/"
WORKER_SOURCES: Final = "apps/worker/src/vibesoar_worker/"
APPS: Final = "apps/"
MOCK_SOURCES: Final = "packages/connectors-mock/src/vibesoar_connectors_mock/"
LINT_ENGINE: Final = "packages/knots-sdk/src/knots/lint/"
LINT_ENGINE_CLI: Final = "cli.py"
LINT_YAML_FRONT_END: Final = "_yaml.py"

API_FORBIDDEN_MODULES: Final = (
    "knots.sandbox",
    "knots.kernel",
    "knots.harness",
    "vibesoar_worker",
    "subprocess",
    "multiprocessing",
    "pty",
    "concurrent.futures.process",
)
API_FORBIDDEN_CALLS: Final = frozenset(
    {
        "fork",
        "forkpty",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "posix_spawn",
        "posix_spawnp",
        "system",
        "popen",
        "startfile",
        "create_subprocess_exec",
        "create_subprocess_shell",
        "subprocess_exec",
        "subprocess_shell",
        "ProcessPoolExecutor",
    }
)
KERNEL_HOST: Final = "vibesoar_worker.kernels.runtime"
KERNEL_HOST_STARTERS: Final = frozenset(
    {
        "apps/worker/src/vibesoar_worker/kernels/__main__.py",
        "apps/worker/src/vibesoar_worker/connectors/notebooks.py",
    }
)
POLICY_PACKAGE: Final = "vibesoar_policy"
POLICY_BASELINE: Final = "BASELINE"
POLICY_TABLES: Final = frozenset(
    {
        "RULES",
        "TYPE_READ_RULES",
        "ROLE_MAX_RISK",
        "PORTAL_TYPES",
        "ACTION_REQUIREMENTS",
        "BLAST_RADIUS_STEP",
        "REQUEST_REQUIREMENTS",
        "ROUTED_REQUIREMENTS",
        "ACCESS_SESSION_REQUIREMENT",
        "RECLASSIFY_DOWNGRADE_REQUIREMENT",
        "PLATFORM_REQUIREMENT",
        "ROLE_ORDER",
        "STEP_UP_ROLES",
        "MAX_DURATION",
        "CONFLICT_MATRIX",
        "STANDING_ROLES_MAX_UNCONFIRMED",
        "OPEN_INCIDENT_STATES",
        "AUTO_APPROVE_PRIORITIES",
        "DEFAULT_AUTO_APPROVE_ROLES",
        "ROLES_WITH_NEED_TO_KNOW",
    }
)
NETWORK_MODULES: Final = frozenset(
    {
        "socket",
        "ssl",
        "http",
        "urllib",
        "httpx",
        "requests",
        "aiohttp",
        "ftplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
        "websockets",
        "grpc",
        "paramiko",
        "selectors",
    }
)
NETWORK_ATTRIBUTES: Final = frozenset({"open_connection", "create_connection"})
IO_MODULES: Final = frozenset(
    {
        "os",
        "io",
        "pathlib",
        "sys",
        "subprocess",
        "socket",
        "shutil",
        "tempfile",
        "glob",
        "urllib",
        "http",
        "builtins",
        "importlib",
        "argparse",
    }
)
IO_CALLS: Final = frozenset({"open", "exec", "eval", "compile", "__import__", "input", "print"})
SDK_PACKAGE: Final = "knots"
YAML_FRONT_END_IMPORTS: Final = frozenset({"yaml"})


@dataclass(frozen=True)
class Source:
    path: str
    tree: ast.Module
    imported: list[Imported]

    @property
    def names(self) -> dict[str, str]:
        return bindings(self.imported)


type Check = Callable[[Source], Iterator[tuple[int, str]]]


@dataclass(frozen=True)
class Boundary:
    name: str
    applies: Callable[[str], bool]
    check: Check
    sentinels: tuple[str, ...]


def within(module: str, prefixes: tuple[str, ...]) -> bool:
    return any(module == prefix or module.startswith(f"{prefix}.") for prefix in prefixes)


def imported_modules(item: Imported) -> tuple[str, ...]:
    return (item.module,) if item.name is None else (item.module, item.target)


def api_never_runs_a_kernel(source: Source) -> Iterator[tuple[int, str]]:
    for item in source.imported:
        if any(within(name, API_FORBIDDEN_MODULES) for name in imported_modules(item)):
            yield (
                item.line,
                f"the API imports `{item.target}`: it never imports the sandbox, a kernel, "
                "the notebook harness or the worker, and never starts a process "
                "(ADR 0018 K4, ND6)",
            )
    for node in ast.walk(source.tree):
        if isinstance(node, ast.Call) and called_name(node) in API_FORBIDDEN_CALLS:
            yield (
                node.lineno,
                f"the API calls `{called_name(node)}()`, which starts a process (ADR 0018 K4, ND6)",
            )


def only_the_kernel_package_starts_a_host(source: Source) -> Iterator[tuple[int, str]]:
    if source.path in KERNEL_HOST_STARTERS:
        return
    for item in source.imported:
        if KERNEL_HOST in imported_modules(item):
            yield (
                item.line,
                f"`{KERNEL_HOST}` is imported outside the kernel package's own entry point "
                "and the notebook connector; only they start a kernel host (NB-021)",
            )


def in_app_sources(path: str) -> bool:
    parts = path.split("/")
    return len(parts) > 3 and parts[0] == "apps" and parts[2] == "src"


def policy_name(target: str) -> str | None:
    module, _, name = target.rpartition(".")
    return name if within(module, (POLICY_PACKAGE,)) else None


def apps_read_the_active_policy(source: Source) -> Iterator[tuple[int, str]]:
    sources = in_app_sources(source.path)
    for item in source.imported:
        name = None if item.name is None else policy_name(item.target)
        if name in POLICY_TABLES or (sources and name == POLICY_BASELINE):
            yield (
                item.line,
                f"`{name}` is imported from `{item.module}`; apps read "
                "`active_policy()`, never a rule table or BASELINE (CF-012)",
            )
    if not sources:
        return
    names = source.names
    for node in ast.walk(source.tree):
        if not isinstance(node, ast.Attribute) or not isinstance(node.ctx, ast.Load):
            continue
        target = dotted(node, names)
        name = None if target is None else policy_name(target)
        if name in POLICY_TABLES or name == POLICY_BASELINE:
            yield (
                node.lineno,
                f"`{target}` is read; apps read `active_policy()`, never a rule table or "
                "BASELINE (CF-012)",
            )


def mocks_stay_offline(source: Source) -> Iterator[tuple[int, str]]:
    for item in source.imported:
        if item.top in NETWORK_MODULES:
            yield (
                item.line,
                f"a mock connector imports `{item.module}`; the mocks answer in process and "
                "never open a network connection (NFR-01, NFR-02)",
            )
    for node in ast.walk(source.tree):
        if isinstance(node, ast.Attribute) and node.attr in NETWORK_ATTRIBUTES:
            yield (
                node.lineno,
                f"a mock connector names `{node.attr}`, which opens a network connection "
                "(NFR-01, NFR-02)",
            )


def lint_engine_module(path: str) -> bool:
    if not path.startswith(LINT_ENGINE):
        return False
    name = path.removeprefix(LINT_ENGINE)
    return "/" not in name and name.endswith(".py") and name != LINT_ENGINE_CLI


def the_lint_engine_is_pure(source: Source) -> Iterator[tuple[int, str]]:
    front_end = source.path.endswith(f"/{LINT_YAML_FRONT_END}")
    allowed = YAML_FRONT_END_IMPORTS if front_end else frozenset()
    for item in source.imported:
        top = item.top
        if top in IO_MODULES:
            yield (
                item.line,
                f"the lint engine imports `{item.module}`, which does I/O; only `cli.py` "
                "reads and writes files, so the engine runs in the sandbox (AN-070)",
            )
        elif top != SDK_PACKAGE and top not in sys.stdlib_module_names and top not in allowed:
            yield (
                item.line,
                f"the lint engine imports `{item.module}`; it uses the standard library and "
                "the SDK only, and only `_yaml.py` imports the YAML parser (AN-070, AN-073)",
            )
    for node in ast.walk(source.tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in IO_CALLS
        ):
            yield (
                node.lineno,
                f"the lint engine calls `{node.func.id}()`, which does I/O or runs code (AN-070)",
            )


def mock_module(path: str) -> bool:
    if not path.startswith(MOCK_SOURCES):
        return False
    name = path.removeprefix(MOCK_SOURCES)
    return "/" not in name and name.endswith(".py")


BOUNDARIES: Final = (
    Boundary(
        "the API never runs a kernel",
        lambda path: path.startswith(API_SOURCES),
        api_never_runs_a_kernel,
        ("apps/api/src/vibesoar_api/main.py",),
    ),
    Boundary(
        "only the kernel package starts a host",
        lambda path: path.startswith(WORKER_SOURCES),
        only_the_kernel_package_starts_a_host,
        tuple(sorted(KERNEL_HOST_STARTERS)),
    ),
    Boundary(
        "apps read the active policy",
        lambda path: path.startswith(APPS),
        apps_read_the_active_policy,
        ("apps/api/src/vibesoar_api/tickets/listing.py",),
    ),
    Boundary(
        "the mock connectors stay offline",
        mock_module,
        mocks_stay_offline,
        (f"{MOCK_SOURCES}base.py",),
    ),
    Boundary(
        "the lint engine is pure",
        lint_engine_module,
        the_lint_engine_is_pure,
        tuple(
            f"{LINT_ENGINE}{name}"
            for name in ("__init__.py", "_model.py", "_rules.py", "catalog.py")
        ),
    ),
)


def boundary_findings(path: str, tree: ast.Module) -> list[Finding]:
    found: list[Finding] = []
    source: Source | None = None
    for boundary in BOUNDARIES:
        if not boundary.applies(path):
            continue
        source = source or Source(path, tree, imports_of(tree, path))
        found.extend(Finding(path, line, RULE, text) for line, text in boundary.check(source))
    return sorted(found)


def missing_sentinels(paths: set[str]) -> list[Finding]:
    return [
        Finding(
            sentinel,
            1,
            RULE,
            f"the boundary `{boundary.name}` expects this file, which is gone; move the "
            "boundary with the code it guards",
        )
        for boundary in BOUNDARIES
        for sentinel in boundary.sentinels
        if sentinel not in paths
    ]
