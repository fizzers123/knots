import ast
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Final

from vibesoar_lint.findings import Finding, RuleText
from vibesoar_lint.python_modules import bindings, called_name, dotted, imports_of, module_of

RULE: Final = RuleText(
    id="VL-8",
    title="A changing route that writes no audit record and no activity entry",
    fix=(
        "Emit the domain event in the same transaction as the change: "
        "`vibesoar_api.kernel.events.emit(session, event_type=..., aggregate_type=..., "
        "aggregate_id=..., actor_id=...)`; the outbox consumer writes the one audit record "
        "and the one activity entry. A route that changes nothing (a preview) uses POST only "
        "for its body, and is listed in `READ_ONLY_ROUTES` with its reason."
    ),
    example="apps/api/src/vibesoar_api/kernel/events.py",
)
ROUTES_PATH: Final = "packages/contracts/src/vibesoar_contracts/routes.py"
ROUTE_FACTORY: Final = "_r"
API_SOURCES: Final = "apps/api/src/"
PACKAGE_SOURCES: Final = re.compile(r"^packages/[^/]+/src/")
READ_METHOD: Final = "GET"
OUTBOX_ROW: Final = "OutboxEvent"
READ_ONLY_ROUTES: Final = {
    "previewMarkdown": "renders and sanitizes a comment draft; it stores nothing",
    "previewFirewallChange": "a dry run of a firewall change: the policy impact, stored nowhere",
    "previewSighting": "shows the sighting that a publish would send, without sending it",
    "previewSuppression": "counts the signals a suppression would match, without creating it",
}
SESSION_WRITES: Final = frozenset(
    {
        "add",
        "add_all",
        "merge",
        "delete",
        "bulk_save_objects",
        "bulk_insert_mappings",
        "bulk_update_mappings",
    }
)
SESSION_NAMES: Final = re.compile(r"(?:^|_)(?:session|db|conn|connection)$")
STATEMENT_WRITES: Final = frozenset({"insert", "update", "delete"})
SQL_WRITE: Final = re.compile(r"^\s*(?:insert|update|delete|merge|truncate)\b", re.IGNORECASE)
MAX_REEXPORT_HOPS: Final = 8

type Function = ast.FunctionDef | ast.AsyncFunctionDef
type Key = tuple[str, str]


@dataclass(frozen=True)
class Route:
    operation_id: str
    method: str
    line: int


def contract_routes(tree: ast.Module) -> list[Route]:
    found: list[Route] = []
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == ROUTE_FACTORY
            and len(node.args) >= 2
        ):
            continue
        operation, method = node.args[0], node.args[1]
        if (
            isinstance(operation, ast.Constant)
            and isinstance(operation.value, str)
            and isinstance(method, ast.Constant)
            and isinstance(method.value, str)
        ):
            found.append(Route(operation.value, method.value, node.lineno))
    return found


@dataclass
class Module:
    name: str
    path: str
    tree: ast.Module
    names: dict[str, str]
    functions: dict[str, Function] = field(default_factory=dict)
    methods: dict[str, dict[str, Function]] = field(default_factory=dict)

    @classmethod
    def of(cls, name: str, path: str, tree: ast.Module) -> "Module":
        module = cls(name, path, tree, bindings(imports_of(tree, path)))
        for node in tree.body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                module.functions[node.name] = node
            elif isinstance(node, ast.ClassDef):
                module.methods[node.name] = {
                    item.name: item
                    for item in node.body
                    if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef)
                }
        return module


@dataclass(frozen=True)
class Facts:
    outbox: bool
    writes: tuple[int, ...]
    targets: tuple[Key, ...]


class Program:
    def __init__(self, paths: Mapping[str, str], load: Callable[[str], ast.Module]) -> None:
        self.paths = paths
        self.load = load
        self.modules: dict[str, Module | None] = {}
        self.facts: dict[Key, Facts] = {}

    def module(self, name: str) -> Module | None:
        if name not in self.modules:
            path = self.paths.get(name)
            self.modules[name] = None if path is None else Module.of(name, path, self.load(path))
        return self.modules[name]

    def resolve(self, target: str) -> Key | None:
        for _ in range(MAX_REEXPORT_HOPS):
            parts = target.split(".")
            for split in range(len(parts) - 1, 0, -1):
                module = self.module(".".join(parts[:split]))
                if module is None:
                    continue
                rest = parts[split:]
                if len(rest) == 1 and rest[0] in module.functions:
                    return (module.name, rest[0])
                if rest[0] in module.methods:
                    method = rest[1] if len(rest) > 1 else "__init__"
                    found = module.methods[rest[0]]
                    return (module.name, f"{rest[0]}.{method}") if method in found else None
                if rest[0] in module.names:
                    target = ".".join([module.names[rest[0]], *rest[1:]])
                    break
                return None
            else:
                return None
        return None

    def function(self, key: Key) -> Function | None:
        module = self.module(key[0])
        if module is None:
            return None
        owner, _, method = key[1].partition(".")
        if method:
            return module.methods.get(owner, {}).get(method)
        return module.functions.get(owner)

    def class_modules(self, module: Module) -> list[Module]:
        known = {module.name: module}
        for target in module.names.values():
            owner, _, name = target.rpartition(".")
            imported = self.module(owner)
            if imported is not None and name in imported.methods:
                known[owner] = imported
        return list(known.values())

    def method_targets(self, module: Module, method: str) -> Iterator[Key]:
        for owner in self.class_modules(module):
            for name, methods in owner.methods.items():
                if method in methods:
                    yield (owner.name, f"{name}.{method}")

    def name_target(self, module: Module, node: ast.Name) -> Key | None:
        if node.id in module.functions:
            return (module.name, node.id)
        if node.id in module.methods:
            return (
                (module.name, f"{node.id}.__init__")
                if "__init__" in module.methods[node.id]
                else None
            )
        target = module.names.get(node.id)
        return None if target is None else self.resolve(target)

    def facts_of(self, key: Key) -> Facts:
        if key in self.facts:
            return self.facts[key]
        function = self.function(key)
        module = self.module(key[0])
        if function is None or module is None:
            self.facts[key] = Facts(False, (), ())
            return self.facts[key]
        outbox = False
        writes: list[int] = []
        targets: list[Key] = []
        calls = {id(node.func) for node in ast.walk(function) if isinstance(node, ast.Call)}
        for node in ast.walk(function):
            if isinstance(node, ast.Call):
                name = called_name(node)
                outbox = outbox or name == OUTBOX_ROW
                if is_write(node, module.names):
                    writes.append(node.lineno)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                found = self.name_target(module, node)
                if found is not None:
                    targets.append(found)
            elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
                target = dotted(node, module.names)
                resolved = None if target is None else self.resolve(target)
                if resolved is not None:
                    targets.append(resolved)
                elif id(node) in calls:
                    targets.extend(self.method_targets(module, node.attr))
        self.facts[key] = Facts(outbox, tuple(writes), tuple(dict.fromkeys(targets)))
        return self.facts[key]

    def reachable(self, start: list[Key]) -> Iterator[tuple[Key, Facts]]:
        seen: set[Key] = set()
        pending = list(start)
        while pending:
            key = pending.pop()
            if key in seen:
                continue
            seen.add(key)
            facts = self.facts_of(key)
            yield key, facts
            pending.extend(facts.targets)


def receiver_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def is_write(node: ast.Call, names: Mapping[str, str]) -> bool:
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr in SESSION_WRITES:
        receiver = receiver_name(func.value)
        if receiver is not None and SESSION_NAMES.search(receiver):
            return True
    target = dotted(func, names)
    if (
        target is not None
        and target.startswith("sqlalchemy")
        and target.rpartition(".")[2] in STATEMENT_WRITES
    ):
        return True
    if called_name(node) == "text" and node.args:
        first = node.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return bool(SQL_WRITE.match(first.value))
    return called_name(node) == OUTBOX_ROW


def handlers(modules: list[Module], operations: set[str]) -> dict[str, list[Key]]:
    found: dict[str, list[Key]] = {}
    for module in modules:
        for node in ast.walk(module.tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for decorator in node.decorator_list:
                for item in ast.walk(decorator):
                    if (
                        isinstance(item, ast.Constant)
                        and isinstance(item.value, str)
                        and item.value in operations
                        and node.name in module.functions
                    ):
                        found.setdefault(item.value, []).append((module.name, node.name))
    return found


def source_modules(paths: list[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    for path in paths:
        if not (path.startswith(API_SOURCES) or PACKAGE_SOURCES.match(path)):
            continue
        name = module_of(path)
        if name is not None:
            found.setdefault(name, path)
    return found


def route_message(route: Route, text: str) -> Finding:
    return Finding(ROUTES_PATH, route.line, RULE, f"`{route.operation_id}` ({route.method}) {text}")


def outbox_findings(paths: list[str], load: Callable[[str], ast.Module]) -> list[Finding]:
    if ROUTES_PATH not in paths:
        return [Finding(ROUTES_PATH, 1, RULE, "the contract routes are gone")]
    routes = contract_routes(load(ROUTES_PATH))
    by_id = {route.operation_id: route for route in routes}
    program = Program(source_modules(paths), load)
    api = [
        module
        for name, path in sorted(program.paths.items())
        if path.startswith(API_SOURCES) and (module := program.module(name)) is not None
    ]
    changing = {route.operation_id for route in routes if route.method != READ_METHOD}
    found_handlers = handlers(api, changing)
    found: list[Finding] = []
    for operation in sorted(READ_ONLY_ROUTES):
        route = by_id.get(operation)
        if route is None or route.method == READ_METHOD:
            found.append(
                Finding(
                    ROUTES_PATH,
                    1,
                    RULE,
                    f"`{operation}` is listed as a read-only route but is no changing contract "
                    "route; take it off the list",
                )
            )
    for operation in sorted(changing):
        route = by_id[operation]
        start = found_handlers.get(operation)
        if not start:
            found.append(route_message(route, "has no handler in the API that VL-8 can find"))
            continue
        if operation in READ_ONLY_ROUTES:
            found.extend(read_only_findings(program, route, start))
        elif not any(facts.outbox for _, facts in program.reachable(start)):
            found.append(
                route_message(
                    route,
                    "changes something but reaches no `OutboxEvent`, so it writes no audit "
                    "record and no activity entry (NFR-06)",
                )
            )
    return sorted(found)


def read_only_findings(program: Program, route: Route, start: list[Key]) -> Iterator[Finding]:
    for key, facts in program.reachable(start):
        if facts.writes:
            function = program.function(key)
            module = program.module(key[0])
            if function is None or module is None:
                continue
            yield Finding(
                module.path,
                facts.writes[0],
                RULE,
                f"`{route.operation_id}` is listed as read-only "
                f"({READ_ONLY_ROUTES[route.operation_id]}), but reaches a database write "
                f"or an `OutboxEvent` in `{key[1]}`",
            )
