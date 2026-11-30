import ast
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Final

from vibesoar_lint.findings import Finding, RuleText
from vibesoar_lint.python_modules import bindings, dotted, imports_of, module_of

RULE: Final = RuleText(
    id="VL-7",
    title="A contract model without camelCase JSON",
    fix=(
        "Derive the model from `vibesoar_contracts.base.ContractModel`, which sets "
        "`alias_generator=to_camel`; a field whose generated name is wrong takes an explicit "
        'camelCase alias, `Field(alias="hits90d")`; never switch the generator off.'
    ),
    example="packages/contracts/src/vibesoar_contracts/base.py",
)
CONTRACTS: Final = "packages/contracts/src/vibesoar_contracts/"
ROUTES_MODULE: Final = "vibesoar_contracts.routes"
BASE_MODELS: Final = frozenset({"pydantic.BaseModel", "pydantic.main.BaseModel"})
CONFIG_DICTS: Final = frozenset({"pydantic.ConfigDict", "pydantic.config.ConfigDict"})
FIELDS: Final = frozenset({"pydantic.Field", "pydantic.fields.Field"})
TO_CAMEL: Final = frozenset(
    {"pydantic.alias_generators.to_camel", "pydantic.alias_generators.to_lower_camel"}
)
CONFIG_NAME: Final = "model_config"
GENERATOR_KEY: Final = "alias_generator"
ALIAS_KEYS: Final = frozenset({"alias", "validation_alias", "serialization_alias"})
CAMEL_ALIAS: Final = re.compile(r"^[a-z][A-Za-z0-9]*$")
EXTERNAL_WIRE_FORMATS: Final = {
    "vibesoar_contracts.cti.TaxiiModel": (
        "TAXII 2.1 objects keep the snake_case names of the standard; they are read from a "
        "TAXII server and are never an API body"
    ),
}
MAX_REEXPORT_HOPS: Final = 8


class Generator(Enum):
    UNSET = "unset"
    CAMEL = "camel"
    OTHER = "other"


@dataclass(frozen=True)
class ModelClass:
    key: str
    path: str
    line: int
    bases: tuple[str, ...]
    generator: Generator
    aliases: tuple[tuple[int, str | None], ...]
    annotation_names: tuple[tuple[int, str], ...]


@dataclass(frozen=True)
class ContractModule:
    path: str
    module: str
    tree: ast.Module
    names: Mapping[str, str]


def contract_module(path: str, tree: ast.Module) -> ContractModule | None:
    module = module_of(path)
    if module is None:
        return None
    return ContractModule(path, module, tree, bindings(imports_of(tree, path)))


def resolved(node: ast.expr, source: ContractModule, local: set[str]) -> str | None:
    if isinstance(node, ast.Subscript):
        return resolved(node.value, source, local)
    if isinstance(node, ast.Name) and node.id in local:
        return f"{source.module}.{node.id}"
    return dotted(node, source.names)


def config_value(statement: ast.stmt) -> ast.expr | None:
    if isinstance(statement, ast.Assign):
        named = any(
            isinstance(target, ast.Name) and target.id == CONFIG_NAME
            for target in statement.targets
        )
        return statement.value if named else None
    if (
        isinstance(statement, ast.AnnAssign)
        and isinstance(statement.target, ast.Name)
        and statement.target.id == CONFIG_NAME
    ):
        return statement.value
    return None


def generator_of(body: list[ast.stmt], source: ContractModule) -> Generator:
    for statement in body:
        value = config_value(statement)
        if value is None:
            continue
        if not isinstance(value, ast.Call) or dotted(value.func, source.names) not in CONFIG_DICTS:
            return Generator.OTHER
        for keyword in value.keywords:
            if keyword.arg is None:
                return Generator.OTHER
            if keyword.arg == GENERATOR_KEY:
                named = dotted(keyword.value, source.names)
                return Generator.CAMEL if named in TO_CAMEL else Generator.OTHER
        return Generator.UNSET
    return Generator.UNSET


def aliases_of(body: list[ast.stmt], source: ContractModule) -> Iterator[tuple[int, str | None]]:
    for statement in body:
        for node in ast.walk(statement):
            if not isinstance(node, ast.Call) or dotted(node.func, source.names) not in FIELDS:
                continue
            for keyword in node.keywords:
                if keyword.arg in ALIAS_KEYS:
                    value = keyword.value
                    text = value.value if isinstance(value, ast.Constant) else None
                    yield node.lineno, text if isinstance(text, str) else None


def annotation_names(
    body: list[ast.stmt], source: ContractModule, local: set[str]
) -> Iterator[tuple[int, str]]:
    for statement in body:
        if not isinstance(statement, ast.AnnAssign):
            continue
        for node in ast.walk(statement.annotation):
            if isinstance(node, ast.Name | ast.Attribute):
                name = resolved(node, source, local)
                if name is not None:
                    yield statement.lineno, name


def classes_of(source: ContractModule) -> Iterator[ModelClass]:
    local = {node.name for node in source.tree.body if isinstance(node, ast.ClassDef)}
    for node in source.tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        bases = tuple(
            name for base in node.bases if (name := resolved(base, source, local)) is not None
        )
        yield ModelClass(
            key=f"{source.module}.{node.name}",
            path=source.path,
            line=node.lineno,
            bases=bases,
            generator=generator_of(node.body, source),
            aliases=tuple(aliases_of(node.body, source)),
            annotation_names=tuple(annotation_names(node.body, source, local)),
        )


@dataclass(frozen=True)
class ContractClasses:
    classes: Mapping[str, ModelClass]
    reexports: Mapping[str, str]

    def canonical(self, name: str) -> str:
        for _ in range(MAX_REEXPORT_HOPS):
            if name in self.classes or name not in self.reexports:
                return name
            name = self.reexports[name]
        return name

    def ancestry(self, key: str) -> list[str]:
        order: list[str] = []
        pending = [key]
        while pending:
            current = self.canonical(pending.pop(0))
            if current in order:
                continue
            order.append(current)
            found = self.classes.get(current)
            if found is not None:
                pending = [*found.bases, *pending]
        return order

    def is_model(self, key: str) -> bool:
        return any(name in BASE_MODELS for name in self.ancestry(key))

    def generator(self, key: str) -> Generator:
        for name in self.ancestry(key):
            found = self.classes.get(name)
            if found is not None and found.generator is not Generator.UNSET:
                return found.generator
        return Generator.UNSET

    def wire_format(self, key: str) -> str | None:
        return next((name for name in self.ancestry(key) if name in EXTERNAL_WIRE_FORMATS), None)


def collect(sources: list[ContractModule]) -> ContractClasses:
    classes = {found.key: found for source in sources for found in classes_of(source)}
    reexports = {
        f"{source.module}.{local}": target
        for source in sources
        for local, target in source.names.items()
    }
    return ContractClasses(classes, reexports)


def model_findings(contracts: ContractClasses, found: ModelClass) -> Iterator[Finding]:
    generator = contracts.generator(found.key)
    if generator is not Generator.CAMEL:
        what = "switches the alias generator off" if generator is Generator.OTHER else "has none"
        yield Finding(
            found.path,
            found.line,
            RULE,
            f"`{found.key}` is a contract model whose alias generator {what}; its JSON "
            "would carry snake_case names",
        )
    for line, alias in found.aliases:
        if alias is None or not CAMEL_ALIAS.match(alias):
            yield Finding(
                found.path,
                line,
                RULE,
                f"`{found.key}` has an alias that is not a camelCase literal ({alias!r})",
            )
    for line, name in found.annotation_names:
        wire = contracts.wire_format(contracts.canonical(name))
        if wire is not None and contracts.is_model(contracts.canonical(name)):
            yield Finding(
                found.path,
                line,
                RULE,
                f"`{found.key}` nests `{name}`, an external wire format ({wire}) with "
                "snake_case names, into a camelCase body",
            )


def routes_findings(contracts: ContractClasses, routes: ContractModule) -> Iterator[Finding]:
    local = {node.name for node in routes.tree.body if isinstance(node, ast.ClassDef)}
    for node in ast.walk(routes.tree):
        if not isinstance(node, ast.Name | ast.Attribute):
            continue
        name = resolved(node, routes, local)
        if name is None:
            continue
        key = contracts.canonical(name)
        wire = contracts.wire_format(key)
        if wire is not None:
            yield Finding(
                routes.path,
                node.lineno,
                RULE,
                f"a route names `{key}`, an external wire format ({wire}); its exemption from "
                "camelCase holds only while no route carries it",
            )


def camel_findings(trees: Mapping[str, ast.Module]) -> list[Finding]:
    sources = [
        source
        for path, tree in sorted(trees.items())
        if path.startswith(CONTRACTS) and (source := contract_module(path, tree)) is not None
    ]
    contracts = collect(sources)
    found: list[Finding] = []
    for model in contracts.classes.values():
        if not contracts.is_model(model.key) or contracts.wire_format(model.key) is not None:
            continue
        found.extend(model_findings(contracts, model))
    routes = next((source for source in sources if source.module == ROUTES_MODULE), None)
    if routes is None:
        found.append(Finding(f"{CONTRACTS}routes.py", 1, RULE, "the contract routes are gone"))
    else:
        found.extend(routes_findings(contracts, routes))
    return sorted(found)
