import ast
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Final

SOURCE_FOLDER: Final = "/src/"
PYTHON_SUFFIX: Final = ".py"
PACKAGE_FILE: Final = "__init__"


def module_of(path: str) -> str | None:
    if not path.endswith(PYTHON_SUFFIX):
        return None
    _, marker, tail = path.partition(SOURCE_FOLDER)
    if not marker:
        return None
    parts = tail.removesuffix(PYTHON_SUFFIX).split("/")
    if parts[-1] == PACKAGE_FILE:
        parts = parts[:-1]
    return ".".join(parts) or None


def is_package(path: str) -> bool:
    return path.endswith(f"/{PACKAGE_FILE}{PYTHON_SUFFIX}")


@dataclass(frozen=True)
class Imported:
    line: int
    module: str
    name: str | None
    local: str
    bound_to: str

    @property
    def target(self) -> str:
        return self.module if self.name is None else f"{self.module}.{self.name}"

    @property
    def top(self) -> str:
        return self.module.split(".")[0]


def absolute(node: ast.ImportFrom, current: str | None, package: bool) -> str | None:
    if node.level == 0:
        return node.module
    if current is None:
        return None
    base = current.split(".") if package else current.split(".")[:-1]
    kept = len(base) - (node.level - 1)
    if kept <= 0:
        return None
    return ".".join([*base[:kept], *([node.module] if node.module else [])])


def imports_of(tree: ast.Module, path: str) -> list[Imported]:
    current = module_of(path)
    package = is_package(path)
    found: list[Imported] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                bound = alias.name if alias.asname else local
                found.append(Imported(node.lineno, alias.name, None, local, bound))
        elif isinstance(node, ast.ImportFrom):
            module = absolute(node, current, package)
            if module is None:
                continue
            found.extend(
                Imported(
                    node.lineno,
                    module,
                    alias.name,
                    alias.asname or alias.name,
                    f"{module}.{alias.name}",
                )
                for alias in node.names
            )
    return found


def bindings(imported: list[Imported]) -> dict[str, str]:
    return {item.local: item.bound_to for item in imported}


def dotted(node: ast.expr, names: Mapping[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        return names.get(node.id)
    if isinstance(node, ast.Attribute):
        base = dotted(node.value, names)
        return None if base is None else f"{base}.{node.attr}"
    return None


def called_name(node: ast.Call) -> str | None:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def docstring_values(tree: ast.Module) -> set[int]:
    return {
        id(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    }


@dataclass(frozen=True)
class StringConstant:
    line: int
    text: str


def string_constants(tree: ast.Module) -> Iterator[StringConstant]:
    skipped = docstring_values(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and id(node) not in skipped:
            text = node.value
            if isinstance(text, str):
                yield StringConstant(node.lineno, text)
