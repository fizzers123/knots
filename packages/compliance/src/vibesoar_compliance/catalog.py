"""Load and validate the YAML data: ``<dir>/frameworks/*.yaml`` and ``<dir>/regimes/*.yaml``.

Every file is validated against the document models (and through them against the
contract models). A file's name must equal the id inside it. Any error rejects the whole
catalog: half-loaded regulatory data would show wrong clocks without anyone noticing.

``CatalogCache`` reloads when a file changes (name, size or modification time), so an
edited deadline takes effect on the next request without a code change or restart.
"""

import threading
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import BaseModel, ValidationError

from vibesoar_compliance.documents import FrameworkDocument, RegimeDocument

DEFAULT_DATA_DIR = Path(__file__).parent / "data"
"""The demo data shipped with the package. Compliance must validate it before production."""

FRAMEWORKS = "frameworks"
REGIMES = "regimes"
SUFFIX = ".yaml"
MAX_FILE_BYTES = 1_000_000


class CatalogError(ValueError):
    """The data is missing or invalid. The message names the file, never secret values."""


@dataclass(frozen=True)
class Catalog:
    frameworks: dict[str, FrameworkDocument] = field(default_factory=dict)
    regimes: dict[str, RegimeDocument] = field(default_factory=dict)

    def framework(self, framework_id: str) -> FrameworkDocument | None:
        return self.frameworks.get(framework_id)

    def regime(self, regime_id: str) -> RegimeDocument | None:
        return self.regimes.get(regime_id)

    def regimes_for(self, ticket_type: str) -> list[RegimeDocument]:
        """Regimes that apply to tickets of ``ticket_type``, sorted by id."""
        return [
            doc
            for _, doc in sorted(self.regimes.items())
            if any(t.value == ticket_type for t in doc.ticket_types)
        ]


def _files(directory: Path, sub: str) -> list[Path]:
    folder = directory / sub
    if not folder.is_dir():
        return []
    return sorted(p for p in folder.iterdir() if p.is_file() and p.suffix == SUFFIX)


def _read(path: Path) -> object:
    if path.stat().st_size > MAX_FILE_BYTES:
        msg = f"{path.name}: larger than {MAX_FILE_BYTES} bytes"
        raise CatalogError(msg)
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        msg = f"{path.name}: not valid YAML ({error.__class__.__name__})"
        raise CatalogError(msg) from None


def _describe(error: ValidationError) -> str:
    parts = [
        f"{'.'.join(str(p) for p in item['loc']) or '<root>'}: {item['msg']}"
        for item in error.errors(include_input=False, include_url=False)
    ]
    return "; ".join(parts[:10])


def _load[D: BaseModel](path: Path, model: type[D]) -> D:
    raw = _read(path)
    try:
        return model.model_validate(raw)
    except ValidationError as error:
        msg = f"{path.parent.name}/{path.name}: {_describe(error)}"
        raise CatalogError(msg) from None


def load_catalog(directory: Path | None = None) -> Catalog:
    """Load every framework and regime below ``directory`` (default: the shipped data)."""
    root = DEFAULT_DATA_DIR if directory is None else directory
    if not root.is_dir():
        msg = f"compliance data directory {root} does not exist"
        raise CatalogError(msg)
    frameworks: dict[str, FrameworkDocument] = {}
    for path in _files(root, FRAMEWORKS):
        framework = _load(path, FrameworkDocument)
        if framework.id != path.stem:
            msg = f"{FRAMEWORKS}/{path.name}: id {framework.id} must match the file name"
            raise CatalogError(msg)
        frameworks[framework.id] = framework
    regimes: dict[str, RegimeDocument] = {}
    for path in _files(root, REGIMES):
        regime = _load(path, RegimeDocument)
        if regime.id != path.stem:
            msg = f"{REGIMES}/{path.name}: id {regime.id} must match the file name"
            raise CatalogError(msg)
        regimes[regime.id] = regime
    return Catalog(frameworks=frameworks, regimes=regimes)


type Signature = tuple[tuple[str, int, int], ...]


def signature(directory: Path) -> Signature:
    """What identifies the current state of the data files."""
    entries: list[tuple[str, int, int]] = []
    for sub in (FRAMEWORKS, REGIMES):
        for path in _files(directory, sub):
            stat = path.stat()
            entries.append((f"{sub}/{path.name}", stat.st_size, stat.st_mtime_ns))
    return tuple(entries)


class CatalogCache:
    """The catalog of one directory, reloaded whenever its files change.

    An invalid edit raises ``CatalogError`` on every call until it is fixed; it never
    falls back to the previous data, so nobody works with clocks that differ from the file.
    """

    def __init__(self, directory: Path | None = None) -> None:
        self.directory = DEFAULT_DATA_DIR if directory is None else directory
        self._lock = threading.Lock()
        self._signature: Signature | None = None
        self._catalog: Catalog | None = None

    def get(self) -> Catalog:
        current = signature(self.directory) if self.directory.is_dir() else ()
        with self._lock:
            if self._catalog is None or current != self._signature:
                self._catalog = None
                self._signature = None
                catalog = load_catalog(self.directory)
                self._catalog, self._signature = catalog, current
            return self._catalog
