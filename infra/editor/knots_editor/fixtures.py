"""The KNOTS calls inside the editor's sandboxed kernel: fixtures only (ADR 0022 E4).

The launcher's kernel profile calls :func:`install` once, before any cell runs. From then
on every ``knots.*`` call of the notebook goes to :class:`EditorBackend`, which answers
from the notebook's own folder, exactly as the notebook's test does (``knots.testing``):

- ``knots.fetch`` replays ``fixtures/<source>/<request>.json`` through the SDK's replay
  checks: declared requests only, the declared parameters, the envelope, paging and its
  ceiling (200 pages), the record mapping and the seal (``id``, ``sha256``) of every item;
- ``knots.tick()`` is tick 1 (``events``; ``schedule`` for Gold); :func:`query` starts a
  requests notebook's query tick, :func:`reset` a fresh tick;
- ``knots.read`` returns no records (Silver and Gold have no recorded inputs here), and
  ``knots.emit`` validates each record strictly against its dataset's contract;
- :func:`result` shows what the notebook emitted, skipped and wrote.

The notebook is the one the editor opened (``__vsc_ipynb_file__``, set by the Jupyter
extension) or the one named with :func:`use`. It must lie inside the capability folder the
launcher made readable; nothing else is readable in the sandbox. The backend is built
again whenever the notebook file changes on disk.

There is no channel to KNOTS: nothing here can reach the broker, Bronze, Silver, Gold or a
tenant. A guardrail refusal raises ``knots.NotebookRefused`` with its code, as in KNOTS.

The SDK's own replay backend and default tick are used as the notebook tests use them. They
are private names of ``knots.testing``: ``tests/test_fixtures.py`` pins their behaviour here.
Fixtures lie in the capability folder's root (FT-012).
"""

import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

from knots import _backend
from knots._backend import (
    Fetched,
    FlowError,
    Json,
    JsonObject,
    NotebookRefused,
    ParamValue,
    as_object,
)
from knots.items import FrozenMap, Query, Tick, freeze
from knots.notebook import Notebook, NotebookError
from knots.protocol import KERNEL_KINDS, Kind, Lookup, RecordKind, TickOperation
from knots.testing import FIXTURES_DIR, Answers, FlowResult, Lookups
from knots.testing import _default_tick as default_tick
from knots.testing import _MemoryBackend as MemoryBackend

if TYPE_CHECKING:
    from knots.connector import ActionContext

NOTEBOOK_GLOBAL: Final = "__vsc_ipynb_file__"
"""The name the Jupyter extension sets to the notebook's path in the kernel."""


@dataclass
class _Loaded:
    path: Path
    mtime_ns: int
    backend: MemoryBackend


class EditorBackend:
    """``knots._backend.Backend`` for the editor: one replay backend per notebook."""

    def __init__(self, folder: Path | None) -> None:
        self.folder = folder.resolve() if folder is not None else None
        self.chosen: Path | None = None
        self.loaded: _Loaded | None = None
        self.pending: Tick | None = None

    def notebook_path(self) -> Path:
        if self.folder is None:
            msg = "open the notebook from its capability folder (no fixtures here)"
            raise FlowError(msg)
        found = self.chosen
        if found is None:
            main = sys.modules.get("__main__")
            named = getattr(main, NOTEBOOK_GLOBAL, None) if main is not None else None
            found = Path(named) if isinstance(named, str) else None
        if found is None:
            msg = "no notebook: call knots_editor.fixtures.use('<stem>.ipynb')"
            raise FlowError(msg)
        path = (found if found.is_absolute() else self.folder / found).resolve()
        if not path.is_relative_to(self.folder) or path.suffix != ".ipynb":
            msg = "the notebook is not in this capability folder"
            raise FlowError(msg)
        return path

    def current(self) -> MemoryBackend:
        path = self.notebook_path()
        mtime = path.stat().st_mtime_ns
        loaded = self.loaded
        if loaded is None or loaded.path != path or loaded.mtime_ns != mtime or self.pending:
            loaded = _Loaded(path, mtime, self._build(path, self.pending))
            self.loaded, self.pending = loaded, None
        return loaded.backend

    def _build(self, path: Path, tick: Tick | None) -> MemoryBackend:
        try:
            notebook = Notebook.parse(path.read_bytes())
            meta = notebook.knots_meta() if notebook.is_knots_notebook else None
        except (NotebookError, ValueError) as error:
            msg = f"the notebook's metadata is not valid: {error}"
            raise FlowError(msg) from None
        answers = None
        if meta is not None and meta.source and self.folder is not None:
            fixtures = self.folder / FIXTURES_DIR / meta.source
            answers = Answers(meta.source, meta.requests, fixtures)
        backend = MemoryBackend(
            [],
            {},
            Lookups(),
            declared=meta.declared() if meta is not None else None,
            answers=answers,
        )
        if meta is not None and (meta.kind in KERNEL_KINDS or tick is not None):
            backend.begin(tick or default_tick(meta))
        return backend

    def parameters(self) -> JsonObject:
        return self.current().parameters()

    def batch(self) -> list[JsonObject]:
        return self.current().batch()

    def emit(self, kind: RecordKind, record: JsonObject, item: str | None) -> None:
        self.current().emit(kind, record, item)

    def skip(self, item: str, reason: str | None, fields: Sequence[str]) -> None:
        self.current().skip(item, reason, fields)

    def lookup(self, what: Lookup, args: JsonObject) -> Json:
        return self.current().lookup(what, args)

    def tick(self) -> Tick:
        return self.current().tick()

    def fetch(self, name: str, params: Mapping[str, ParamValue]) -> Fetched:
        return self.current().fetch(name, params)

    def advance(self, to: str) -> None:
        self.current().advance(to)

    def answer(
        self, records: Sequence[Mapping[str, object]], refs: Sequence[str], *, truncated: bool
    ) -> None:
        self.current().answer(records, refs, truncated=truncated)

    def read(self, dataset: str, source: str | None) -> tuple[FrozenMap, ...]:
        return self.current().read(dataset, source)

    def emit_record(self, dataset: str, record: JsonObject, item: str | None) -> bool:
        return self.current().emit_record(dataset, record, item)

    def flush(self) -> tuple[bool, ...]:
        return self.current().flush()

    def gold_records(
        self, dataset: str, keys: Sequence[Mapping[str, object]]
    ) -> tuple[FrozenMap | None, ...]:
        return self.current().gold_records(dataset, keys)

    def action(self) -> "ActionContext":
        raise NotebookRefused("not_in_this_kind")


_installed: EditorBackend | None = None


def install(folder: str | None) -> EditorBackend:
    """Called once by the kernel profile: ``folder`` is the capability folder."""
    global _installed
    backend = EditorBackend(Path(folder) if folder else None)
    _backend.install(backend)
    _installed = backend
    return backend


def _editor() -> EditorBackend:
    if _installed is None:
        msg = "the editor's fixtures backend is not installed"
        raise FlowError(msg)
    return _installed


def use(notebook: str) -> None:
    """Name the notebook (relative to the capability folder) when the editor did not."""
    editor = _editor()
    editor.chosen = Path(notebook)
    editor.loaded = None


def reset() -> None:
    """A fresh tick: budgets, sealed items and emitted records start again."""
    _editor().loaded = None


def query(kind: str, params: Mapping[str, object] | None = None) -> None:
    """Start a query tick for a requests notebook: ``knots.request()`` then answers it."""
    frozen = freeze(as_object(params or {}, "the params"))
    found = Query(kind, frozen if isinstance(frozen, FrozenMap) else FrozenMap())
    _editor().pending = Tick(number=1, operation=TickOperation.QUERY.value, query=found)


def result() -> FlowResult:
    """What this tick emitted (records of ADR 0011), skipped and wrote (datasets)."""
    return _editor().current().result


__all__ = ["EditorBackend", "Kind", "install", "query", "reset", "result", "use"]
