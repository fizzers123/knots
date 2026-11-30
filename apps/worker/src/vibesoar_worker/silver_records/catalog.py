"""Which Silver notebook runs for a source (NB-036, ND10, ND13).

A **record notebook** is a Silver notebook that emits records of ``vibesoar_contracts.
silver`` into ``silver_records``: the notebook of a source with datasets of its own
(``SOURCE_DATASETS``: defender-endpoint, threat-intel, the identity and firewall sources,
anyrun, servicenow-cmdb, tenable). The eight moved normalise flows (ND10) are not: they
keep the flow runtime (``FlowNormaliser``) and their sources have no dataset of their own.

A record notebook is a ``flows`` row (``notebook_kind`` ``silver``, stage ``normalise``,
its source) whose versions go through the flow life cycle. PROD runs its version
``in_prod`` (or ``degraded``) of an enabled flow, read at its commit with its registered
SHA-256 checked (``capability_data.catalog.repository_reader``, fail closed); two such
flows for one source run neither (LR-3, ``ambiguous``). :class:`BaselineRecords` reads the
shipped ``capabilities/`` folder instead (``notebooks-baseline``), version 1 each.
"""

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Protocol

import structlog
from knots.notebook import Notebook, NotebookError, sha256
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk.content.layout import notebooks_on_disk
from vibesoar_contracts.flows import IN_PROD_STATUSES, FlowStage, FlowVersionStatus
from vibesoar_contracts.notebooks import NotebookKind, NotebookMeta
from vibesoar_contracts.silver import SOURCE_DATASETS
from vibesoar_db import models as db

log = structlog.get_logger(__name__)

Sessions = async_sessionmaker[AsyncSession]
Reader = Callable[[str, str, str], Awaitable[bytes]]
"""``(notebook id, commit, SHA-256)`` to the notebook's bytes, hash checked."""
RECORD_SOURCES: Final = frozenset(SOURCE_DATASETS)
"""The sources whose Silver notebook writes records (``SOURCE_DATASETS``)."""
AMBIGUOUS: Final = "ambiguous"


def is_record_source(source_id: str | None) -> bool:
    return source_id is not None and source_id in RECORD_SOURCES


def is_record_notebook(stage: FlowStage, source_id: str | None) -> bool:
    """A Silver notebook of a record source, not a moved normalise flow (ND10)."""
    return stage is FlowStage.NORMALISE and is_record_source(source_id)


class RecordNotebookError(ValueError):
    """A notebook the Silver runtime cannot run; ``code`` names the check."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class RecordNotebook:
    """One record notebook at one version: its id, flow row, bytes and declaration."""

    notebook_id: str
    """``<capability>/silver-<source>``."""
    flow_id: str
    version: int
    data: bytes
    meta: NotebookMeta
    status: FlowVersionStatus = FlowVersionStatus.IN_PROD

    @property
    def source(self) -> str:
        """The Bronze source the notebook reads; never missing, since ``load()`` refuses that."""
        if self.meta.source is None:
            raise RecordNotebookError("no_source")
        return self.meta.source

    @property
    def sha256(self) -> str:
        return sha256(self.data)

    def notebook(self) -> Notebook:
        return Notebook.parse(self.data)

    @classmethod
    def load(
        cls,
        notebook_id: str,
        flow_id: str,
        version: int,
        data: bytes,
        status: FlowVersionStatus = FlowVersionStatus.IN_PROD,
    ) -> "RecordNotebook":
        try:
            notebook = Notebook.parse(data)
            meta = NotebookMeta.model_validate(notebook.metadata.get("knots"))
        except (NotebookError, ValidationError):
            raise RecordNotebookError("metadata_invalid") from None
        if meta.kind is not NotebookKind.SILVER or not is_record_source(meta.source):
            raise RecordNotebookError("not_a_record_notebook")
        if notebook_id != f"{meta.capability.value}/silver-{meta.source}":
            raise RecordNotebookError("not_a_record_notebook")
        if notebook.lint(notebook_id.split("/", 1)[1]):
            raise RecordNotebookError("lint_failed")
        return cls(notebook_id, flow_id, version, data, meta, status)


class RecordCatalog(Protocol):
    async def prod(self, source: str) -> RecordNotebook | str | None:
        """The PROD record notebook of ``source``, a refusal code, or ``None``."""
        ...

    async def candidates(self, flow_id: str) -> list[RecordNotebook]:
        """The versions of ``flow_id`` in TEST (the shadow's candidates)."""
        ...


@dataclass
class ProdRecords:
    """The PROD record notebooks of the database, cached ``seconds``; each version is
    read once at its commit."""

    sessions: Sessions
    read: Reader
    seconds: float = 10.0
    clock: Callable[[], float] = time.monotonic
    _loaded: dict[str, RecordNotebook | str] = field(default_factory=dict)
    _at: float | None = None
    _files: dict[tuple[str, int, str], RecordNotebook | str] = field(default_factory=dict)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def prod(self, source: str) -> RecordNotebook | str | None:
        async with self._lock:
            if self._at is None or self.clock() - self._at > self.seconds:
                self._loaded = await self._load(IN_PROD_STATUSES, enabled=True)
                self._at = self.clock()
        return self._loaded.get(source)

    async def candidates(self, flow_id: str) -> list[RecordNotebook]:
        found = await self._load(frozenset({FlowVersionStatus.IN_TEST}), enabled=False)
        return [n for n in found.values() if isinstance(n, RecordNotebook) and n.flow_id == flow_id]

    async def _load(
        self, statuses: frozenset[FlowVersionStatus], *, enabled: bool
    ) -> dict[str, RecordNotebook | str]:
        query = (
            select(db.Flow, db.FlowVersion)
            .join(db.FlowVersion, db.FlowVersion.flow_id == db.Flow.id)
            .where(
                db.Flow.notebook_kind == NotebookKind.SILVER,
                db.FlowVersion.status.in_(sorted(statuses)),
            )
            .order_by(db.Flow.id)
        )
        if enabled:
            query = query.where(db.Flow.enabled.is_(True))
        async with self.sessions() as session, session.begin():
            rows = [
                (f.id, f.capability_id, f.notebook_stem, f.source_id, v)
                for f, v in (await session.execute(query)).all()
            ]
        found: dict[str, RecordNotebook | str] = {}
        for flow_id, capability, stem, source, version in rows:
            if capability is None or stem is None or source is None:
                continue
            if not is_record_source(source):
                continue
            if source in found:
                found[source] = AMBIGUOUS
                log.warning("silver.ambiguous_notebooks", source=source)
                continue
            notebook_id = f"{capability.value}/{stem}"
            key = (notebook_id, version.version, version.notebook_sha256)
            if key not in self._files:
                self._files[key] = await self._file(
                    notebook_id,
                    flow_id,
                    version.version,
                    version.commit_sha,
                    version.notebook_sha256,
                    version.status,
                )
            found[source] = self._files[key]
        return found

    async def _file(
        self,
        notebook_id: str,
        flow_id: str,
        version: int,
        commit: str,
        digest: str,
        status: FlowVersionStatus,
    ) -> RecordNotebook | str:
        """The version's notebook, or the code it is refused with; a version that cannot be
        read is never run."""
        try:
            data = await self.read(notebook_id, commit, digest)
        except Exception as error:
            code = getattr(error, "code", None)
            return code if isinstance(code, str) else "files_unavailable"
        if sha256(data) != digest:
            return "hash_mismatch"
        try:
            return RecordNotebook.load(notebook_id, flow_id, version, data, status)
        except RecordNotebookError as error:
            log.warning("silver.notebook_refused", notebook=notebook_id, code=error.code)
            return error.code


@dataclass
class BaselineRecords:
    """The shipped record notebooks of ``capabilities/`` (``notebooks-baseline``)."""

    root: Path
    _loaded: dict[str, RecordNotebook | str] | None = None

    async def prod(self, source: str) -> RecordNotebook | str | None:
        if self._loaded is None:
            self._loaded = await asyncio.to_thread(self._read)
        return self._loaded.get(source)

    async def candidates(self, flow_id: str) -> list[RecordNotebook]:
        del flow_id
        return []

    def _read(self) -> dict[str, RecordNotebook | str]:
        found: dict[str, RecordNotebook | str] = {}
        for notebook_id, path in notebooks_on_disk(self.root):
            if not path.stem.startswith("silver-"):
                continue
            source = path.stem.removeprefix("silver-")
            if not is_record_source(source):
                continue
            storage = notebook_id.replace("/", "-")[:64]
            try:
                found[source] = RecordNotebook.load(notebook_id, storage, 1, path.read_bytes())
            except RecordNotebookError as error:
                found[source] = error.code
        return found


@dataclass
class StaticRecords:
    """Fixed notebooks (tests)."""

    notebooks: dict[str, RecordNotebook | str] = field(default_factory=dict)
    test: list[RecordNotebook] = field(default_factory=list)

    async def prod(self, source: str) -> RecordNotebook | str | None:
        return self.notebooks.get(source)

    async def candidates(self, flow_id: str) -> list[RecordNotebook]:
        return [n for n in self.test if n.flow_id == flow_id]


__all__ = [
    "AMBIGUOUS",
    "RECORD_SOURCES",
    "BaselineRecords",
    "ProdRecords",
    "RecordCatalog",
    "RecordNotebook",
    "RecordNotebookError",
    "StaticRecords",
    "is_record_notebook",
    "is_record_source",
]
