"""What the Gold runtime runs: the PROD ``gold.ipynb`` of each capability and the Silver
notebooks that declare a schedule (ND11, ND13, NB-034).

A Gold notebook is a flow of kind ``gold`` (``flows.notebook_kind``), never enabled as a
flow: it runs in its capability's long-lived kernel (``gold:<capability>``). A loaded
notebook is the version PROD runs (``in_prod`` or ``degraded``), read at its commit from
the content repository with its registered SHA-256 checked (``notebook_at``, fail closed),
its ``metadata.knots`` validated as the contract's ``NotebookMeta`` and its schedule within
5 s to 24 h (``kernels.schedule``). A version that fails a check is left out and its code
kept in :attr:`ProdNotebooks.refused`; the version loaded before keeps running.

:class:`BaselineNotebooks` reads the shipped ``capabilities/`` folder instead
(``VIBESOAR_CONNECTOR_SOURCE=notebooks-baseline``), version 1 each, as the Bronze baseline.

:func:`combined` puts the Gold kernels into the host's catalog next to the Bronze ones,
so one host, one lease table and one call queue serve every kernel (ND6).
"""

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Protocol

import structlog
from knots.notebook import Notebook, NotebookError, sha256
from knots.repository import ContentRepository
from pydantic import ValidationError
from sqlalchemy import select

from vibesoar_connector_sdk.content.layout import notebooks_on_disk
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import IN_PROD_STATUSES
from vibesoar_contracts.notebooks import NotebookKind, NotebookMeta
from vibesoar_db import models as db
from vibesoar_worker.capability_data.settings import Sessions
from vibesoar_worker.kernels.schedule import (
    Scheduled,
    ScheduleError,
    ScheduleKind,
    every_seconds,
)
from vibesoar_worker.kernels.spec import KernelCatalog, KernelSpec, SpecError

log = structlog.get_logger(__name__)

GOLD_STEM: Final = "gold"
LOADED_KINDS: Final = (NotebookKind.GOLD, NotebookKind.SILVER)


class CatalogError(ValueError):
    """A notebook the Gold runtime cannot run; ``code`` names the check."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def meta_of(data: bytes) -> NotebookMeta:
    """``metadata.knots`` as the contract's model; ``CatalogError`` otherwise."""
    try:
        raw = Notebook.parse(data).metadata.get("knots")
        return NotebookMeta.model_validate(raw)
    except (NotebookError, ValidationError):
        raise CatalogError("metadata_invalid") from None


@dataclass(frozen=True)
class GoldNotebook:
    """A capability's Gold notebook at one version: its kernel spec and declaration."""

    spec: KernelSpec
    meta: NotebookMeta
    every_seconds: int | None

    @property
    def capability(self) -> Capability:
        return self.meta.capability

    @property
    def kernel_id(self) -> str:
        return self.spec.kernel_id

    @property
    def version(self) -> int:
        return self.spec.version

    @classmethod
    def load(cls, notebook_id: str, version: int, data: bytes) -> "GoldNotebook":
        meta = meta_of(data)
        if meta.kind is not NotebookKind.GOLD or notebook_id != f"{meta.capability.value}/gold":
            raise CatalogError("not_a_gold_notebook")
        try:
            every = every_seconds(meta)
        except ScheduleError:
            raise CatalogError("schedule_out_of_bounds") from None
        try:
            spec = KernelSpec(
                notebook_id=notebook_id, version=version, notebook=data, interval_seconds=every
            )
        except SpecError:
            raise CatalogError("lint_failed") from None
        return cls(spec=spec, meta=meta, every_seconds=every)

    def scheduled(self) -> Scheduled | None:
        if self.every_seconds is None:
            return None
        return Scheduled(self.kernel_id, ScheduleKind.GOLD, self.every_seconds)

    def covers(self, dataset_ref: str, source: str | None) -> bool:
        """Whether a change of ``dataset_ref`` (of ``source``) is one of its inputs."""
        return any(
            i.dataset == dataset_ref and (i.source is None or source is None or i.source == source)
            for i in self.meta.inputs
        )


@dataclass(frozen=True)
class SilverSchedule:
    """A Silver notebook of a source without a caller: tick the source's intake every
    ``every_seconds`` (an ``inventory`` read, sealed like any other)."""

    notebook_id: str
    version: int
    source: str
    every_seconds: int

    @property
    def intake_kernel(self) -> str:
        return f"intake:{self.source}"

    def scheduled(self) -> Scheduled:
        return Scheduled(f"silver:{self.source}", ScheduleKind.SILVER, self.every_seconds)

    @classmethod
    def load(cls, notebook_id: str, version: int, data: bytes) -> "SilverSchedule | None":
        meta = meta_of(data)
        if meta.kind is not NotebookKind.SILVER or meta.source is None:
            raise CatalogError("not_a_silver_notebook")
        try:
            every = every_seconds(meta)
        except ScheduleError:
            raise CatalogError("schedule_out_of_bounds") from None
        if every is None:
            return None
        return cls(
            notebook_id=notebook_id, version=version, source=meta.source, every_seconds=every
        )


@dataclass(frozen=True)
class Loaded:
    gold: tuple[GoldNotebook, ...] = ()
    silver: tuple[SilverSchedule, ...] = ()


class NotebookSource(Protocol):
    async def load(self) -> Loaded:
        """The Gold notebooks and Silver schedules that should run now."""
        ...


@dataclass
class StaticNotebooks:
    """A source a test (or a caller) sets directly."""

    gold: list[GoldNotebook] = field(default_factory=list)
    silver: list[SilverSchedule] = field(default_factory=list)

    async def load(self) -> Loaded:
        return Loaded(gold=tuple(self.gold), silver=tuple(self.silver))


Reader = Callable[[str, str, str], Awaitable[bytes]]
"""``(notebook id, commit, registered SHA-256)`` to the notebook's bytes, or
``CatalogError`` with the failed check."""


def repository_reader(repository: ContentRepository | None) -> Reader:
    """The notebook at its commit of the content repository, read with its capability
    folder's checks and its registered hash (``notebook_at``, fail closed)."""

    async def read(notebook_id: str, commit: str, digest: str) -> bytes:
        from vibesoar_worker.notebooks.folder import NotebookFilesError, notebook_at

        if repository is None:
            raise CatalogError("files_unavailable")
        try:
            found = await notebook_at(repository, commit, notebook_id, notebook_sha256=digest)
        except NotebookFilesError as error:
            raise CatalogError(error.code) from None
        return found.data

    return read


@dataclass
class ProdNotebooks:
    """The PROD versions of the database, each read once per version at its commit.

    Only an enabled Silver flow is read on a schedule: the Silver runtime runs enabled flows
    only, so a read before the enable sealed the source's items and moved its cursor past
    them, and Silver never got them (the first read of 30 days among them; found by NB-080
    on the demo reset after NB-092 shortened the first spread). Gold notebooks load whatever
    their flag."""

    sessions: Sessions
    read: "Reader"
    """Reads a version's notebook at its commit (:func:`repository_reader`)."""
    _cache: dict[tuple[str, int, str], GoldNotebook | SilverSchedule | None] = field(
        default_factory=dict
    )
    refused: dict[str, str] = field(default_factory=dict)
    """Notebook id to the code of its PROD version that was refused."""

    async def load(self) -> Loaded:
        async with self.sessions() as session, session.begin():
            rows = (
                await session.execute(
                    select(db.Flow, db.FlowVersion)
                    .join(db.FlowVersion, db.FlowVersion.flow_id == db.Flow.id)
                    .where(
                        db.Flow.notebook_kind.in_(LOADED_KINDS),
                        db.FlowVersion.status.in_(sorted(IN_PROD_STATUSES)),
                    )
                    .order_by(db.Flow.id)
                )
            ).all()
            versions = [
                (
                    flow.capability_id,
                    flow.notebook_stem,
                    row.version,
                    row.commit_sha,
                    row.notebook_sha256,
                    flow.enabled,
                )
                for flow, row in rows
            ]
        gold: dict[str, GoldNotebook] = {}
        silver: list[SilverSchedule] = []
        keep: set[tuple[str, int, str]] = set()
        for capability, stem, version, commit, digest, enabled in versions:
            if capability is None or stem is None:
                continue
            notebook_id = f"{capability.value}/{stem}"
            key = (notebook_id, version, digest)
            keep.add(key)
            if key not in self._cache:
                self._cache[key] = await self._load(notebook_id, version, commit, digest)
            found = self._cache[key]
            if isinstance(found, GoldNotebook):
                gold.setdefault(found.kernel_id, found)
            elif isinstance(found, SilverSchedule) and enabled:
                silver.append(found)
        for key in list(self._cache):
            if key not in keep:
                del self._cache[key]
        return Loaded(gold=tuple(gold.values()), silver=tuple(silver))

    async def _load(
        self, notebook_id: str, version: int, commit: str, digest: str
    ) -> GoldNotebook | SilverSchedule | None:
        try:
            data = await self.read(notebook_id, commit, digest)
            if sha256(data) != digest:
                raise CatalogError("hash_mismatch")
            if notebook_id.endswith(f"/{GOLD_STEM}"):
                loaded: GoldNotebook | SilverSchedule | None = GoldNotebook.load(
                    notebook_id, version, data
                )
            else:
                loaded = SilverSchedule.load(notebook_id, version, data)
        except CatalogError as error:
            self.refused[notebook_id] = error.code
            log.warning(
                "gold.notebook_refused", notebook_id=notebook_id, version=version, code=error.code
            )
            return None
        self.refused.pop(notebook_id, None)
        return loaded


@dataclass
class BaselineNotebooks:
    """``<root>/<capability>/gold/gold.ipynb`` and every ``silver/silver-*.ipynb`` with a schedule,
    version 1 (the shipped ``capabilities/`` folder)."""

    root: Path
    refused: dict[str, str] = field(default_factory=dict)

    async def load(self) -> Loaded:
        return await asyncio.to_thread(self._read)

    def _read(self) -> Loaded:
        gold: list[GoldNotebook] = []
        silver: list[SilverSchedule] = []
        refused: dict[str, str] = {}
        for notebook_id, path in notebooks_on_disk(self.root):
            stem = path.stem
            if stem != GOLD_STEM and not stem.startswith("silver-"):
                continue
            try:
                if path.is_symlink() or not path.is_file():
                    raise CatalogError("files_unavailable")
                data = path.read_bytes()
                if stem == GOLD_STEM:
                    gold.append(GoldNotebook.load(notebook_id, 1, data))
                else:
                    found = SilverSchedule.load(notebook_id, 1, data)
                    if found is not None:
                        silver.append(found)
            except CatalogError as error:
                refused[notebook_id] = error.code
            except OSError:
                refused[notebook_id] = "files_unavailable"
        self.refused = refused
        return Loaded(gold=tuple(gold), silver=tuple(silver))


class CombinedCatalog:
    """The host's catalog: the inner (Bronze) kernels and the Gold kernels. Each poll reads
    both; a Gold source outage keeps the Gold kernels of the last read (and never touches
    the Bronze ones), a Bronze catalog outage is the host's as before."""

    def __init__(self, inner: KernelCatalog | None, source: NotebookSource) -> None:
        self._inner = inner
        self._source = source
        self.loaded = Loaded()

    async def refresh(self) -> Loaded:
        """Reads the source again; on a failure the last read keeps running (NFR-12)."""
        try:
            self.loaded = await self._source.load()
        except Exception as error:
            log.warning("gold.catalog_failed", error=type(error).__name__)
        return self.loaded

    async def kernels(self) -> Sequence[KernelSpec]:
        inner = list(await self._inner.kernels()) if self._inner is not None else []
        loaded = await self.refresh()
        taken = {s.kernel_id for s in inner}
        return [*inner, *(g.spec for g in loaded.gold if g.kernel_id not in taken)]


def combined(inner: KernelCatalog | None, source: NotebookSource) -> CombinedCatalog:
    return CombinedCatalog(inner, source)


__all__ = [
    "BaselineNotebooks",
    "CatalogError",
    "CombinedCatalog",
    "GoldNotebook",
    "Loaded",
    "NotebookSource",
    "ProdNotebooks",
    "Reader",
    "SilverSchedule",
    "StaticNotebooks",
    "combined",
    "meta_of",
    "repository_reader",
]
