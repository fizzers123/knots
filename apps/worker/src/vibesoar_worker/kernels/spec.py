"""What the kernel host runs: one :class:`KernelSpec` per long-lived kernel, read from a
:class:`KernelCatalog` every poll (ADR 0021 section 4).

A spec is a PROD notebook version of a kernel kind (intake, requests, Gold) with its
parameters. Its kernel id follows from its metadata: ``intake:<source>``,
``requests:<source>``, ``gold:<capability>``. A spec whose version or file hash changes
replaces the kernel (a promotion, or a rollback when the version goes down); a spec that
leaves the catalog stops it (a source stop, a disabled notebook).

The catalog of PROD notebooks is NB-021's (the loader reads the active versions); this
module has the protocol, a static catalog and a directory catalog
(``capabilities/<capability>/<folder>/<stem>.ipynb``, FT-012's ``layout``; version in an
optional ``<stem>.version`` next to it)
for tests and the isolated stack.
"""

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Final, Protocol

from knots.notebook import KnotsMeta, Notebook, NotebookError, sha256
from knots.protocol import HOST_FEATURES, KERNEL_KINDS, Kind
from pydantic import JsonValue

from vibesoar_connector_sdk.content.layout import notebooks_on_disk
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_layers.calls import KERNEL_ID
from vibesoar_worker.kernels.tick import JsonObject

MAX_NOTEBOOK_BYTES: Final = 2 * 1024 * 1024
"""A notebook's size limit in the capability folder (NB-011)."""


class KernelKind(StrEnum):
    INTAKE = "intake"
    REQUESTS = "requests"
    GOLD = "gold"


KIND_OF: Final[dict[Kind, KernelKind]] = {
    Kind.BRONZE_INTAKE: KernelKind.INTAKE,
    Kind.BRONZE_REQUESTS: KernelKind.REQUESTS,
    Kind.GOLD: KernelKind.GOLD,
}
NOTEBOOK_KIND: Final[dict[KernelKind, NotebookKind]] = {
    KernelKind.INTAKE: NotebookKind.BRONZE_INTAKE,
    KernelKind.REQUESTS: NotebookKind.BRONZE_REQUESTS,
    KernelKind.GOLD: NotebookKind.GOLD,
}
EAGER: Final = frozenset({KernelKind.INTAKE, KernelKind.GOLD})
"""Kinds started as soon as their lease is held; a requests kernel starts at its first call
and stops after ``VIBESOAR_KERNELS_IDLE_MINUTES`` idle (NB5)."""


class SpecError(ValueError):
    """A notebook that cannot run in a long-lived kernel. The message has no value."""


def kernel_id_of(meta: KnotsMeta) -> str:
    kind = KIND_OF.get(meta.kind)
    if kind is None:
        raise SpecError("the notebook kind does not run in a long-lived kernel")
    key = meta.capability if kind is KernelKind.GOLD else meta.source
    if key is None:
        raise SpecError("a Bronze notebook names its source")
    kernel_id = f"{kind.value}:{key}"
    if not KERNEL_ID.match(kernel_id):
        raise SpecError("the kernel id is not valid")
    return kernel_id


@dataclass(frozen=True)
class KernelSpec:
    """One PROD notebook version to run in a long-lived kernel."""

    notebook_id: str
    """``<capability>/<stem>``."""
    version: int
    notebook: bytes = field(repr=False)
    parameters: JsonObject = field(default_factory=dict, repr=False)
    interval_seconds: int | None = None
    """Intake and Gold: how often their caller ticks (shown on the kernel's status)."""
    meta: KnotsMeta = field(init=False, repr=False, compare=False)
    kernel_id: str = field(init=False)
    sha256: str = field(init=False)

    def __post_init__(self) -> None:
        if self.version < 1:
            raise SpecError("a version is at least 1")
        if len(self.notebook) > MAX_NOTEBOOK_BYTES:
            raise SpecError("the notebook is too large")
        capability, _, stem = self.notebook_id.partition("/")
        try:
            parsed = Notebook.parse(self.notebook)
            meta = parsed.knots_meta()
        except NotebookError:
            raise SpecError("the notebook is not a notebook of ADR 0021") from None
        if meta.kind not in KERNEL_KINDS:
            raise SpecError("the notebook kind does not run in a long-lived kernel")
        if meta.capability != capability or parsed.lint(stem):
            raise SpecError("the notebook does not pass its lint")
        object.__setattr__(self, "meta", meta)
        object.__setattr__(self, "kernel_id", kernel_id_of(meta))
        object.__setattr__(self, "sha256", sha256(self.notebook))

    @property
    def kind(self) -> KernelKind:
        return KIND_OF[self.meta.kind]

    @property
    def stem(self) -> str:
        return self.notebook_id.partition("/")[2]

    @property
    def file_name(self) -> str:
        return f"{self.stem}.ipynb"

    def hello(self) -> JsonObject:
        """The host's answer to the kernel's ``hello``: parameters and the declaration; a
        Gold kernel also gets the calls this host serves beyond the base protocol
        (``features``: ``emit_records``, ``gold_records``, NB-035)."""
        answer: JsonObject = {
            "ok": True,
            "parameters": self.parameters,
            **self.meta.declared().to_json(),
        }
        if self.kind is KernelKind.GOLD:
            features: list[JsonValue] = [*sorted(HOST_FEATURES)]
            answer["features"] = features
        return answer

    def same_run(self, other: "KernelSpec") -> bool:
        """``other`` can keep this spec's kernel (same version, file and parameters)."""
        return (self.version, self.sha256, self.parameters) == (
            other.version,
            other.sha256,
            other.parameters,
        )


class KernelCatalog(Protocol):
    async def kernels(self) -> Sequence[KernelSpec]:
        """Every kernel that should run now; one spec per kernel id."""
        ...


class StaticCatalog:
    """A catalog a test (or a caller) sets directly."""

    def __init__(self, specs: Sequence[KernelSpec] = ()) -> None:
        self.specs: list[KernelSpec] = list(specs)

    async def kernels(self) -> Sequence[KernelSpec]:
        return list(self.specs)


class DirectoryCatalog:
    """``<root>/<capability>/<stem>.ipynb`` for every kernel kind; the version in
    ``<stem>.version`` (default 1). Unreadable or invalid notebooks are left out (counted
    in :attr:`refused`), never half run."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.refused = 0

    async def kernels(self) -> Sequence[KernelSpec]:
        return await asyncio.to_thread(self._read)

    def _read(self) -> list[KernelSpec]:
        specs: dict[str, KernelSpec] = {}
        refused = 0
        for notebook_id, path in notebooks_on_disk(self.root):
            try:
                version_file = path.with_suffix(".version")
                version = int(version_file.read_text().strip()) if version_file.exists() else 1
                spec = KernelSpec(
                    notebook_id=notebook_id,
                    version=version,
                    notebook=path.read_bytes(),
                )
            except (OSError, ValueError):
                refused += 1
                continue
            if spec.kernel_id in specs:
                refused += 1
                continue
            specs[spec.kernel_id] = spec
        self.refused = refused
        return list(specs.values())
