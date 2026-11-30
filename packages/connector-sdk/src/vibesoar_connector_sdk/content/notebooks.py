"""Declared requests: one notebook's ``metadata.knots`` compiled with its source's manifest
(ADR 0021 section 3, ND1, ND2, NB-011).

A Bronze intake, Bronze requests or Act notebook declares the requests it may ask the
broker for in ``metadata.knots.requests``, in today's ``connector.yaml`` syntax; the source's
auth, headers, base paths and limits live in ``capability.yaml`` (``sources.<id>``). This
module puts the two together as the connector definition document of schema 1 and runs
today's schema, compiler, guardrail suite and kinds check on it, unchanged. The result is
one ``plan.CompiledDefinition`` (CN-010's type) per notebook, with its canonical JSON and
hash; every refusal names the place the author wrote: ``metadata.knots.requests.alerts_v2.
path`` in the notebook, or ``sources.defender-xdr.auth.slot`` in ``capability.yaml``.

Where each declared request goes (its position decides its placeholder roots, CG4, and its
read mode, CG7):

- ``bronze_intake``: the ``source`` block at ``basePaths.source``. The manifest's ``health``
  request (declared here), the request with an event ``record`` as ``events`` and the one
  with an inventory ``record`` (``entityId``, ``displayName``) as ``inventory``.
- ``bronze_requests``: the ``connector`` block at ``basePaths.connector``. ``health`` if it
  declares it; each of ``queryKinds`` is answered by the request of its own name, otherwise
  by the notebook's one other request (today's ``query``); a request with a ``record`` is
  the product's own ``events`` or ``inventory`` there (today's ``connector.events``).
- ``act``: the ``connector`` block at ``basePaths.connector``. ``health`` if it declares it;
  one other request is the action's request (the broker renders the kind's params, a
  native dry run where the request declares its field); several make the notebook's code
  the action's script with those requests as its ``uses`` (a preview dry run, CG7, CG15).

The record mapping stays declared (ND2): ``requests.<name>.record`` is today's
``events.record`` or ``inventory.record``. A Bronze notebook only reads: a request with
another effect is refused as ``write_in_read_mode`` (CG7) before anything is compiled.

Pure code, nothing calls it at runtime yet. See ``README.md`` in this folder.
"""

import hashlib
import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from types import UnionType
from typing import Annotated, Final, Literal, NoReturn, Union, get_args, get_origin

from pydantic import BaseModel, ValidationError

from vibesoar_connector_sdk.content.compiler import (
    Compilation,
    compile_document,
    sha256_hex,
    validation_refusals,
    verify_compiled,
)
from vibesoar_connector_sdk.content.diff import structural_diff
from vibesoar_connector_sdk.content.guardrails import DEFAULT_KINDS, KindRegistry
from vibesoar_connector_sdk.content.layout import label_of
from vibesoar_connector_sdk.content.refusals import (
    MAX_MESSAGE_REFUSALS,
    MAX_PATH_LENGTH,
    ROOT_PATH,
    DefinitionRefusedError,
    Guardrail,
    Refusal,
    RefusalReason,
    schema_path,
)
from vibesoar_connector_sdk.content.safe_yaml import (
    MAX_DEPTH,
    MAX_KEY_LENGTH,
    MAX_SAFE_INTEGER,
    has_refused_character,
)
from vibesoar_connector_sdk.content.schema import DefinitionDocument, hidden_keys
from vibesoar_connector_sdk.kinds import QueryKind
from vibesoar_connector_sdk.plan import CompiledDefinition, Effect
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.config import ImpactDirection
from vibesoar_contracts.connector_content import (
    ConnectorCheckKind,
    ConnectorDiffArea,
    ConnectorDiffLine,
    ConnectorFailure,
)
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.ids import NOTEBOOK_STEM_PATTERN
from vibesoar_contracts.notebooks import (
    CAPABILITIES_FOLDER,
    MAX_NOTEBOOK_BYTES,
    REQUEST_KINDS,
    REQUESTS_SUFFIX,
    NotebookKind,
    NotebookMeta,
    NotebookRefusal,
    NotebookSyncRefused,
    SourceManifest,
    act_stem,
    kind_of_stem,
    notebook_id,
    notebook_path,
)

METADATA: Final = ("metadata", "knots")
"""Where a notebook keeps what it declares: ``metadata.knots`` (``NotebookMeta``)."""
NBFORMAT: Final = 4
MAX_CELLS: Final = 500
MAX_CELL_TEXT: Final = 100_000
"""As ``knots.notebook`` (the SDK reads the same files)."""
BRONZE_KINDS: Final = frozenset({NotebookKind.BRONZE_INTAKE, NotebookKind.BRONZE_REQUESTS})
"""The kinds that only read (CG7): their requests are ``effect: read``."""
FILTER_KEYS: Final = frozenset({"$filter", "filter"})
"""Query keys that narrow what a read returns: added, the diff line is ``narrower``."""
CODE_PATH: Final = "cells"
"""The diff path of an Act notebook's code hash (its code cells)."""

_KEY = re.compile(r"^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$")
_STEM = re.compile(rf"^{NOTEBOOK_STEM_PATTERN}$")
_INVENTORY_FIELDS = frozenset({"entityId", "displayName", "attributes"})
_CELL_TYPES = frozenset({"code", "markdown", "raw"})
_Block = Literal["source", "connector"]
_Path = tuple[str | int, ...]


@dataclass(frozen=True, slots=True)
class ContentRefusal:
    """One refusal of a capability folder's content: the file, a schema path inside it and
    a reason code, never a value.

    ``reason`` is the connector compiler's ``RefusalReason`` (with its guardrail, CG1 to
    CG19) or a ``NotebookRefusal`` of the sync (``request_conflict``, ``write_in_read_mode``,
    ``kind_mismatch``, ``folder_rules``, ...). A folder rule carries the precise reason in
    ``detail`` (``file_not_allowed``, ``too_large``)."""

    file: str
    """The content path: ``capabilities/detection/bronze/bronze-defender-xdr.ipynb``,
    ``capabilities/detection/capability.yaml`` or, for the folder, ``capabilities/detection``."""
    path: str
    reason: RefusalReason | NotebookRefusal
    guardrail: Guardrail | None = None
    detail: RefusalReason | None = None
    request_names: tuple[str, ...] = ()

    @property
    def check(self) -> ConnectorCheckKind | None:
        """The validation step a compiler refusal fails (``connector_checks.kind``)."""
        if isinstance(self.reason, RefusalReason):
            return Refusal(self.path, self.reason, self.guardrail).check
        return None

    def failure(self) -> ConnectorFailure:
        return ConnectorFailure(
            path=self.path,
            reason=self.reason.value,
            guardrail=self.guardrail.value if self.guardrail else None,
        )

    def sync_refused(self) -> NotebookSyncRefused | None:
        """The sync's answer for a rule of the sync (``NotebookSyncRefused``); ``None`` for a
        compiler refusal, which the sync records as a failed check of the version."""
        if not isinstance(self.reason, NotebookRefusal):
            return None
        names = [name for name in self.request_names if _REQUEST_NAME.match(name)]
        file = self.file if _SYNC_PATH.match(self.file) else "/".join(self.file.split("/")[:2])
        return NotebookSyncRefused(path=file, reason=self.reason, request_names=names)

    def __str__(self) -> str:
        suffix = f" ({self.guardrail.value})" if self.guardrail else ""
        detail = f" [{self.detail.value}]" if self.detail else ""
        return f"{self.file}: {self.path}: {self.reason.value}{detail}{suffix}"


_REQUEST_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SYNC_PATH = re.compile(r"^capabilities/[a-z0-9_./-]{1,180}$")


class NotebookRefusedError(ValueError):
    """Content of a capability folder was refused: every refusal found in the first
    failing stage. The message names files, paths, reason codes and guardrails only."""

    def __init__(self, refusals: Sequence[ContentRefusal]) -> None:
        self.refusals: tuple[ContentRefusal, ...] = tuple(refusals)
        shown = "; ".join(str(r) for r in self.refusals[:MAX_MESSAGE_REFUSALS])
        more = len(self.refusals) - MAX_MESSAGE_REFUSALS
        tail = f"; and {more} more" if more > 0 else ""
        super().__init__(f"notebook content refused: {shown}{tail}")

    def reasons(self) -> set[tuple[str, RefusalReason | NotebookRefusal]]:
        """``(path, reason)`` of every refusal, for tests and reports."""
        return {(r.path, r.reason) for r in self.refusals}


class Findings:
    """Collects the refusals of one file; ``raise_if_any`` ends a stage."""

    def __init__(self, file: str) -> None:
        self.file = file
        self.items: list[ContentRefusal] = []

    def add(
        self,
        path: str,
        reason: RefusalReason | NotebookRefusal,
        guardrail: Guardrail | None = None,
        *,
        file: str | None = None,
        detail: RefusalReason | None = None,
        request_names: tuple[str, ...] = (),
    ) -> None:
        refusal = ContentRefusal(
            file or self.file, path, reason, guardrail, detail, tuple(request_names)
        )
        if refusal not in self.items:
            self.items.append(refusal)

    def refusals(self, refusals: Iterable[Refusal], at: _Path = ()) -> None:
        """Compiler refusals of a document read at ``at`` (a path prefix)."""
        for refusal in refusals:
            self.add(prefixed(at, refusal.path), refusal.reason, refusal.guardrail)

    def raise_if_any(self) -> None:
        if self.items:
            raise NotebookRefusedError(self.items)


def prefixed(prefix: _Path, path: str) -> str:
    """``path`` (a schema path) below ``prefix``, shortened at a dot to the path limit."""
    if not prefix:
        return path
    head = schema_path(*prefix)
    joined = head if path == ROOT_PATH else f"{head}.{path}"
    while len(joined) > MAX_PATH_LENGTH and "." in joined:
        joined = joined.rsplit(".", 1)[0]
    return joined


class _DuplicateKeyError(Exception):
    pass


class _NotFiniteError(Exception):
    pass


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found: dict[str, object] = {}
    for key, value in pairs:
        if key in found:
            raise _DuplicateKeyError
        found[key] = value
    return found


def _constant(_: str) -> NoReturn:
    raise _NotFiniteError


def load_json(data: bytes, found: Findings) -> object:
    """JSON text without duplicate keys and without ``NaN`` or ``Infinity``, or ``None``
    with the refusal added."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        found.add(ROOT_PATH, RefusalReason.NOT_UTF8)
        return None
    try:
        loaded: object = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    except _DuplicateKeyError:
        found.add(ROOT_PATH, RefusalReason.DUPLICATE_KEY)
    except _NotFiniteError:
        found.add(ROOT_PATH, RefusalReason.INVALID_VALUE)
    except RecursionError:
        found.add(ROOT_PATH, RefusalReason.TOO_DEEP)
    except ValueError:
        found.add(ROOT_PATH, RefusalReason.INVALID_VALUE)
    else:
        return loaded
    return None


def safe_json(value: object, path: _Path, found: Findings, depth: int = 0) -> JsonValue:
    """The safe loader's rules for JSON (CN-T4): keys of printable ASCII, no control,
    format, private-use or unassigned characters in strings, at most 32 levels, integers
    within 2^53. Returns the value as ``JsonValue``."""
    if depth > MAX_DEPTH:
        found.add(schema_path(*path), RefusalReason.TOO_DEEP)
        return None
    if value is None or isinstance(value, bool | str | int | float):
        return _scalar(value, path, found)
    if isinstance(value, list):
        return [safe_json(item, (*path, i), found, depth + 1) for i, item in enumerate(value)]
    if isinstance(value, dict):
        result: dict[str, JsonValue] = {}
        for key, item in value.items():
            text = str(key)
            if len(text) > MAX_KEY_LENGTH or not _KEY.match(text):
                found.add(schema_path(*path, text), RefusalReason.NON_ASCII_KEY)
                continue
            result[text] = safe_json(item, (*path, text), found, depth + 1)
        return result
    found.add(schema_path(*path), RefusalReason.WRONG_TYPE)  # pragma: no cover - not JSON
    return None  # pragma: no cover - not JSON


def _scalar(value: str | int | float | bool | None, path: _Path, found: Findings) -> JsonValue:
    if isinstance(value, str) and has_refused_character(value):
        found.add(schema_path(*path), RefusalReason.CONTROL_CHARACTER)
    elif isinstance(value, int) and not isinstance(value, bool) and abs(value) > MAX_SAFE_INTEGER:
        found.add(schema_path(*path), RefusalReason.NUMBER_TOO_LARGE)
    elif isinstance(value, float) and not math.isfinite(value):  # pragma: no cover - refused
        found.add(schema_path(*path), RefusalReason.INVALID_VALUE)
    return value


def _unwrap(annotation: object) -> object:
    while get_origin(annotation) is Annotated:
        annotation = get_args(annotation)[0]
    return annotation


def _walk(annotation: object, value: JsonValue, path: _Path) -> list[str]:
    annotation = _unwrap(annotation)
    origin = get_origin(annotation)
    found: list[str] = []
    if origin is dict and isinstance(value, dict):
        item_type = get_args(annotation)[1]
        for key, item in value.items():
            found += _walk(item_type, item, (*path, key))
    elif origin is list and isinstance(value, list):
        item_type = get_args(annotation)[0]
        for index, item in enumerate(value):
            found += _walk(item_type, item, (*path, index))
    elif origin in {Union, UnionType}:
        for option in get_args(annotation):
            found += _walk(option, value, path)
    elif isinstance(annotation, type) and issubclass(annotation, BaseModel):
        found += contract_hidden_keys(annotation, value, path)
    return found


def contract_hidden_keys(model: type[BaseModel], value: JsonValue, path: _Path = ()) -> list[str]:
    """Paths of keys spelled as a field's Python name (``query_kinds``, ``base_paths``)
    instead of its camelCase key. The contract models accept both spellings, so a second
    spelling next to the real one could hide (CN-T4): content is camelCase only, as
    ``schema.hidden_keys`` requires of ``connector.yaml``."""
    if not isinstance(value, dict):
        return []
    found: list[str] = []
    for name, info in model.model_fields.items():
        alias = info.alias or name
        if alias != name and name in value:
            found.append(schema_path(*path, name))
        if alias in value:
            found += _walk(info.annotation, value[alias], (*path, alias))
    return sorted(set(found))


def canonical_hash(value: JsonValue) -> str:
    """SHA-256 of a value's canonical JSON (keys sorted, no whitespace, ASCII)."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _mapping(value: JsonValue) -> dict[str, JsonValue]:
    return value if isinstance(value, dict) else {}


@dataclass(frozen=True)
class NotebookFile:
    """One checked notebook: its declaration as written and as the contract reads it."""

    capability: Capability
    stem: str
    meta: NotebookMeta
    knots: Mapping[str, JsonValue]
    """``metadata.knots`` as written: the compiler reads the requests from here, so a
    template is compiled exactly as the author wrote it."""
    code: str
    """Every code cell, in order, each ending with a newline."""
    sha256: str
    """Of the file's bytes (``NotebookVersion.notebookSha256``)."""

    @property
    def kind(self) -> NotebookKind:
        return self.meta.kind

    @property
    def notebook_id(self) -> str:
        return notebook_id(self.capability, self.stem)

    @property
    def path(self) -> str:
        return notebook_path(self.capability, self.stem)

    @property
    def code_sha256(self) -> str:
        """The code hash an owner approval binds (ADR 0018 K5, NB-002)."""
        return sha256_hex(self.code.encode("utf-8"))

    def requests(self) -> dict[str, dict[str, JsonValue]]:
        """``metadata.knots.requests`` as written, by name."""
        return {
            name: _mapping(value) for name, value in _mapping(self.knots.get("requests")).items()
        }

    @property
    def requests_sha256(self) -> str:
        """``flow_versions.requests_sha256``: the declared requests as written."""
        return canonical_hash(_mapping(self.knots.get("requests")))


def read_notebook(capability: Capability, stem: str, data: bytes) -> NotebookFile:
    """Check one notebook of ``capabilities/<capability>/``: the file, ``metadata.knots``
    against ``NotebookMeta`` (camelCase only), the file name against the kind, source and
    action, and the rules of the kind. Raises ``NotebookRefusedError``."""
    found = Findings(label_of(capability, stem))
    if len(data) > MAX_NOTEBOOK_BYTES:
        found.add(ROOT_PATH, RefusalReason.TOO_LARGE)
        found.raise_if_any()
    raw = load_json(data, found)
    found.raise_if_any()
    code, knots_raw = _cells(raw, found)
    found.raise_if_any()
    knots = _mapping(safe_json(knots_raw, METADATA, found))
    found.raise_if_any()
    for path in contract_hidden_keys(NotebookMeta, knots, METADATA):
        found.add(path, RefusalReason.UNKNOWN_KEY)
    found.raise_if_any()
    try:
        meta = NotebookMeta.model_validate_json(json.dumps(knots))
    except ValidationError as error:
        found.refusals(validation_refusals(error), METADATA)
        found.raise_if_any()
        raise  # pragma: no cover - validation_refusals reports every error
    _kind_rules(capability, stem, meta, found)
    found.raise_if_any()
    return NotebookFile(
        capability=capability,
        stem=stem,
        meta=meta,
        knots=knots,
        code=code,
        sha256=sha256_hex(data),
    )


def _cells(raw: object, found: Findings) -> tuple[str, object]:
    """The code text and the raw ``metadata.knots`` of an nbformat 4 notebook."""
    if not isinstance(raw, dict):
        found.add(ROOT_PATH, RefusalReason.NOT_A_MAPPING)
        return "", None
    if raw.get("nbformat") != NBFORMAT:
        found.add("nbformat", RefusalReason.INVALID_VALUE)
    cells = raw.get("cells")
    if not isinstance(cells, list) or len(cells) > MAX_CELLS:
        found.add("cells", RefusalReason.INVALID_VALUE)
        cells = []
    code: list[str] = []
    for index, cell in enumerate(cells):
        at = ("cells", index)
        if not isinstance(cell, dict) or cell.get("cell_type") not in _CELL_TYPES:
            found.add(schema_path(*at), RefusalReason.INVALID_VALUE)
            continue
        source = cell.get("source")
        if isinstance(source, list) and all(isinstance(part, str) for part in source):
            source = "".join(str(part) for part in source)
        if not isinstance(source, str):
            found.add(schema_path(*at, "source"), RefusalReason.WRONG_TYPE)
            continue
        if len(source) > MAX_CELL_TEXT:
            found.add(schema_path(*at, "source"), RefusalReason.TOO_LARGE)
            continue
        if cell.get("cell_type") == "code":
            code.append(source if source.endswith("\n") else source + "\n")
    metadata = raw.get("metadata")
    knots = metadata.get("knots") if isinstance(metadata, dict) else None
    if not isinstance(knots, dict):
        found.add(schema_path(*METADATA), RefusalReason.MISSING_KEY)
    return "".join(code), knots


def _stem_source(kind: NotebookKind, stem: str) -> str | None:
    """The source a Bronze or Silver file name names."""
    if kind is NotebookKind.BRONZE_REQUESTS:
        return stem.removeprefix("bronze-").removesuffix(REQUESTS_SUFFIX)
    if kind is NotebookKind.BRONZE_INTAKE:
        return stem.removeprefix("bronze-")
    if kind is NotebookKind.SILVER:
        return stem.removeprefix("silver-")
    return None


def _kind_rules(capability: Capability, stem: str, meta: NotebookMeta, found: Findings) -> None:
    """What the file name, the folder and the kind say about the declaration."""
    stem_kind = kind_of_stem(stem) if _STEM.match(stem) else None
    if stem_kind is None:
        found.add(ROOT_PATH, NotebookRefusal.KIND_MISMATCH)
        return
    if meta.kind is not stem_kind:
        found.add(schema_path(*METADATA, "kind"), NotebookRefusal.KIND_MISMATCH)
        return
    if meta.capability is not capability:
        found.add(schema_path(*METADATA, "capability"), NotebookRefusal.FOLDER_RULES)
    named = _stem_source(meta.kind, stem)
    if named is not None and named != meta.source:
        found.add(schema_path(*METADATA, "source"), NotebookRefusal.KIND_MISMATCH)
    if meta.kind is NotebookKind.ACT and meta.source is not None and meta.action is not None:
        if not stem.startswith(f"act-{meta.source}-"):
            found.add(schema_path(*METADATA, "source"), NotebookRefusal.KIND_MISMATCH)
        elif stem != act_stem(meta.source, meta.action):
            found.add(schema_path(*METADATA, "action"), NotebookRefusal.KIND_MISMATCH)
    if meta.kind in BRONZE_KINDS:
        for name, request in meta.requests.items():
            if request.effect is not Effect.READ:
                path = schema_path(*METADATA, "requests", name, "effect")
                found.add(
                    path,
                    NotebookRefusal.WRITE_IN_READ_MODE,
                    Guardrail.CG7,
                    request_names=(name,),
                )
    contract = CAPABILITY_CONTRACTS.get(meta.capability)
    names = {dataset.name for dataset in contract.datasets} if contract else set()
    for index, output in enumerate(meta.outputs):
        parts = output.split(".")
        if parts[0] == "gold" and parts[-1] not in names:
            found.add(
                schema_path(*METADATA, "outputs", index),
                NotebookRefusal.GOLD_OUTPUT_OUTSIDE_CONTRACT,
            )


@dataclass(frozen=True)
class SourceDeclaration:
    """One ``sources.<id>`` of a ``capability.yaml``: the source's home and its manifest."""

    capability: Capability
    """The home capability: the folder whose ``capability.yaml`` declares it (NB2)."""
    source_id: str
    manifest: SourceManifest
    raw: Mapping[str, JsonValue]
    """As written: the compiler reads the auth, headers, base paths and limits from here."""

    @property
    def file(self) -> str:
        return f"{CAPABILITIES_FOLDER}/{self.capability.value}/capability.yaml"

    @property
    def manifest_sha256(self) -> str:
        """``flow_versions.manifest_sha256``: this source's manifest as written."""
        return canonical_hash(dict(self.raw))

    def path(self, *parts: str | int) -> str:
        return schema_path("sources", self.source_id, *parts)


def kinds_for(namespaces: frozenset[str], kinds: KindRegistry = DEFAULT_KINDS) -> KindRegistry:
    """The kinds a notebook of a source is checked against. A query name several
    namespaces answer (``user``: ``directory`` and ``entra``) resolves to the namespace of
    the definition's own actions (``resolve_query_kind``); a requests notebook has no
    actions, so the source's action namespaces (its Act notebooks', or the caller's) narrow
    the candidates. Nothing else changes; without a match the name stays ambiguous."""
    if not namespaces:
        return kinds
    by_name: dict[str, list[QueryKind]] = {}
    for kind in kinds.queries.values():
        by_name.setdefault(kind.name, []).append(kind)
    queries: dict[str, QueryKind] = {}
    for kind_id, kind in kinds.queries.items():
        candidates = by_name[kind.name]
        matching = [k for k in candidates if k.namespace in namespaces]
        if len(candidates) == 1 or not matching or kind in matching:
            queries[kind_id] = kind
    return KindRegistry(actions=kinds.actions, queries=queries)


@dataclass(frozen=True)
class Layout:
    """Where each declared request of one notebook sits in its compiled definition; maps
    the compiler's paths back to the notebook and the manifest."""

    notebook_file: str
    source: SourceDeclaration
    block: _Block
    health: str | None = None
    """The manifest's health request, when this notebook declares it."""
    reads: Mapping[str, str] = field(default_factory=dict)
    """``events`` and ``inventory`` to the request with that record."""
    query_kinds: tuple[str, ...] = ()
    action: str | None = None
    uses: tuple[str, ...] = ()

    def locate(self, path: str, *, diff: bool = False) -> tuple[str, str]:
        """``(file, path)`` of a compiler path (``requests.alerts.path``,
        ``source.basePath``, ``connector.queries.device``) in the notebook or the
        manifest."""
        segments = path.split(".")
        head = segments[0]
        rest = ".".join(segments[1:])
        if head == "requests":
            return self._notebook("requests", rest)
        if head in {"auth", "headers", "limits", "product", "capabilities"}:
            return self.source.file, prefixed(("sources", self.source.source_id), path)
        if head in {"id", "schemaVersion"}:
            return self.source.file, self.source.path()
        if head in {"source", "connector"}:
            return self._block(segments[1:], diff=diff)
        return self._notebook()

    def _notebook(self, *parts: str) -> tuple[str, str]:
        text = ".".join(p for p in parts if p)
        return self.notebook_file, prefixed(METADATA, text or ROOT_PATH)

    def _block(self, segments: list[str], *, diff: bool) -> tuple[str, str]:
        if not segments:
            return self._notebook("requests")
        first, rest = segments[0], segments[1:]
        if first == "basePath":
            return self.source.file, self.source.path("basePaths", self.block)
        if first == "health":
            if self.health is None:
                return self.source.file, self.source.path("health")
            return self._notebook("requests", self.health)
        if first in {"events", "inventory"}:
            name = self.reads.get(first)
            if name is None:
                return self._notebook("requests")
            if rest and rest[0] == "record":
                return self._notebook("requests", name, ".".join(rest))
            return self._notebook("requests", name)
        if first == "queries" and rest:
            return self._query(rest[0])
        if first == "actions":
            return self._action(rest, diff=diff)
        return self._notebook("requests")

    def _query(self, segment: str) -> tuple[str, str]:
        name = segment.split("[", 1)[0]
        if name in self.query_kinds:
            index = self.query_kinds.index(name)
            return self.notebook_file, schema_path(*METADATA, "queryKinds", index)
        return self.notebook_file, schema_path(*METADATA, "queryKinds")

    def _action(self, rest: list[str], *, diff: bool) -> tuple[str, str]:
        tail = rest[2:]
        if tail and tail[0].startswith("uses"):
            match = re.fullmatch(r"uses\[(\d+)\]", tail[0])
            index = int(match.group(1)) if match else -1
            if 0 <= index < len(self.uses):
                return self._notebook("requests", self.uses[index])
            return self._notebook("requests")
        if diff and tail == ["scriptSha256"]:
            return self.notebook_file, CODE_PATH
        if diff and tail:
            return self._notebook("action", ".".join(tail))
        return self._notebook("action")


@dataclass(frozen=True)
class NotebookCompilation:
    """A checked notebook; for the kinds that declare requests, its compiled definition
    (the source's manifest plus this notebook's requests, ND1)."""

    notebook: NotebookFile
    source: SourceDeclaration | None = None
    compilation: Compilation | None = None
    layout: Layout | None = None
    namespaces: frozenset[str] = frozenset()
    kinds: KindRegistry = DEFAULT_KINDS
    """The kinds the compiled value was checked against: what ``verify`` uses again."""

    @property
    def meta(self) -> NotebookMeta:
        return self.notebook.meta

    @property
    def kind(self) -> NotebookKind:
        return self.notebook.kind

    @property
    def notebook_id(self) -> str:
        return self.notebook.notebook_id

    @property
    def compiled(self) -> CompiledDefinition | None:
        return self.compilation.compiled if self.compilation else None

    @property
    def manifest_sha256(self) -> str | None:
        return self.source.manifest_sha256 if self.source else None

    def verify(self, data: bytes, expected_sha256: str) -> CompiledDefinition:
        """``verify_compiled`` with this notebook's kinds (CG18): what a process does
        before it loads the compiled value."""
        return verify_compiled(data, expected_sha256, kinds=self.kinds)


def compile_notebook(
    notebook: NotebookFile,
    source: SourceDeclaration | None = None,
    *,
    test: bytes | None = None,
    namespaces: frozenset[str] = frozenset(),
    kinds: KindRegistry = DEFAULT_KINDS,
) -> NotebookCompilation:
    """Compile one notebook with its source's manifest. The flow kinds (Silver, Gold,
    Decide, Enrich) declare no requests and compile to nothing. ``test`` is the notebook's
    ``tests/test_<stem>.py`` (an Act notebook in script form needs it, as a script's test,
    CN-011); ``namespaces`` the action namespaces of the source (``kinds_for``). Raises
    ``NotebookRefusedError`` with the notebook's and the manifest's paths."""
    if notebook.kind not in REQUEST_KINDS:
        return NotebookCompilation(notebook=notebook, source=source)
    found = Findings(notebook.path)
    if source is None or source.source_id != notebook.meta.source:
        found.add(schema_path(*METADATA, "source"), NotebookRefusal.FOLDER_RULES)
        raise NotebookRefusedError(found.items)
    builder = _Builder(notebook, source, test, found)
    document, layout = builder.build()
    found.raise_if_any()
    checked = (
        kinds_for(namespaces, kinds) if notebook.kind is NotebookKind.BRONZE_REQUESTS else kinds
    )
    compilation = _compile(document, layout, builder.scripts, checked, found)
    found.raise_if_any()
    return NotebookCompilation(
        notebook=notebook,
        source=source,
        compilation=compilation,
        layout=layout,
        namespaces=namespaces,
        kinds=checked,
    )


def _compile(
    document: dict[str, JsonValue],
    layout: Layout,
    scripts: Mapping[str, bytes],
    kinds: KindRegistry,
    found: Findings,
) -> Compilation | None:
    """Today's schema, compiler and guardrail suite on the document, refusals mapped back."""

    def add(refusals: Iterable[Refusal]) -> None:
        for refusal in refusals:
            file, path = layout.locate(refusal.path)
            found.add(path, refusal.reason, refusal.guardrail, file=file)

    add(Refusal(path, RefusalReason.UNKNOWN_KEY) for path in hidden_keys(document))
    if found.items:
        return None
    try:
        parsed = DefinitionDocument.model_validate_json(json.dumps(document))
    except ValidationError as error:
        add(validation_refusals(error))
        return None
    try:
        return compile_document(parsed, scripts=scripts, kinds=kinds)
    except DefinitionRefusedError as error:
        add(error.refusals)
        return None


class _Builder:
    """The definition document of one notebook (schema 1) and its layout."""

    def __init__(
        self, notebook: NotebookFile, source: SourceDeclaration, test: bytes | None, found: Findings
    ) -> None:
        self.notebook = notebook
        self.source = source
        self.test = test
        self.found = found
        self.requests = notebook.requests()
        self.scripts: dict[str, bytes] = {}

    def at(self, *parts: str | int) -> str:
        return schema_path(*METADATA, *parts)

    def build(self) -> tuple[dict[str, JsonValue], Layout]:
        raw = self.source.raw
        document: dict[str, JsonValue] = {
            "schemaVersion": 1,
            "id": self.source.source_id,
            "product": raw.get("product"),
            "capabilities": raw.get("capabilities"),
            "auth": raw.get("auth"),
            "requests": {
                name: {k: v for k, v in request.items() if k != "record"}
                for name, request in self.requests.items()
            },
        }
        for key in ("headers", "limits"):
            if key in raw:
                document[key] = raw[key]
        kind = self.notebook.kind
        block: _Block = "source" if kind is NotebookKind.BRONZE_INTAKE else "connector"
        paths = self.source.manifest.base_paths
        if (paths.source if block == "source" else paths.connector) is None:
            self.found.add(
                self.source.path("basePaths", block),
                RefusalReason.MISSING_KEY,
                file=self.source.file,
            )
        health = self._health(required=kind is NotebookKind.BRONZE_INTAKE)
        content: dict[str, JsonValue] = {"basePath": _base_path(raw, block)}
        if health is not None:
            content["health"] = {"request": health}
        layout = Layout(self.notebook.path, self.source, block, health=health)
        if kind is NotebookKind.ACT:
            layout = self._act(content, layout, health)
        else:
            reads = self._reads(content, health)
            layout = Layout(self.notebook.path, self.source, block, health=health, reads=reads)
            if kind is NotebookKind.BRONZE_REQUESTS:
                layout = self._queries(content, layout, health)
        document[block] = content
        return document, layout

    def _health(self, *, required: bool) -> str | None:
        name = self.source.manifest.health
        if name is None:
            if required:
                self.found.add(
                    self.source.path("health"), RefusalReason.MISSING_KEY, file=self.source.file
                )
            return None
        if name not in self.requests:
            if required:
                self.found.add(
                    self.at("requests"), RefusalReason.REQUEST_NOT_DECLARED, request_names=(name,)
                )
            return None
        if "record" in self.requests[name]:
            self.found.add(self.at("requests", name, "record"), RefusalReason.UNKNOWN_KEY)
        return name

    def _reads(self, content: dict[str, JsonValue], health: str | None) -> dict[str, str]:
        reads: dict[str, str] = {}
        for name, request in self.requests.items():
            if name == health or "record" not in request:
                continue
            record = _mapping(request["record"])
            read = "inventory" if _INVENTORY_FIELDS & set(record) else "events"
            if read in reads:
                self.found.add(self.at("requests", name, "record"), RefusalReason.INVALID_VALUE)
                continue
            reads[read] = name
            content[read] = {"request": name, "record": request["record"]}
        return reads

    def _queries(self, content: dict[str, JsonValue], layout: Layout, health: str | None) -> Layout:
        kinds = tuple(self.notebook.meta.query_kinds)
        reads = set(layout.reads.values())
        candidates = [n for n in self.requests if n != health and n not in reads]
        shared = [n for n in candidates if n not in kinds]
        queries: dict[str, JsonValue] = {}
        for index, kind in enumerate(kinds):
            if kind in candidates:
                queries[kind] = {"request": kind}
            elif len(shared) == 1:
                queries[kind] = {"request": shared[0]}
            else:
                reason = (
                    RefusalReason.REQUEST_NOT_DECLARED
                    if not shared
                    else RefusalReason.INVALID_VALUE
                )
                self.found.add(self.at("queryKinds", index), reason)
        content["queries"] = queries
        return Layout(
            layout.notebook_file,
            layout.source,
            layout.block,
            health=layout.health,
            reads=layout.reads,
            query_kinds=kinds,
        )

    def _act(self, content: dict[str, JsonValue], layout: Layout, health: str | None) -> Layout:
        action = self.notebook.meta.action or ""
        uses: list[str] = []
        for name, request in self.requests.items():
            if name == health:
                continue
            if "record" in request:
                self.found.add(self.at("requests", name, "record"), RefusalReason.UNKNOWN_KEY)
            uses.append(name)
        if not uses:
            self.found.add(self.at("requests"), RefusalReason.REQUEST_NOT_DECLARED)
        implementation: dict[str, JsonValue]
        if len(uses) == 1:
            implementation = {"request": uses[0]}
        else:
            module = action.replace(".", "_")
            script = f"actions/{module}.py"
            implementation = {"script": script, "uses": list(uses)}
            self.scripts[script] = self.notebook.code.encode("utf-8")
            if self.test is not None:
                self.scripts[f"actions/test_{module}.py"] = self.test
        content["actions"] = {action: implementation}
        return Layout(
            layout.notebook_file,
            layout.source,
            layout.block,
            health=health,
            action=action,
            uses=tuple(uses) if len(uses) > 1 else (),
        )


def _base_path(raw: Mapping[str, JsonValue], block: _Block) -> JsonValue:
    return _mapping(raw.get("basePaths")).get(block)


@dataclass(frozen=True)
class NotebookDiffSummary:
    """What a version changes against PROD: field for field
    ``vibesoar_policy.notebooks.NotebookDiffSummary``, which ``owner_approval_required``
    reads (a test compares the two). Names only."""

    requests_changed: frozenset[str] = frozenset()
    effects_changed: frozenset[str] = frozenset()
    inputs_changed: bool = False
    outputs_changed: bool = False
    schedule_changed: bool = False
    code_changed: bool = False
    named_statements: bool = False


@dataclass(frozen=True)
class NotebookDiff:
    """The structural diff of two versions of one notebook: today's request diff (the
    compiled definitions, paths in the notebook and the manifest), the inputs and
    outputs, the schedule and the code hash."""

    notebook_id: str
    kind: NotebookKind
    lines: tuple[ConnectorDiffLine, ...] = ()
    reads_changed: bool = False
    actions_changed: bool = False
    inputs_added: tuple[str, ...] = ()
    inputs_removed: tuple[str, ...] = ()
    outputs_added: tuple[str, ...] = ()
    outputs_removed: tuple[str, ...] = ()
    schedule_before: int | None = None
    schedule_after: int | None = None
    code_sha256_before: str = ""
    code_sha256_after: str = ""
    requests_changed: frozenset[str] = frozenset()
    effects_changed: frozenset[str] = frozenset()
    named_statements: bool = False

    def summary(self) -> NotebookDiffSummary:
        return NotebookDiffSummary(
            requests_changed=self.requests_changed,
            effects_changed=self.effects_changed,
            inputs_changed=bool(self.inputs_added or self.inputs_removed),
            outputs_changed=bool(self.outputs_added or self.outputs_removed),
            schedule_changed=self.schedule_before != self.schedule_after,
            code_changed=self.code_sha256_before != self.code_sha256_after,
            named_statements=self.named_statements,
        )


def _inputs(meta: NotebookMeta) -> set[str]:
    return {i.dataset + (f"@{i.source}" if i.source else "") for i in meta.inputs}


def _declared(compilation: NotebookCompilation) -> dict[str, str]:
    """Each declared request's compiled spec and record mapping, as one digest."""
    compiled = compilation.compiled
    if compiled is None:
        return {}
    raw = compilation.notebook.requests()
    return {
        name: canonical_hash(
            {
                "spec": spec.model_dump(mode="json", by_alias=True),
                "record": raw.get(name, {}).get("record"),
            }
        )
        for name, spec in compiled.requests.items()
    }


def _effects(compilation: NotebookCompilation) -> dict[str, Effect]:
    compiled = compilation.compiled
    return {n: r.effect for n, r in compiled.requests.items()} if compiled else {}


def _statements(compilation: NotebookCompilation) -> bool:
    compiled = compilation.compiled
    return compiled is not None and any(r.statements for r in compiled.requests.values())


def _line(
    line: ConnectorDiffLine, before: NotebookCompilation, after: NotebookCompilation
) -> ConnectorDiffLine:
    """A connector diff line with the notebook's or the manifest's path; an added
    ``$filter`` narrows what the read returns."""
    layout = after.layout or before.layout
    path = line.path
    if layout is not None:
        if line.area is ConnectorDiffArea.QUERY and before.layout and after.layout:
            name = path.rsplit(".", 1)[-1]
            layout = after.layout if name in after.layout.query_kinds else before.layout
        _, path = layout.locate(line.path, diff=True)
    direction = line.direction
    if line.area is ConnectorDiffArea.REQUEST and line.request_name is not None:
        keys = {schema_path("requests", line.request_name, "query", key) for key in FILTER_KEYS}
        if line.path in keys and line.before is None:
            direction = ImpactDirection.NARROWER
        elif line.path in keys and line.after is None:
            direction = ImpactDirection.WIDER
    return line.model_copy(update={"path": path, "direction": direction})


def notebook_diff(before: NotebookCompilation, after: NotebookCompilation) -> NotebookDiff:
    """The structural diff from ``before`` (PROD, or an earlier version) to ``after``."""
    if before.notebook_id != after.notebook_id or before.kind is not after.kind:
        msg = "a notebook diff compares two versions of one notebook"
        raise ValueError(msg)
    lines: tuple[ConnectorDiffLine, ...] = ()
    reads_changed = actions_changed = False
    if before.compiled is not None and after.compiled is not None:
        diff = structural_diff(before.compiled, after.compiled, kinds=after.kinds)
        lines = tuple(_line(line, before, after) for line in diff.lines)
        reads_changed, actions_changed = diff.reads_changed, diff.actions_changed
    old_declared, new_declared = _declared(before), _declared(after)
    old_effects, new_effects = _effects(before), _effects(after)
    effects = {
        name
        for name in set(old_effects) | set(new_effects)
        if old_effects.get(name) is not new_effects.get(name)
        and (
            (name in old_effects and name in new_effects)
            or Effect.WRITE in {old_effects.get(name), new_effects.get(name)}
        )
    }
    old_in, new_in = _inputs(before.meta), _inputs(after.meta)
    old_out, new_out = set(before.meta.outputs), set(after.meta.outputs)
    schedule = (before.meta.schedule, after.meta.schedule)
    return NotebookDiff(
        notebook_id=after.notebook_id,
        kind=after.kind,
        lines=lines,
        reads_changed=reads_changed,
        actions_changed=actions_changed,
        inputs_added=tuple(sorted(new_in - old_in)),
        inputs_removed=tuple(sorted(old_in - new_in)),
        outputs_added=tuple(sorted(new_out - old_out)),
        outputs_removed=tuple(sorted(old_out - new_out)),
        schedule_before=schedule[0].every_seconds if schedule[0] else None,
        schedule_after=schedule[1].every_seconds if schedule[1] else None,
        code_sha256_before=before.notebook.code_sha256,
        code_sha256_after=after.notebook.code_sha256,
        requests_changed=frozenset(
            name
            for name in set(old_declared) | set(new_declared)
            if old_declared.get(name) != new_declared.get(name)
        ),
        effects_changed=frozenset(effects),
        named_statements=_statements(before) or _statements(after),
    )
