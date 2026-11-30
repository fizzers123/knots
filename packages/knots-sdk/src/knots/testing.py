"""Run a flow notebook end to end in a test, with a synthetic batch and fake lookups.

```python
from pathlib import Path
from knots.testing import Flow

FLOW = Flow.load(Path(__file__).with_name("flow.ipynb"))

def test_an_alert_becomes_a_signal() -> None:
    result = FLOW.run([{"id": "e1", "kind": "alert", "occurredAt": "...", "payload": {...}}])
    assert result.signals[0]["severity"] == "high"
```

The notebook's code cells run in this process, in order, in a fresh namespace for each
run, through the same SDK functions as in KNOTS (an in-memory backend instead of the
channel). Parameters are checked like in KNOTS and set after the ``parameters`` cell.
Every code cell is compiled as part of one script file (``knots.notebook.Script``), so
the KNOTS test runner (``knots.harness``) can measure line coverage of every code cell.

Decision flows (SIMPLE S2) get decision inputs as their batch (:func:`decision_item`)
and their records are validated strictly against the contract on every emit: a broken
record raises :class:`~knots.FlowError` naming the schema fields, so the test fails
where KNOTS would reject the record and fall back to its default.

**Notebooks of ADR 0021 (NB-010).** :class:`Flow` runs every kind: a Silver or Gold
notebook reads ``inputs`` (``knots.read``) and its ``knots.emit`` records are validated
strictly against the dataset's contract (``knots.datasets``); a Gold run is one tick.
Three replays answer declared requests from the test's answers, or else from
``fixtures/<source>/<request>.json`` next to the notebook, or at the capability folder's root
for a notebook in its kind's folder (ND14, FT-012), as the broker would:
the declared envelope splits each page, the declared paging follows ``next``, the record
mapping (ND2) is applied and every item is sealed (read only, with ``id`` and
``sha256``) before the notebook sees it:

- :class:`BronzeReplay`: one intake tick per :meth:`BronzeReplay.tick` (``knots.tick``,
  ``knots.cursor``, ``knots.fetch``, ``knots.advance``; ``cursor_ahead`` as the intake);
- :class:`RequestsReplay`: one query per :meth:`RequestsReplay.call` (``knots.request``,
  ``knots.answer`` once, citing only the items of the call);
- :class:`ActReplay`: an Act notebook through ``knots.connector.testing.ReplayBroker``, so
  a test fails where a live action run is stopped.

Each tick or call runs the notebook's code cells once, in a fresh namespace, as the
kernel does (``knots.kernel``), with the same budgets per tick.

Synthetic data only: a test never reads a real source.
"""

import dataclasses
import hashlib
import json
import os
import tempfile
import uuid
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from types import CodeType
from typing import Final, Self

from knots import _backend
from knots._backend import (
    OVERSIZE,
    Declared,
    Fetched,
    FlowError,
    Json,
    JsonObject,
    NotebookCalls,
    NotebookRefused,
    as_object,
)
from knots.connector import ActionContext, Refused, Unavailable
from knots.connector._runner import (
    ActionBackend,
    ImportGuard,
    NotebookImportGuard,
    RunFunction,
    script_builtins,
)
from knots.connector.protocol import BROKER_UNAVAILABLE, REFUSED_CODES
from knots.connector.rules import param_allowed
from knots.connector.testing import Manifest, ParamRule, ReplayBroker, RequestInfo
from knots.connector.testing import _Failure as Failure
from knots.decisions import RecordError, validate_record
from knots.items import FrozenMap, Query, SealedItem, Tick, freeze
from knots.notebook import KnotsMeta, Notebook, NotebookError
from knots.protocol import (
    DECISION_RECORDS,
    KERNEL_KINDS,
    MAX_RECORD_BYTES,
    Kind,
    Lookup,
    Op,
    RecordKind,
    TickOperation,
)

SCRIPT_DIR_ENV: Final = "KNOTS_SCRIPT_DIR"
"""Where the coverage scripts go; the KNOTS test runner sets it, otherwise a temp dir."""
FIXTURES_DIR: Final = "fixtures"
MAX_PAGES: Final = 200
"""Pages a replayed fetch follows at most (``limits.maxPages`` of today's definitions)."""
STATEMENT_CHUNKS: Final = "statement_chunks"
"""The paging of a SQL statement's answer (LY-032): rows under the manifest's columns."""
CURSOR_PARAM: Final = "since"
"""The fetch param that binds the declared ``cursor.since`` (ND5); every other param is
one of the request's declared ``params``."""
SEAL_NAMESPACE: Final = uuid.UUID("6f1d0c52-6b55-4c1e-9a43-0e7f3b2d9a10")
"""The namespace of a replay's sealed item ids (UUIDv5 of source, request and hash)."""


@dataclass
class Lookups:
    """Fake read-only lookups for a test."""

    hosts: dict[str, JsonObject] = field(default_factory=dict)
    """``device:<name>`` -> ``{"hostId", "serviceId", "serviceName", "environment",
    "criticality"}``."""
    services: dict[str, JsonObject] = field(default_factory=dict)
    entities: dict[str, JsonObject] = field(default_factory=dict)
    edges: dict[str, list[JsonObject]] = field(default_factory=dict)
    rulebase: dict[str, list[JsonObject]] = field(default_factory=dict)
    """``device:<firewall>`` -> its rules (``lookup_rulebase``)."""
    entitlements: dict[str, list[JsonObject]] = field(default_factory=dict)
    """``user:<id>`` -> its groups and applications (``lookup_entitlements``)."""


def decision_item(
    subject: str,
    context: Mapping[str, object] | None = None,
    *,
    point: str = "sample_score",
    number: int = 1,
) -> JsonObject:
    """A decision input as KNOTS builds it (``DecisionInput``), for a test batch."""
    return {
        "id": f"00000000-0000-4000-8000-{number:012d}",
        "kind": "decision",
        "point": point,
        "subject": subject,
        "context": as_object(context or {}, "the context"),
        "requestedAt": "2026-10-28T09:00:00+00:00",
    }


@dataclass(frozen=True)
class Emitted:
    kind: RecordKind
    record: JsonObject
    item: str | None


@dataclass(frozen=True)
class Skipped:
    item: str
    reason: str | None
    fields: tuple[str, ...]


@dataclass(frozen=True)
class Written:
    """One record ``knots.emit`` wrote to a dataset, with the item it came from."""

    dataset: str
    record: JsonObject
    item: str | None


CONTRACT_REJECTED: Final = "contract"
"""The reason code of an item whose record its dataset's contract refused (NB-036)."""


@dataclass(frozen=True)
class RefusedRecord:
    """A record ``knots.emit`` gave that its dataset's contract refuses, or that is larger
    than ``MAX_RECORD_BYTES``: never written. As in KNOTS (NB-036), the run goes on,
    ``knots.emit`` answers ``False`` and the record's item is skipped with the reason
    (``contract`` with the field names, ``oversize`` with the size), never the values."""

    dataset: str
    fields: tuple[str, ...]
    item: str | None
    reason: str = CONTRACT_REJECTED
    """``contract``, or ``oversize`` for a record over ``MAX_RECORD_BYTES`` (fields
    ``(record)`` and ``bytes=<n>``)."""


@dataclass
class FlowResult:
    emitted: list[Emitted] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    written: list[Written] = field(default_factory=list)
    refused: list[RefusedRecord] = field(default_factory=list)
    """Records the contract refused (``knots.emit`` answered ``False``)."""

    def records(self, dataset: str) -> list[JsonObject]:
        """The records ``knots.emit`` wrote to ``dataset``."""
        return [w.record for w in self.written if w.dataset == dataset]

    def _records(self, kind: RecordKind) -> list[JsonObject]:
        return [e.record for e in self.emitted if e.kind is kind]

    @property
    def signals(self) -> list[JsonObject]:
        return self._records(RecordKind.SIGNAL)

    @property
    def entities(self) -> list[JsonObject]:
        return self._records(RecordKind.ENTITY)

    @property
    def sections(self) -> list[JsonObject]:
        return self._records(RecordKind.CONTEXT_SECTION)

    @property
    def scores(self) -> list[JsonObject]:
        return self._records(RecordKind.SCORE)

    @property
    def assessments(self) -> list[JsonObject]:
        return self._records(RecordKind.ASSESSMENT)

    @property
    def verdicts(self) -> list[JsonObject]:
        return self._records(RecordKind.VERDICT)

    @property
    def detections(self) -> list[JsonObject]:
        return self._records(RecordKind.DETECTION)

    def decision_for(self, subject: str) -> JsonObject | None:
        """The score, assessment or verdict about ``subject``, if any."""
        for emitted in self.emitted:
            if emitted.kind in DECISION_RECORDS and emitted.record.get("subject") == subject:
                return emitted.record
        return None

    @property
    def ignored(self) -> list[str]:
        return [s.item for s in self.skipped if s.reason is None]

    @property
    def rejected(self) -> dict[str, str]:
        """Item id -> reason code."""
        return {s.item: s.reason for s in self.skipped if s.reason is not None}


def canonical(data: Json) -> bytes:
    """UTF-8, sorted keys, no insignificant whitespace (``vibesoar_layers.bronze``)."""
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def sealed_item(
    data: Json,
    *,
    request: str | None = None,
    record: Mapping[str, object] | None = None,
    source: str = "test",
) -> SealedItem:
    """A sealed item as a replay seals it, for a Silver test's ``bronze.<source>`` input:
    ``sha256`` of the canonical ``data``, ``id`` a UUIDv5 of source, request and hash."""
    digest = hashlib.sha256(canonical(data)).hexdigest()
    found = None if record is None else as_object(record, "the record")
    return SealedItem(
        {
            "id": str(uuid.uuid5(SEAL_NAMESPACE, f"{source}\n{request or ''}\n{digest}")),
            "sha256": digest,
            "request": request,
            "data": data,
            "record": found,
        }
    )


class _Missing:
    pass


_MISSING: Final = _Missing()


def _pointer(document: Json, pointer: str) -> Json | _Missing:
    """RFC 6901, as the broker's mapping engine reads it."""
    if pointer == "":
        return document
    if not pointer.startswith("/"):
        return _MISSING
    value = document
    for raw in pointer.split("/")[1:]:
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(value, dict):
            if token not in value:
                return _MISSING
            value = value[token]
        elif isinstance(value, list):
            if not token.isdigit() or (len(token) > 1 and token.startswith("0")):
                return _MISSING
            if int(token) >= len(value):
                return _MISSING
            value = value[int(token)]
        else:
            return _MISSING
    return value


def _drop(document: Json, pointer: str) -> None:
    head, _, last = pointer.rpartition("/")
    parent = _pointer(document, head)
    if isinstance(parent, dict):
        parent.pop(last.replace("~1", "/").replace("~0", "~"), None)


def map_record(mapping: Mapping[str, Json], element: Json) -> JsonObject:
    """The declared record mapping (ND2) on one element: JSON pointers, ``{const}`` and
    ``{from, drop}``. A missing pointer fails the fetch with ``record_invalid``, as the
    broker's mapping engine does."""
    fields: JsonObject = {}
    for name, rule in mapping.items():
        value: Json | _Missing
        if isinstance(rule, str):
            value = _pointer(element, rule)
        elif isinstance(rule, dict) and set(rule) == {"const"}:
            value = json.loads(json.dumps(rule["const"]))
        elif isinstance(rule, dict) and isinstance(rule.get("from"), str):
            found = _pointer(element, str(rule["from"]))
            value = json.loads(json.dumps(found)) if not isinstance(found, _Missing) else found
            drops = rule.get("drop")
            for drop in drops if isinstance(drops, list) else []:
                if isinstance(drop, str) and not isinstance(value, _Missing):
                    _drop(value, drop)
        else:
            value = _MISSING
        if isinstance(value, _Missing):
            raise Refused("record_invalid")
        fields[name] = value
    return fields


@dataclass(frozen=True)
class Call:
    """A request a notebook made: its name and the params it passed."""

    name: str
    params: Mapping[str, Json]


@dataclass(frozen=True)
class _Failure:
    code: str


def _raise_broker(code: str) -> None:
    if code in BROKER_UNAVAILABLE:
        raise Unavailable(code)
    raise Refused(code if code in REFUSED_CODES else "invalid_response")


def _envelope(declaration: JsonObject) -> tuple[str | None, str | None, str | None]:
    response = declaration.get("response")
    if not isinstance(response, dict):
        return None, None, None
    envelope = response.get("envelope")
    truncated = response.get("truncated")
    items = envelope.get("list") if isinstance(envelope, dict) else None
    link = envelope.get("next") if isinstance(envelope, dict) else None
    return (
        items if isinstance(items, str) else None,
        link if isinstance(link, str) else None,
        truncated if isinstance(truncated, str) else None,
    )


def _param_rules(declaration: JsonObject) -> dict[str, ParamRule]:
    rules: dict[str, ParamRule] = {}
    params = declaration.get("params")
    for name, raw in (params if isinstance(params, dict) else {}).items():
        spec: JsonObject = (
            {"type": raw} if isinstance(raw, str) else raw if isinstance(raw, dict) else {}
        )
        kind, pattern, length = spec.get("type"), spec.get("pattern"), spec.get("maxLength")
        rules[name] = ParamRule(
            type="hostname"
            if kind == "hostname"
            else "entity_id"
            if kind == "entity_id"
            else "string",
            pattern=pattern if isinstance(pattern, str) else None,
            max_length=length if isinstance(length, int) and not isinstance(length, bool) else 256,
        )
    return rules


class Answers:
    """Product responses for a notebook's declared requests, in the order the test gives
    them, else ``fixtures/<source>/<request>.json``. Each answer is one page."""

    def __init__(
        self, source: str, requests: Mapping[str, JsonObject], fixtures: Path | None
    ) -> None:
        self.source = source
        self.requests = requests
        self.fixtures = fixtures
        self.queued: dict[str, deque[Json | _Failure]] = {}
        self.calls: list[Call] = []

    def answer(self, name: str, body: Json) -> None:
        self.queued.setdefault(name, deque()).append(body)

    def fail(self, name: str, code: str) -> None:
        self.queued.setdefault(name, deque()).append(_Failure(code))

    def next_body(self, name: str, *, following: bool) -> Json | _Failure:
        queue = self.queued.get(name)
        if queue:
            return queue.popleft()
        if not following and self.fixtures is not None and name.isidentifier():
            path = self.fixtures / f"{name}.json"
            if path.is_file():
                data: Json = json.loads(path.read_text(encoding="utf-8"))
                return data
        from knots.connector.testing import ReplayExhausted

        msg = "the test gave no answer left for this request"
        raise ReplayExhausted(msg)

    def check_params(self, name: str, params: JsonObject, *, cursor: str | None) -> None:
        rules = _param_rules(self.requests[name])
        for key, value in params.items():
            if key == CURSOR_PARAM and isinstance(value, str):
                continue
            rule = rules.get(key)
            if (
                rule is None
                or not isinstance(value, str)
                or not param_allowed(rule.type, rule.pattern, rule.max_length, value)
            ):
                raise NotebookRefused("input_refused")

    def fetch(self, name: str, params: JsonObject) -> Fetched:
        declaration = self.requests[name]
        if declaration.get("effect") != "read":
            raise NotebookRefused("write_in_read_mode")
        self.check_params(name, params, cursor=None)
        self.calls.append(Call(name, dict(params)))
        paging = declaration.get("paging")
        if isinstance(paging, dict) and paging.get("strategy") == STATEMENT_CHUNKS:
            return self._statement(name)
        items_field, next_field, truncated_at = _envelope(declaration)
        mapping = declaration.get("record")
        sealed: list[SealedItem] = []
        truncated = False
        following = False
        for _ in range(MAX_PAGES):
            body = self.next_body(name, following=following)
            if isinstance(body, _Failure):
                _raise_broker(body.code)
                break
            elements: list[Json]
            if items_field is None:
                elements = [body] if isinstance(body, dict) else []
            else:
                found = body.get(items_field) if isinstance(body, dict) else None
                if not isinstance(found, list) or not all(isinstance(e, dict) for e in found):
                    raise Refused("envelope_invalid")
                elements = found
            for element in elements:
                record = map_record(mapping, element) if isinstance(mapping, dict) else None
                sealed.append(sealed_item(element, request=name, record=record, source=self.source))
            if truncated_at is not None and _pointer(body, truncated_at) is True:
                truncated = True
            link = body.get(next_field) if isinstance(body, dict) and next_field else None
            if not isinstance(link, str) or not link:
                break
            following = True
        else:
            raise Refused("too_many_pages")
        return Fetched(tuple(sealed), truncated)

    def _statement(self, name: str) -> Fetched:
        """A SQL statement's answer (``paging.strategy: statement_chunks``, LY-032), as the
        broker reads it: the first page's ``manifest.schema.columns`` name the values of
        each row of its ``result.data_array`` and of every next chunk's ``data_array``
        (followed while a chunk has ``next_chunk_internal_link``); ``manifest.truncated``
        is the cut. A row of another length, or a page of another shape, is
        ``envelope_invalid``."""
        body = self.next_body(name, following=False)
        if isinstance(body, _Failure):
            _raise_broker(body.code)
        manifest = body.get("manifest") if isinstance(body, dict) else None
        schema = manifest.get("schema") if isinstance(manifest, dict) else None
        raw = schema.get("columns") if isinstance(schema, dict) else None
        columns = (
            [c.get("name") for c in raw if isinstance(c, dict)] if isinstance(raw, list) else []
        )
        names = [c for c in columns if isinstance(c, str)]
        if not isinstance(body, dict) or not isinstance(manifest, dict) or not names:
            raise Refused("envelope_invalid")
        if len(names) != len(columns) or len(set(names)) != len(names):
            raise Refused("envelope_invalid")
        truncated = manifest.get("truncated") is True
        chunk: Json | _Failure = body.get("result", {"data_array": []})
        sealed: list[SealedItem] = []
        for _ in range(MAX_PAGES):
            if isinstance(chunk, _Failure):
                _raise_broker(chunk.code)
            if not isinstance(chunk, dict):
                raise Refused("envelope_invalid")
            rows = chunk.get("data_array") or []
            if not isinstance(rows, list):
                raise Refused("envelope_invalid")
            for row in rows:
                if not isinstance(row, list) or len(row) != len(names):
                    raise Refused("envelope_invalid")
                element: Json = dict(zip(names, row, strict=True))
                sealed.append(sealed_item(element, request=name, source=self.source))
            if not chunk.get("next_chunk_internal_link"):
                break
            chunk = self.next_body(name, following=True)
        else:
            raise Refused("too_many_pages")
        return Fetched(tuple(sealed), truncated)


class _MemoryBackend(NotebookCalls):
    def __init__(
        self,
        batch: list[JsonObject],
        parameters: JsonObject,
        lookups: Lookups,
        *,
        declared: Declared | None = None,
        inputs: Mapping[str, Sequence[Mapping[str, object] | SealedItem]] | None = None,
        answers: Answers | None = None,
        gold: Mapping[str, Sequence[Mapping[str, object]]] | None = None,
    ) -> None:
        if declared is not None and declared.kind is Kind.GOLD:
            declared = dataclasses.replace(
                declared, features=declared.features | {Op.GOLD_RECORDS.value}
            )
        super().__init__(declared)
        self._gold = {
            k: [as_object(r, "a Gold record") for r in v] for k, v in (gold or {}).items()
        }
        self._batch = batch
        self._parameters = parameters
        self._lookups = lookups
        self._inputs = dict(inputs or {})
        self.answers = answers
        self.result = FlowResult()
        self.sealed: list[SealedItem] = []
        self.answered: tuple[list[Json], list[str], bool] | None = None

    def parameters(self) -> JsonObject:
        return dict(self._parameters)

    def batch(self) -> list[JsonObject]:
        copied: Json = json.loads(json.dumps(self._batch))
        return [i for i in copied if isinstance(i, dict)] if isinstance(copied, list) else []

    def emit(self, kind: RecordKind, record: JsonObject, item: str | None) -> None:
        self.spend(Op.EMIT)
        if len(json.dumps(record).encode()) > MAX_RECORD_BYTES:
            msg = "the record is too large"
            raise FlowError(msg)
        if kind in DECISION_RECORDS:
            item = self._decision(kind, record)
        self.result.emitted.append(Emitted(kind, record, item))

    def _decision(self, kind: RecordKind, record: JsonObject) -> str:
        """Validate like KNOTS: the contract, strictly, and the item's own subject."""
        try:
            validated = validate_record(kind, record)
        except RecordError as error:
            raise FlowError(str(error)) from None
        items = {str(i.get("subject")): str(i.get("id")) for i in self._batch}
        if validated.subject not in items:
            msg = f"{kind.value} record rejected: subject (not a subject of the batch)"
            raise FlowError(msg)
        item = items[validated.subject]
        if kind is not RecordKind.DETECTION and any(
            e.item == item and e.kind is kind for e in self.result.emitted
        ):
            msg = f"{kind.value} record rejected: subject (a second record for one item)"
            raise FlowError(msg)
        return item

    def skip(self, item: str, reason: str | None, fields: Sequence[str]) -> None:
        self.spend(Op.SKIP)
        self.result.skipped.append(Skipped(item, reason, tuple(fields)))

    def lookup(self, what: Lookup, args: JsonObject) -> Json:
        self.spend(Op.LOOKUP)
        fakes = self._lookups
        if what is Lookup.HOSTS:
            ids = args.get("deviceIds")
            wanted = [i for i in ids if isinstance(i, str)] if isinstance(ids, list) else []
            return [dict(fakes.hosts[d]) for d in wanted if d in fakes.hosts]
        if what is Lookup.RULEBASE:
            return [dict(r) for r in fakes.rulebase.get(str(args.get("firewallId")), [])]
        if what is Lookup.ENTITLEMENTS:
            return [dict(e) for e in fakes.entitlements.get(str(args.get("userId")), [])]
        key = str(args.get("serviceId") or args.get("entityId") or "")
        if what is Lookup.SERVICE:
            return fakes.services.get(key)
        if what is Lookup.ENTITY:
            return fakes.entities.get(key)
        edges: list[Json] = [dict(e) for e in fakes.edges.get(key, [])]
        return edges

    def _send_fetch(self, name: str, params: JsonObject) -> Fetched:
        if self.answers is None:
            raise NotebookRefused("not_in_this_kind")
        fetched = self.answers.fetch(name, params)
        self.sealed.extend(fetched)
        return fetched

    def _send_advance(self, to: str) -> None:
        """Refused beyond the newest cursor value the tick sealed (ND5, ``cursor_ahead``)."""
        proposed = _moment(to)
        times = [
            _moment(str(item.record["occurredAt"]))
            for item in self.sealed
            if item.record is not None and isinstance(item.record.get("occurredAt"), str)
        ]
        since = self.state.tick.since if self.state is not None else None
        newest = max(times) if times else (_moment(since) if since else None)
        if newest is None or proposed > newest:
            raise NotebookRefused("cursor_ahead")

    def _send_answer(self, records: list[Json], refs: list[str], truncated: bool) -> None:
        self.answered = (records, refs, truncated)

    def _send_read(self, dataset: str, source: str | None) -> tuple[FrozenMap, ...]:
        given = self._inputs.get(f"{dataset}@{source}") if source else None
        if given is None:
            given = self._inputs.get(dataset, ())
        found: list[FrozenMap] = []
        for entry in given:
            if isinstance(entry, SealedItem):
                found.append(entry)
            elif dataset.startswith("bronze."):
                data = as_object(entry, "an input item")
                found.append(sealed_item(data, source=dataset.removeprefix("bronze.")))
            else:
                frozen = freeze(as_object(entry, "an input record"))
                if isinstance(frozen, FrozenMap):
                    found.append(frozen)
        return tuple(found)

    def _note_oversize(self, dataset: str, item: str | None, size: int) -> None:
        self.result.refused.append(
            RefusedRecord(dataset, ("(record)", f"bytes={size}"), item, reason=OVERSIZE)
        )

    def _send_emit_record(self, dataset: str, record: JsonObject, item: str | None) -> bool:
        from knots.datasets import validate_dataset_record

        try:
            validate_dataset_record(dataset, record)
        except RecordError as error:
            self.result.refused.append(RefusedRecord(dataset, error.fields, item))
            if item is not None:
                self.result.skipped.append(Skipped(item, CONTRACT_REJECTED, error.fields))
            return False
        self.result.written.append(Written(dataset, record, item))
        return True

    def _send_gold_records(self, dataset: str, keys: list[Json]) -> tuple[FrozenMap | None, ...]:
        stored = self._gold.get(dataset, [])
        found: list[FrozenMap | None] = []
        for key in keys:
            match = next(
                (
                    r
                    for r in stored
                    if isinstance(key, dict) and all(r.get(k) == v for k, v in key.items())
                ),
                None,
            )
            frozen = freeze(match) if match is not None else None
            found.append(frozen if isinstance(frozen, FrozenMap) else None)
        return tuple(found)


def _moment(text: str) -> datetime:
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        msg = "the cursor is not an ISO 8601 time"
        raise TypeError(msg) from None
    if moment.tzinfo is None:
        msg = "the cursor has no time zone"
        raise TypeError(msg)
    return moment


def _script_dir() -> Path:
    configured = os.environ.get(SCRIPT_DIR_ENV)
    if configured:
        return Path(configured)
    return Path(tempfile.gettempdir()) / "knots-flow-scripts"


def _default_tick(meta: KnotsMeta | None) -> Tick:
    if meta is not None and meta.kind is Kind.GOLD:
        return Tick(number=1, operation=TickOperation.SCHEDULE.value)
    return Tick(number=1, operation=TickOperation.EVENTS.value)


class Flow:
    """A notebook ready to run in a test: a flow of ADR 0011, or a notebook of any kind
    of ADR 0021 (its lint with the file name's ``stem``)."""

    def __init__(
        self, notebook: Notebook, *, stem: str | None = None, path: Path | None = None
    ) -> None:
        problems = notebook.lint(stem)
        if problems:
            raise NotebookError("; ".join(problems))
        self.notebook = notebook
        self.path = path
        self.meta: KnotsMeta | None = notebook.knots_meta() if notebook.is_knots_notebook else None
        script = notebook.script()
        directory = _script_dir()
        directory.mkdir(parents=True, exist_ok=True)
        self.script_path = directory / notebook.script_name()
        if not self.script_path.exists():
            self.script_path.write_text(script.text, encoding="utf-8")
        self._cells: list[tuple[int, CodeType]] = notebook.code_objects(str(self.script_path))

    @classmethod
    def load(cls, path: Path | str) -> Self:
        """The notebook at ``path``, linted with its file name (a replay takes its
        fixtures from ``fixtures/<source>/`` next to it)."""
        found = Path(path)
        return cls(Notebook.parse(found.read_bytes()), stem=found.stem, path=found)

    @property
    def declared(self) -> Declared:
        return self.meta.declared() if self.meta is not None else Declared()

    def run(
        self,
        batch: Sequence[Mapping[str, object]] = (),
        *,
        parameters: Mapping[str, object] | None = None,
        lookups: Lookups | None = None,
        inputs: Mapping[str, Sequence[Mapping[str, object] | SealedItem]] | None = None,
        tick: Tick | None = None,
        gold: Mapping[str, Sequence[Mapping[str, object]]] | None = None,
    ) -> FlowResult:
        """Run every code cell once on ``batch`` (and ``inputs``, by dataset, for
        ``knots.read``; a key ``<dataset>@<source>`` serves a narrowed input; ``gold``, by
        output dataset, the stored Gold records ``knots.gold_records`` finds by key). A
        notebook of a kernel kind runs as one ``tick``. Exceptions of the notebook
        propagate."""
        backend = self._backend(batch, parameters, lookups, inputs=inputs, gold=gold)
        self._run(backend, tick)
        return backend.result

    def _backend(
        self,
        batch: Sequence[Mapping[str, object]],
        parameters: Mapping[str, object] | None,
        lookups: Lookups | None,
        *,
        inputs: Mapping[str, Sequence[Mapping[str, object] | SealedItem]] | None = None,
        answers: Answers | None = None,
        gold: Mapping[str, Sequence[Mapping[str, object]]] | None = None,
    ) -> _MemoryBackend:
        checked = self.notebook.check_parameters(as_object(parameters or {}, "the parameters"))
        items = [as_object(item, "a batch item") for item in batch]
        return _MemoryBackend(
            items,
            checked,
            lookups or Lookups(),
            declared=self.declared,
            inputs=inputs,
            answers=answers,
            gold=gold,
        )

    def _run(self, backend: _MemoryBackend, tick: Tick | None) -> None:
        if self.meta is not None and (self.meta.kind in KERNEL_KINDS or tick is not None):
            backend.begin(tick or _default_tick(self.meta))
        parameters_cell = self.notebook.parameters_cell
        namespace: dict[str, object] = {"__name__": "__knots_flow__"}
        previous = _backend.install(backend)
        try:
            for index, code in self._cells:
                exec(code, namespace)  # noqa: S102 - the flow under test, synthetic data
                if parameters_cell is not None and index == parameters_cell.index:
                    namespace.update(backend.parameters())
        finally:
            _backend.install(previous)


def _fixtures(path: Path | None, source: str | None, given: Path | None) -> Path | None:
    if given is not None:
        return given
    if path is None or source is None:
        return None
    return capability_folder(path) / FIXTURES_DIR / source


MANIFEST_FILE: Final = "capability.yaml"


def capability_folder(notebook: Path) -> Path:
    """The folder whose ``fixtures/`` a notebook's replay reads: the notebook's own folder
    (a test's flat copy, ``tests/`` next to the notebook), or, for a notebook in its kind's
    folder of a capability (FT-012: ``<capability>/bronze/bronze-x.ipynb``), the folder
    above it that holds ``capability.yaml``."""
    own = notebook.parent
    if not (own / MANIFEST_FILE).is_file() and (own.parent / MANIFEST_FILE).is_file():
        return own.parent
    return own


@dataclass(frozen=True)
class TickResult:
    """What one intake tick did: the requests it sent, every item they sealed, the cursor
    it proposed, and the records of ADR 0011 it emitted (none for a Bronze notebook)."""

    calls: list[Call]
    items: list[SealedItem]
    advanced: str | None
    result: FlowResult


@dataclass(frozen=True)
class RequestResult:
    """What one query did: its answer (records, the cited item ids, ``truncated``), the
    requests it sent and the items they sealed."""

    records: list[JsonObject]
    refs: list[str]
    truncated: bool
    calls: list[Call]
    items: list[SealedItem]


class _Replay(Flow):
    kind: Kind

    def __init__(
        self,
        notebook: Notebook,
        *,
        stem: str | None = None,
        path: Path | None = None,
        fixtures: Path | None = None,
    ) -> None:
        super().__init__(notebook, stem=stem, path=path)
        if self.meta is None or self.meta.kind is not self.kind:
            msg = f"not a {self.kind.value} notebook"
            raise NotebookError(msg)
        self.source = self.meta.source or ""
        self.fixtures = _fixtures(path, self.meta.source, fixtures)
        self._answers = Answers(self.source, self.meta.requests, self.fixtures)

    def answer(self, name: str, body: Json) -> Self:
        """The next page of ``name``: a product response body."""
        self._answers.answer(name, body)
        return self

    def fail(self, name: str, code: str) -> Self:
        """The next call of ``name`` fails with a broker code (``timeout``, ...)."""
        self._answers.fail(name, code)
        return self

    def _backend_for(self, parameters: Mapping[str, object] | None, tick: Tick) -> _MemoryBackend:
        self._answers.calls = []
        backend = self._backend((), parameters, None, answers=self._answers)
        self._run(backend, tick)
        return backend


class BronzeReplay(_Replay):
    """An intake notebook (``bronze-<source>.ipynb``), one tick at a time."""

    kind = Kind.BRONZE_INTAKE

    def tick(
        self,
        *,
        operation: str = TickOperation.EVENTS.value,
        since: str | None = None,
        parameters: Mapping[str, object] | None = None,
        number: int = 1,
    ) -> TickResult:
        """Run one tick (``events`` with the caller's ``since``, or ``inventory``)."""
        found = TickOperation(operation)
        if found not in (TickOperation.EVENTS, TickOperation.INVENTORY):
            msg = "an intake tick is events or inventory"
            raise ValueError(msg)
        tick = Tick(number=number, operation=found.value, since=since)
        backend = self._backend_for(parameters, tick)
        state = backend.state
        return TickResult(
            calls=list(self._answers.calls),
            items=list(backend.sealed),
            advanced=state.advanced if state is not None else None,
            result=backend.result,
        )


class RequestsReplay(_Replay):
    """A requests notebook (``bronze-<source>-requests.ipynb``), one query at a time."""

    kind = Kind.BRONZE_REQUESTS

    def call(
        self,
        kind: str,
        params: Mapping[str, object] | None = None,
        *,
        parameters: Mapping[str, object] | None = None,
        number: int = 1,
    ) -> RequestResult:
        """Ask the query ``kind`` (one of ``metadata.knots.queryKinds``) with ``params``.
        A notebook that does not answer fails with ``answer_missing``, as in KNOTS."""
        if self.meta is None or kind not in self.meta.query_kinds:
            msg = "not a query kind of this notebook"
            raise ValueError(msg)
        frozen = freeze(as_object(params or {}, "the params"))
        query = Query(kind, frozen if isinstance(frozen, FrozenMap) else FrozenMap())
        tick = Tick(number=number, operation=TickOperation.QUERY.value, query=query)
        backend = self._backend_for(parameters, tick)
        if backend.answered is None:
            raise NotebookRefused("answer_missing")
        records, refs, truncated = backend.answered
        return RequestResult(
            records=[r for r in records if isinstance(r, dict)],
            refs=list(refs),
            truncated=truncated,
            calls=list(self._answers.calls),
            items=list(backend.sealed),
        )


def act_manifest(
    meta: KnotsMeta, *, writes_per_target: int = 1, timeout_seconds: float = 30.0
) -> Manifest:
    """The replay broker's manifest of an Act notebook: its declared requests as ``uses``."""
    uses: dict[str, RequestInfo] = {}
    for name, declaration in meta.requests.items():
        items, link, _ = _envelope(declaration)
        uses[name] = RequestInfo(
            effect="write" if declaration.get("effect") == "write" else "read",
            params=_param_rules(declaration),
            items=items,
            next=link,
        )
    return Manifest(
        action_id=meta.action or "",
        uses=uses,
        writes_per_target=writes_per_target,
        timeout_seconds=timeout_seconds,
    )


class ActReplay(ReplayBroker):
    """An Act notebook (``act-<source>-<action>.ipynb``) through the replay broker of
    action scripts (CN-023): the same guardrails (``ReplayRefused`` where a live run is
    stopped), the same import allowlist plus ``from knots.act import action``, and
    ``action()`` as the run's context. Answers come from the test (``answer``, ``fail``), else from
    ``fixtures/<source>/<request>.json``."""

    def __init__(
        self,
        notebook: Notebook,
        *,
        stem: str | None = None,
        path: Path | None = None,
        fixtures: Path | None = None,
        writes_per_target: int = 1,
        timeout_seconds: float = 30.0,
        max_requests: int = 100,
    ) -> None:
        self.flow = Flow(notebook, stem=stem, path=path)
        meta = self.flow.meta
        if meta is None or meta.kind is not Kind.ACT:
            msg = "not an act notebook"
            raise NotebookError(msg)
        super().__init__(
            script=self.flow.script_path,
            manifest=act_manifest(
                meta, writes_per_target=writes_per_target, timeout_seconds=timeout_seconds
            ),
            max_requests=max_requests,
        )
        self.fixtures = _fixtures(path, meta.source, fixtures)

    @classmethod
    def load(cls, path: Path | str, *, fixtures: Path | None = None) -> "ActReplay":
        found = Path(path)
        return cls(
            Notebook.parse(found.read_bytes()), stem=found.stem, path=found, fixtures=fixtures
        )

    def __repr__(self) -> str:
        return f"ActReplay(calls={len(self.calls)})"

    def import_guard(self) -> ImportGuard:
        return NotebookImportGuard()

    def load_run(self, guard: ImportGuard) -> RunFunction:
        cells = self.flow._cells

        def call(ctx: ActionContext) -> object:
            namespace: dict[str, object] = {
                "__name__": "__knots_act__",
                "__builtins__": script_builtins(guard),
            }
            previous = _backend.install(ActionBackend(ctx))
            try:
                for _, code in cells:
                    exec(code, namespace)  # noqa: S102 - the notebook under test
            finally:
                _backend.install(previous)
            return None

        return call

    def next_answer(self, name: str) -> Json | Failure:
        if self.has_answer(name) or self.fixtures is None or not name.isidentifier():
            return super().next_answer(name)
        path = self.fixtures / f"{name}.json"
        if not path.is_file():
            return super().next_answer(name)
        data: Json = json.loads(path.read_text(encoding="utf-8"))
        return data
