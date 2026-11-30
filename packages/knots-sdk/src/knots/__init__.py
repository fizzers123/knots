"""The KNOTS flow SDK: the only way a flow notebook reads its input and emits records.

```python
import knots

for item in knots.batch():
    knots.emit_signal({...}, item=item["id"])
```

- **Input:** :func:`batch` (the items of this run) and :func:`parameters` (the validated
  values the worker passes for the cell tagged ``parameters``).
- **Output:** :func:`emit_signal`, :func:`emit_entity`, :func:`emit_context_section`,
  and :func:`skip` for an item that is not a signal (no reason) or cannot become one
  (a reason code and the names of the offending fields, never their values).
- **Decision records** (decision flows, SIMPLE S2): :func:`emit_score`,
  :func:`emit_assessment`, :func:`emit_verdict`, :func:`emit_detection`. Each batch item
  of a decision flow is ``{"id", "kind": "decision", "point", "subject", "context",
  "requestedAt"}``; a record names the item's ``subject``. Findings and factors carry
  catalog keys (``kind``, ``messageKey``, ``name``) and typed ``fields``, never free
  text.
- **Lookups (read only):** :func:`lookup_hosts`, :func:`lookup_service`,
  :func:`lookup_entity`, :func:`neighbours`, :func:`lookup_rulebase`,
  :func:`lookup_entitlements`.

Nothing else: no work item writes, no actions, no connector calls. The worker validates
every emitted record against the contract before it reaches a store; a broken record is
rejected and counted, never stored. The kernel runs without network, without secrets and
with a memory and time limit (ADR 0011).

**Notebooks (ADR 0021, NB-010)**, by kind (``metadata.knots.kind``):

- **Bronze intake** (``bronze-<source>.ipynb``), once per tick in its long-lived kernel:
  :func:`tick`, :func:`cursor`, :func:`fetch` (a declared request, named by a string
  literal; the items come back sealed and read only) and :func:`advance` (a proposal: the
  intake commits the cursor);
- **Bronze requests** (``bronze-<source>-requests.ipynb``), once per query:
  :func:`request` (the query kind and params), :func:`fetch`, and :func:`answer` once,
  citing the sealed items the answer was made from;
- **Silver and Gold**: :func:`read` (a declared input) and :func:`emit` (a declared
  output), besides the calls above for the records of ADR 0011;
- **Act** (``act-<source>-<action>.ipynb``): ``knots.act.action()`` is the run's
  ``knots.connector.ActionContext`` (CN-023); it is not a call of this module.

A guardrail refusal raises :class:`NotebookRefused` with a code (``request_undeclared``,
``cursor_ahead``, ``budget_exhausted``, ...), never a value, and fails the tick even if
the notebook catches it.
"""

from collections.abc import Mapping, Sequence

from knots._backend import (
    Fetched,
    FlowError,
    Json,
    JsonObject,
    NotebookRefused,
    ParamValue,
    as_object,
    current,
)
from knots.items import FrozenList, FrozenMap, Query, SealedItem, Tick, thaw
from knots.protocol import Lookup, RecordKind

__all__ = [
    "Fetched",
    "FlowError",
    "FrozenList",
    "FrozenMap",
    "Json",
    "JsonObject",
    "NotebookRefused",
    "Query",
    "SealedItem",
    "Tick",
    "advance",
    "answer",
    "batch",
    "cursor",
    "emit",
    "emit_assessment",
    "emit_context_section",
    "emit_detection",
    "emit_entity",
    "emit_score",
    "emit_signal",
    "emit_verdict",
    "fetch",
    "flush",
    "gold_record",
    "gold_records",
    "lookup_entitlements",
    "lookup_entity",
    "lookup_hosts",
    "lookup_rulebase",
    "lookup_service",
    "neighbours",
    "parameters",
    "read",
    "request",
    "skip",
    "thaw",
    "tick",
]


def parameters() -> JsonObject:
    """The parameter values of this run (already checked against the ``parameters``
    cell: only names it assigns, each with the JSON type of its default)."""
    return current().parameters()


def batch() -> list[JsonObject]:
    """The input of this run, a list of JSON objects. For a source flow each item is a
    connector event: ``id``, ``kind``, ``occurredAt``, ``entityIds`` and ``payload``."""
    return current().batch()


def emit_signal(record: Mapping[str, object], *, item: str) -> None:
    """One signal record (``SignalRecord``: ``externalId``, ``kind``, ``severity``,
    ``title``, ``observedAt``, ``entityRefs``, ``classification``, ``category``,
    ``techniques``) for the batch item ``item``."""
    current().emit(RecordKind.SIGNAL, as_object(record, "the signal"), item)


def emit_entity(entity: Mapping[str, object], *, item: str | None = None) -> None:
    """One entity (``Entity``: ``id``, ``kind``, ``displayName``, ``attributes``,
    ``sources``)."""
    current().emit(RecordKind.ENTITY, as_object(entity, "the entity"), item)


def emit_context_section(section: Mapping[str, object], *, item: str | None = None) -> None:
    """One context section (``ContextSection``: ``kind``, ``status``, ``source``,
    ``fetchedAt``, ``message``, ``data``) for the work item of ``item``."""
    current().emit(RecordKind.CONTEXT_SECTION, as_object(section, "the section"), item)


def emit_score(
    subject: str,
    score: int,
    factors: Sequence[Mapping[str, object]],
    *,
    verdict: str | None = None,
) -> None:
    """A score record (``ScoreRecord``) for the batch item about ``subject``: ``score``
    from 0 to 100 and its ``factors`` (``name``, ``weight``, ``value``, ``points``,
    optional ``messageKey``, ``fields`` and ``needToKnow``). The factors' points add up
    to the score; each adds at most its weight."""
    record: dict[str, object] = {"subject": subject, "score": score, "factors": list(factors)}
    if verdict is not None:
        record["verdict"] = verdict
    current().emit(RecordKind.SCORE, as_object(record, "the score"), None)


def emit_assessment(
    subject: str,
    verdict: str,
    risk_class: str,
    findings: Sequence[Mapping[str, object]] = (),
) -> None:
    """An assessment record (``AssessmentRecord``) for the batch item about ``subject``:
    a verdict, a risk class (``low`` to ``critical``) and findings (``kind``,
    ``severity``, ``messageKey``, ``fields``)."""
    record: dict[str, object] = {
        "subject": subject,
        "verdict": verdict,
        "riskClass": risk_class,
        "findings": list(findings),
    }
    current().emit(RecordKind.ASSESSMENT, as_object(record, "the assessment"), None)


def emit_verdict(subject: str, verdict: str, findings: Sequence[Mapping[str, object]] = ()) -> None:
    """A verdict record (``VerdictRecord``) for the batch item about ``subject``."""
    record: dict[str, object] = {"subject": subject, "verdict": verdict, "findings": list(findings)}
    current().emit(RecordKind.VERDICT, as_object(record, "the verdict"), None)


def emit_detection(rule_id: str, record: Mapping[str, object], *, subject: str) -> None:
    """One detection (``DetectionRecord``): rule ``rule_id`` fired on the batch item
    about ``subject``. ``record`` is signal-like: ``severity``, ``title`` (plain text),
    ``entityRefs``, ``techniques``. A rule fires at most once per item."""
    full: dict[str, object] = {**dict(record), "ruleId": rule_id, "subject": subject}
    current().emit(RecordKind.DETECTION, as_object(full, "the detection"), None)


def skip(item: str, reason: str | None = None, fields: Sequence[str] = ()) -> None:
    """Report that ``item`` yields no record: without ``reason`` it is not a signal
    (ignored, counted); with one it is rejected (counted under that reason code)."""
    current().skip(item, reason, [str(f) for f in fields])


def lookup_hosts(device_ids: Sequence[str]) -> list[JsonObject]:
    """The synced inventory's view of hosts: for each known ``device:<name>`` its
    ``hostId``, ``serviceId``, ``serviceName``, ``environment`` and ``criticality``."""
    found = current().lookup(Lookup.HOSTS, {"deviceIds": [str(d) for d in device_ids]})
    return [h for h in found if isinstance(h, dict)] if isinstance(found, list) else []


def lookup_service(service_id: str) -> JsonObject | None:
    """One service of the inventory (``id``, ``name``, ``criticality``), or ``None``."""
    found = current().lookup(Lookup.SERVICE, {"serviceId": service_id})
    return found if isinstance(found, dict) else None


def lookup_entity(entity_id: str) -> JsonObject | None:
    """One entity of the graph (``id``, ``kind``, ``displayName``, ``sources``), or ``None``."""
    found = current().lookup(Lookup.ENTITY, {"entityId": entity_id})
    return found if isinstance(found, dict) else None


def neighbours(entity_id: str) -> list[JsonObject]:
    """The edges of an entity: ``from``, ``to`` and ``kind``."""
    found = current().lookup(Lookup.NEIGHBOURS, {"entityId": entity_id})
    return [e for e in found if isinstance(e, dict)] if isinstance(found, list) else []


def lookup_rulebase(firewall_id: str) -> list[JsonObject]:
    """The rules of one firewall (``device:<name>``, named by the batch): for each its
    ``id``, ``displayName``, normalised ``policy`` and provenance (``requestTicketId``,
    ``businessOwnerId``, ``nextReviewAt``). At most 500 rules."""
    found = current().lookup(Lookup.RULEBASE, {"firewallId": firewall_id})
    return [r for r in found if isinstance(r, dict)] if isinstance(found, list) else []


def lookup_entitlements(user_id: str) -> list[JsonObject]:
    """The groups and applications a user (``user:<id>``, named by the batch) is a member
    of: ``id``, ``kind`` and ``displayName`` each. At most 200."""
    found = current().lookup(Lookup.ENTITLEMENTS, {"userId": user_id})
    return [e for e in found if isinstance(e, dict)] if isinstance(found, list) else []


def tick() -> Tick:
    """The tick this run of the notebook serves (ND5): ``operation`` (``events``,
    ``inventory``, ``query`` or ``schedule``), ``since`` and ``number``."""
    return current().tick()


def cursor() -> str | None:
    """The caller's ``since`` for this tick (ISO 8601), or ``None`` on the first read. The
    cursor is KNOTS', never kernel memory: a restarted kernel gets the same value."""
    return current().tick().since


def fetch(name: str, /, **params: ParamValue) -> Fetched:
    """Send the declared request ``name`` (a string literal: the lint refuses anything
    else) with ``params``; ``None`` leaves a param unset. The broker attaches the
    credential, checks the egress, follows the declared paging and seals every item into
    Bronze before it answers. The items are read only (:class:`SealedItem`), with their
    ``id`` and ``sha256``. A product failure raises ``knots.connector.Unavailable`` or
    ``knots.connector.Refused`` with the broker's code."""
    return current().fetch(name, params)


def advance(to: str) -> None:
    """Propose ``to`` as the next cursor (an intake ``events`` tick). The intake commits it
    with the batch and refuses one beyond the newest value the tick sealed
    (``cursor_ahead``)."""
    current().advance(to)


def request() -> Query:
    """The query this requests tick answers: its ``kind`` and read-only ``params``."""
    found = current().tick().query
    if found is None:
        raise NotebookRefused("not_in_this_kind")
    return found


def answer(
    records: Sequence[Mapping[str, object]],
    refs: Sequence[str | SealedItem],
    truncated: bool = False,
) -> None:
    """Answer this tick's query, once: the result records (validated against the query
    kind's result model by KNOTS, CG8), the ids of the sealed items they were made from
    (at most 64; an id not fetched in this tick is ``answer_ref_unknown``) and whether the
    answer is cut."""
    ids = [ref.id if isinstance(ref, SealedItem) else ref for ref in refs]
    current().answer(records, ids, truncated=truncated)


def read(dataset: str, *, source: str | None = None) -> tuple[FrozenMap, ...]:
    """The records of a declared input (``silver.<dataset>``, ``gold.<capability>.<name>``,
    or ``bronze.<source>`` for a Silver notebook, as sealed items), read only. ``source``
    narrows a Silver input to the source the metadata names."""
    return current().read(dataset, source)


def emit(
    dataset: str, record: Mapping[str, object], *, item: str | SealedItem | None = None
) -> bool:
    """One record of a declared output dataset, from the item ``item`` (its lineage).
    KNOTS validates it strictly against the dataset's contract; ``False`` if it was
    rejected (and counted). A Gold tick on a host that batches (NB-035) sends its records
    together at the end of the tick: ``emit`` then returns ``True`` once the record is
    queued, and :func:`flush` says for each record whether KNOTS accepted it."""
    item_id = item.id if isinstance(item, SealedItem) else item
    return current().emit_record(dataset, as_object(record, "the record"), item_id)


def flush() -> tuple[bool, ...]:
    """Send the records still queued in this tick; for each record emitted since the last
    flush, in order, whether KNOTS accepted it (a refused one is counted, never stored)."""
    return current().flush()


def gold_records(
    dataset: str, keys: Sequence[Mapping[str, object]]
) -> tuple[FrozenMap | None, ...]:
    """The capability's own stored Gold records of the declared output ``dataset``, by key
    (the dataset's key fields with their JSON names, at most 500 keys), read only: ``None``
    where there is none. What this tick emitted is not among them until KNOTS committed
    the tick. For a Gold that reads ``changes`` and needs the record it made before."""
    return current().gold_records(dataset, keys)


def gold_record(dataset: str, key: Mapping[str, object]) -> FrozenMap | None:
    """One stored Gold record of ``dataset`` by key (:func:`gold_records`)."""
    found = gold_records(dataset, [key])
    return found[0] if found else None
