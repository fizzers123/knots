"""The products' own shapes and the native switch (CN-031, ADR 0018 section 4, K16).

The mock world serves every product in an **annotated** shape: the product's record plus
one ``@knots.event`` or ``@knots.entity`` annotation with what KNOTS needs (LV-010). A real
product carries no annotation. Two products are also served as a real one is called, so a
definition can be written against the real API (``defender-xdr`` version 2 and
``endpoint.isolate`` version 2 of ``scripts/demo_connectors/``):

**Microsoft Defender XDR alerts** (Graph ``security/alerts_v2``). A request with an OData
option (``$filter``, ``$orderby``, ``$top``, ``$skiptoken``) gets Graph's own alerts:

- ``$filter`` is required and is exactly ``createdDateTime ge <time>`` (the mock world
  generates its alerts by the hour, so a list without a lower bound is refused);
  ``$orderby`` is ``createdDateTime asc`` or absent; ``$top`` at most the page size;
- each record is the product's own object without the annotation, with its ``id`` and its
  ``createdDateTime``. A record the mock produced without a usable ``id`` (an injected
  test alert, a broken record of the bank's rhythm) gets the event's id, and one without a
  time its publication time, because Graph never lists an alert without either;
- each alert id once: a record published again (the sources' resends, at most 15 minutes
  later, with the same record) is the same Graph alert and is not listed twice;
- next links keep the four options; ``$skiptoken`` holds the position and the upper time
  bound of the first page, so the pages of one listing never shift.

**The native switch** (``World.native``). In a tenant where ``defender-xdr`` is native,
the annotated shape lists the very same alerts: the Graph record, and an annotation that
only repeats it (the alert id, kind ``alert``, ``createdDateTime``, no entity ids, which
a real Defender XDR does not name). So version 1 (annotated) and version 2 (Graph) of the
definition read the same events, and the read shadow of version 2 can compare them by id.
A tenant that is not native answers the annotated shape exactly as before.

**Microsoft Defender for Endpoint machines** (no switch; every tenant):

- ``GET /mde/api/machines`` with ``$filter=computerDnsName eq '<name>'`` (and ``$top``):
  the machines of that name, Defender's machine records without the annotation. The name
  matches the machine's DNS name or its host name (its first label), without regard to
  case. A machine onboarded again after a reimage keeps its old record next to the new
  one: an event of kind ``machine_onboarded`` of the product (``POST /_world/{tenant}/
  inject``, its payload the machine record with a 40 hex digit ``id`` and the
  ``computerDnsName``) adds such a record, which no action reaches;
- ``POST /mde/api/machines/{id}/isolate`` with ``{"Comment", "IsolationType"}``: the
  machine of that id is isolated through the same mock as ``POST /mde/api/actions/
  endpoint.isolate`` (one machine action, the same state, the same digest), answered with
  the machine action (201). The product has no idempotency key: a machine isolated
  already is answered with its isolation, nothing changes. An unknown id is 404.

Nothing here logs: the app's guard logs the product, the method and the status only.
"""

import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

from vibesoar_connector_sdk import ConnectorEvent, InventoryItem
from vibesoar_connector_sdk.kinds.endpoint import IsolateParams
from vibesoar_connectors_mock import MockConnector
from vibesoar_connectors_mock.defender_endpoint import DefenderEndpointMock
from vibesoar_connectors_mock.remote.wire import (
    ENTITY_ANNOTATION,
    EVENT_ANNOTATION,
    MDE_MACHINE_ID_PATTERN,
    EventMeta,
    MdeIsolateRequest,
)
from vibesoar_contracts.base import JsonValue

ALERT_KIND: Final = "alert"
RESEND_WINDOW: Final = timedelta(minutes=15)
"""The sources publish a record again at most 900 s later (``SignalSourceMock``)."""
ONBOARDED_KIND: Final = "machine_onboarded"
"""An event of Defender for Endpoint that adds a machine record (a reimaged host)."""
ALERTS_FILTER: Final = re.compile(r"^createdDateTime ge (\S{10,40})$")
ALERTS_ORDER: Final = "createdDateTime asc"
MACHINES_FILTER: Final = re.compile(r"^computerDnsName eq '((?:[^']|''){1,255})'$")
SKIPTOKEN: Final = re.compile(r"^([0-9]{1,7})\.([0-9]{1,20})$")
GRAPH_ID: Final = re.compile(r"^[\x21-\x7e]{1,200}$")
MACHINE_ID: Final = re.compile(MDE_MACHINE_ID_PATTERN)
EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)


class GraphQueryError(ValueError):
    """A query option the mock world does not serve; the message names the option only."""


def graph_time(at: datetime) -> str:
    """Graph's timestamps: UTC with a ``Z``."""
    return at.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _aware(value: JsonValue) -> datetime | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None and parsed.utcoffset() is not None else None


@dataclass(frozen=True)
class GraphAlert:
    """One alert as Graph lists it: its id, its time and the record."""

    id: str
    at: datetime
    record: dict[str, JsonValue]

    def annotated(self) -> dict[str, JsonValue]:
        """The annotated shape in a native tenant: the record, and an annotation that only
        repeats it."""
        meta = EventMeta(id=self.id, kind=ALERT_KIND, occurred_at=self.at, entity_ids=[])
        return {**self.record, EVENT_ANNOTATION: meta.model_dump(mode="json")}


def graph_alert(event: ConnectorEvent) -> GraphAlert | None:
    """The Graph alert of one product event; ``None`` for an event that is no alert."""
    if event.kind != ALERT_KIND:
        return None
    record: dict[str, JsonValue] = dict(event.payload)
    found = record.get("id")
    alert_id = found if isinstance(found, str) and GRAPH_ID.fullmatch(found) else event.id
    record["id"] = alert_id
    at = _aware(record.get("createdDateTime"))
    if at is None:
        at = event.occurred_at
        record["createdDateTime"] = graph_time(at)
    return GraphAlert(alert_id, at, record)


def graph_alerts(events: Sequence[ConnectorEvent]) -> list[GraphAlert]:
    """Each alert id once, as first published; oldest first (then by id)."""
    seen: set[str] = set()
    found: list[GraphAlert] = []
    for event in sorted(events, key=lambda e: (e.occurred_at, e.id)):
        alert = graph_alert(event)
        if alert is None or alert.id in seen:
            continue
        seen.add(alert.id)
        found.append(alert)
    return sorted(found, key=lambda a: (a.at, a.id))


async def alerts_since(
    source: MockConnector, since: datetime, until: datetime | None = None
) -> list[GraphAlert]:
    """The alerts created at or after ``since`` (and at or before ``until``). Reads the
    product's events from ``RESEND_WINDOW`` earlier, so a record published again within
    the window is recognised as the alert it repeats."""
    events = await source.fetch_events(since - RESEND_WINDOW)
    return [a for a in graph_alerts(events) if a.at >= since and (until is None or a.at <= until)]


@dataclass(frozen=True)
class GraphListing:
    """A parsed alerts request: the lower bound, the page size, the position and bound."""

    since: datetime
    top: int
    skip: int
    until: datetime | None


def alerts_listing(
    filter_: str | None,
    orderby: str | None,
    top: int | None,
    skiptoken: str | None,
    *,
    page_cap: int,
) -> GraphListing:
    if filter_ is None:
        raise GraphQueryError("$filter: a createdDateTime lower bound is required")
    matched = ALERTS_FILTER.fullmatch(filter_)
    since = _aware(matched.group(1)) if matched else None
    if since is None:
        raise GraphQueryError("$filter: unsupported")
    if orderby is not None and orderby != ALERTS_ORDER:
        raise GraphQueryError("$orderby: unsupported")
    skip, until = _skiptoken(skiptoken)
    return GraphListing(since, min(top or page_cap, page_cap), skip, until)


def _skiptoken(token: str | None) -> tuple[int, datetime | None]:
    if token is None:
        return 0, None
    matched = SKIPTOKEN.fullmatch(token)
    if matched is None:
        raise GraphQueryError("$skiptoken: invalid")
    micros = int(matched.group(2))
    try:
        until = EPOCH + timedelta(microseconds=micros)
    except OverflowError:
        raise GraphQueryError("$skiptoken: invalid") from None
    return int(matched.group(1)), until


def skiptoken(skip: int, until: datetime) -> str:
    micros = (until - EPOCH) // timedelta(microseconds=1)
    return f"{skip}.{micros}"


def endpoint_mock(mock: MockConnector) -> DefenderEndpointMock:
    """The world's own Defender for Endpoint product, which it always is."""
    if not isinstance(mock, DefenderEndpointMock):
        msg = "defender-endpoint is not the Defender for Endpoint mock"
        raise TypeError(msg)
    return mock


def machine_name(filter_: str | None) -> str | None:
    """The name of ``computerDnsName eq '<name>'``; ``None`` without a filter."""
    if filter_ is None:
        return None
    matched = MACHINES_FILTER.fullmatch(filter_)
    if matched is None:
        raise GraphQueryError("$filter: unsupported")
    return matched.group(1).replace("''", "'")


def _named(record: dict[str, JsonValue], name: str | None) -> bool:
    if name is None:
        return True
    dns = record.get("computerDnsName")
    if not isinstance(dns, str):
        return False
    wanted = name.lower()
    return wanted in (dns.lower(), dns.split(".", 1)[0].lower())


def _machine(item: InventoryItem) -> dict[str, JsonValue]:
    record = {k: v for k, v in item.attributes.items() if k != "aliases"}
    record.pop(ENTITY_ANNOTATION, None)
    return record


def _onboarded(event: ConnectorEvent) -> dict[str, JsonValue] | None:
    if event.kind != ONBOARDED_KIND:
        return None
    record: dict[str, JsonValue] = dict(event.payload)
    machine_id, dns = record.get("id"), record.get("computerDnsName")
    if not isinstance(machine_id, str) or not MACHINE_ID.fullmatch(machine_id):
        return None
    if not isinstance(dns, str) or not dns:
        return None
    record.setdefault("healthStatus", "Inactive")
    return record


async def machines(mock: MockConnector, name: str | None) -> list[dict[str, JsonValue]]:
    """Defender's machine records of that name (every machine without one): the mock's
    machines, then the records of machines onboarded again, in that order."""
    found = [_machine(item) for item in await mock.fetch_inventory()]
    found += [r for e in await mock.fetch_events(EPOCH) if (r := _onboarded(e)) is not None]
    return [record for record in found if _named(record, name)]


def _device_of(mock: DefenderEndpointMock, machine_id: str) -> str | None:
    return next((d for d, m in mock.machines.items() if m.get("id") == machine_id), None)


def _last_isolation(mock: DefenderEndpointMock, machine_id: str) -> dict[str, JsonValue] | None:
    for action in reversed(mock.machine_actions):
        if action.get("machineId") == machine_id and action.get("type") == "Isolate":
            return dict(action)
    return None


async def isolate(
    mock: MockConnector, machine_id: str, request: MdeIsolateRequest
) -> dict[str, JsonValue] | None:
    """Isolate the machine of ``machine_id`` through the mock; its machine action, or
    ``None`` for an unknown machine. Raises the mock's ``ConnectorError`` (a failure
    injected into the product answers as the product would).

    Defender has no idempotency key: one machine action per call, never replayed. A machine
    isolated without a machine action of its own (the demo's automatic isolation) answers
    with a synthesised one."""
    endpoint = endpoint_mock(mock)
    device = _device_of(endpoint, machine_id) if MACHINE_ID.fullmatch(machine_id) else None
    if device is None:
        return None
    params = IsolateParams(
        device_ids=[device], isolation_type=request.isolation_type, comment=request.comment
    )
    key = f"mde-isolate-{secrets.token_hex(8)}"
    result = await endpoint.execute("endpoint.isolate", params, dry_run=False, idempotency_key=key)
    actions = result.data.get("machineActions")
    if isinstance(actions, list) and actions and isinstance(actions[0], dict):
        return dict(actions[0])
    found = _last_isolation(endpoint, machine_id)
    if found is not None:
        return found
    return {
        "id": f"ma-isolated-{machine_id[:8]}",
        "type": "Isolate",
        "status": "Succeeded",
        "machineId": machine_id,
    }


__all__ = [
    "ALERTS_ORDER",
    "ALERT_KIND",
    "ONBOARDED_KIND",
    "RESEND_WINDOW",
    "GraphAlert",
    "GraphListing",
    "GraphQueryError",
    "alerts_listing",
    "alerts_since",
    "endpoint_mock",
    "graph_alert",
    "graph_alerts",
    "graph_time",
    "isolate",
    "machine_name",
    "machines",
    "skiptoken",
]
