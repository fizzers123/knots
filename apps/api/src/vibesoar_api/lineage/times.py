"""The times of a lineage whose work item masks its dates (NFR-07, AN-107).

Where a work item's ``updatedAt`` or ``closedAt`` is masked for the reader
(``vibesoar_policy.masks_dates`` on ``tickets.service.masked_for``), its lineage withholds
every time: attaching an alert moves the work item's ``updatedAt`` in the same instant, the
alert's signal arrives seconds before it, and the decisions, the items and the context
sections bound them. Withholding goes through ``vibesoar_policy.mask_fields`` (AN-085,
AN-105), and ``maskedFields`` names what was replaced; ids, versions, states and the order
stay. Such a reader opens no raw item either: the raw view carries the item's times, so
it answers 404 for them, as for a signal that is not linked (:mod:`.raw`).
"""

from collections.abc import Sequence
from typing import Final

from pydantic import JsonValue

from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_contracts.layers import (
    ALERT_BRONZE_TIMES,
    SIGNAL_BRONZE_TIMES,
    BronzeLineage,
    BronzeState,
    Lineage,
    LineageMaskedField,
)
from vibesoar_policy import mask_fields
from vibesoar_policy.masking import masks_dates

SIGNAL_TIMES: Final = ("receivedAt", "observedAt")
ALERT_TIMES: Final = ("attachedAt",)
ITEM_TIMES: Final = ("receivedAt", "occurredAt", "heldAt")
BRONZE_TIMES: Final = ("retainedUntil",)
DECISION_TIMES: Final = ("decidedAt",)
CONTEXT_TIMES: Final = ("fetchedAt",)


def times_withheld(principal: Principal, ticket: LoadedTicket) -> bool:
    """The work item masks one of its dates for ``principal``: its lineage carries no times."""
    return masks_dates(tickets.masked_for(principal, ticket))


def _bronze_named(
    found: Sequence[BronzeLineage], names: tuple[LineageMaskedField, ...]
) -> list[LineageMaskedField]:
    received, occurred, held, retained = names
    items = [b.item for b in found if b.item is not None]
    named: list[LineageMaskedField] = []
    if items:
        named += [received, occurred]
    if any(i.state is BronzeState.RETAINED and i.held_at is not None for i in items):
        named.append(held)
    if any(b.retained_until is not None for b in found):
        named.append(retained)
    return named


def _named(lineage: Lineage) -> list[LineageMaskedField]:
    """The times the lineage had and withholds, in the enum's order."""
    named: list[LineageMaskedField] = []
    if lineage.signals:
        named += [LineageMaskedField.SIGNALS_RECEIVED_AT, LineageMaskedField.SIGNALS_OBSERVED_AT]
    named += _bronze_named([s.bronze for s in lineage.signals], SIGNAL_BRONZE_TIMES)
    if lineage.alerts:
        named.append(LineageMaskedField.ALERTS_ATTACHED_AT)
    named += _bronze_named([a.bronze for a in lineage.alerts], ALERT_BRONZE_TIMES)
    if any(d.decided_at is not None for d in lineage.decisions):
        named.append(LineageMaskedField.DECISIONS_DECIDED_AT)
    if any(c.fetched_at is not None for c in lineage.context):
        named.append(LineageMaskedField.CONTEXT_FETCHED_AT)
    order = list(LineageMaskedField)
    return sorted(named, key=order.index)


def _without(value: JsonValue, names: Sequence[str]) -> JsonValue:
    if isinstance(value, dict):
        return mask_fields(value, names, reveal=False)
    return value


def _bronze_without_times(bronze: JsonValue) -> JsonValue:
    shown = _without(bronze, BRONZE_TIMES)
    if isinstance(shown, dict) and isinstance(shown.get("item"), dict):
        shown["item"] = _without(shown["item"], ITEM_TIMES)
    return shown


def _list_without(items: JsonValue, names: Sequence[str]) -> JsonValue:
    if not isinstance(items, list):
        return items
    shown: list[JsonValue] = []
    for item in items:
        masked = _without(item, names)
        if isinstance(masked, dict) and "bronze" in masked:
            masked["bronze"] = _bronze_without_times(masked["bronze"])
        if isinstance(masked, dict) and "rawViewable" in masked:
            masked["rawViewable"] = False
        shown.append(masked)
    return shown


def withhold_times(lineage: Lineage) -> Lineage:
    """``lineage`` without its times, each named in ``maskedFields`` where it had one, and
    with no raw item to open. The times are replaced before the answer is validated again,
    so no error can carry one."""
    named = _named(lineage)
    payload: dict[str, JsonValue] = lineage.model_dump(mode="json", by_alias=True)
    payload["signals"] = _list_without(payload.get("signals"), SIGNAL_TIMES)
    payload["alerts"] = _list_without(payload.get("alerts"), ALERT_TIMES)
    payload["decisions"] = _list_without(payload.get("decisions"), DECISION_TIMES)
    payload["context"] = _list_without(payload.get("context"), CONTEXT_TIMES)
    payload["maskedFields"] = [str(name) for name in named]
    return Lineage.model_validate(payload)
