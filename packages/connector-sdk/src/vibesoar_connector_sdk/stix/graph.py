"""CTI indicators in the entity graph (ADR 0030 CT3).

Each matchable indicator names the ``ip:``, ``domain:`` or ``file:`` entity of each of its
values (``silver-taxii-cti``: a URL's host and a mail address's domain are ``domain:``).
The entity gains one attribute per instance, ``cti.<instance>``
(:func:`attribute_name`), and the connector id among its ``sources``. A known entity only
gains the attribute and the source, as FT-091 does for users.

The attribute (:func:`cti_attribute`) lists the instance's indicators that name the
entity, each with its STIX id and version, ``indicatorTypes``, ``confidence``,
``validFrom`` and ``validUntil``, the TLP, the producer's name, the collection, its state
and whether it is ``active``; ``active`` at the top says whether one of them is. A revoked
or expired indicator stays with ``active: false`` and turns active again if the source
un-revokes it (Q8). The entity's classification is at least the strictest of those
indicators' (CT4: TLP:AMBER is ``confidential``).

Pure: the worker writes what this builds (one ``entity.upserted`` outbox event per new or
changed node, without attribute values).
"""

from collections.abc import Sequence
from datetime import datetime
from typing import Final

from vibesoar_connector_sdk.stix.book import Indicator, IndicatorState
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import CTI_CONNECTOR
from vibesoar_contracts.enums import Classification

ATTRIBUTE_PREFIX: Final = "cti."
MAX_INDICATORS: Final = 20
"""Indicators an entity's attribute lists at most, the active and newest first."""
_RANK: Final = {c: n for n, c in enumerate(Classification)}


def attribute_name(instance_id: str) -> str:
    """``cti.<instance>``: one attribute per CTI instance."""
    return f"{ATTRIBUTE_PREFIX}{instance_id}"


def _entry(indicator: Indicator, now: datetime) -> dict[str, JsonValue]:
    record = indicator.current
    state = indicator.state(now)
    return {
        "stixId": indicator.key,
        "version": record.version.isoformat(),
        "indicatorTypes": list(record.indicator_types),
        "confidence": record.confidence,
        "validFrom": record.valid_from.isoformat(),
        "validUntil": None if record.valid_until is None else record.valid_until.isoformat(),
        "tlp": None if record.tlp is None else record.tlp.value,
        "producer": record.producer_name,
        "collectionId": record.collection_id,
        "state": state.value,
        "active": state is IndicatorState.ACTIVE,
    }


def cti_attribute(indicators: Sequence[Indicator], now: datetime) -> dict[str, JsonValue]:
    """The ``cti.<instance>`` attribute of one entity from the indicators naming it."""
    entries = sorted((_entry(i, now) for i in indicators), key=lambda e: str(e["stixId"]))
    entries.sort(key=lambda e: str(e["version"]), reverse=True)
    entries.sort(key=lambda e: not e["active"])
    active = any(e["active"] for e in entries)
    listed: list[JsonValue] = list(entries[:MAX_INDICATORS])
    return {"source": CTI_CONNECTOR, "active": active, "indicators": listed}


def entity_classification(
    indicators: Sequence[Indicator], current: Classification | None = None
) -> Classification:
    """The entity's classification: at least the strictest indicator's (CT4)."""
    found = [i.current.classification for i in indicators]
    if current is not None:
        found.append(current)
    return max(found, key=_RANK.__getitem__) if found else Classification.INTERNAL
