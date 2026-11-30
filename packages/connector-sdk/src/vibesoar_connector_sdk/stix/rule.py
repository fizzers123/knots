"""The KNOTS Simple Detection rule "traffic or DNS to an active CTI indicator" (ADR 0030
CT3), as data and one pure function.

The rule reads the events KNOTS Simple Detection already decides: a FortiGate traffic
event (``fortigate``, ``traffic``: its ``dstip``) or a Defender for Endpoint network event
(``defender-endpoint``, ``device_event`` of a connection or DNS action: its ``remoteIP``
and the host of its ``remoteUrl``). Each destination becomes the entity id it names
(:func:`destination_entities`: ``ip:<address>`` or ``domain:<host>``, as
``silver-taxii-cti`` names an indicator's values). When an **active**, matchable CTI
indicator names one of them, the event is a detection (:func:`detect`):

- severity ``high`` when one of the matching indicators has a confidence of
  :attr:`CtiRule.high_from_confidence` (80) or more, else ``medium`` (data in the rule);
- the entities are the event's own, so correlation and routing work as for every alert;
- never an automatic block: pushing an indicator to Defender stays the ``ioc-block``
  playbook, with its approval and blast-radius limits (NFR-16).

**Why not ``sigma.py``** (the issue's *To check*): KNOTS Simple Detection's Sigma subset
compares an event's payload with literal values written in the rule, and its rules are
validated once when they load. "An active CTI indicator" is a set that changes with every
read of a TAXII server and with the clock (revoked, expired, un-revoked). A Sigma rule
cannot name it without being rewritten on every change, so the rule is a decision rule of
``detection/decide-detection-rules`` (NB-033) instead: it looks the destination up in the
entity graph (``knots.lookup_entity``, whose ``cti.<instance>`` attribute says ``active``)
and decides with this function's logic, so a revoked indicator stops matching at once,
without a rule change.

The rule ships **disabled** (:data:`DEFAULT_RULE`): the ``detection`` domain's current
version has no ``cti.yaml``, so existing detections do not change until demo version 2
enables it (CT3).
"""

import ipaddress
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.ids import ConnectorId

RULE_ID: Final = "vs-cti-0001"
MAX_ENTITY_REFS: Final = 50
_DOMAIN: Final = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_ENTITY: Final = re.compile(r"^[a-z_]+:[^\s/]{1,250}$")
_URL: Final = re.compile(
    r"^[a-z][a-z0-9+.-]*://(?:[^/?#@\s]*@)?(?P<host>\[[^\]/]+\]|[^/?#:\s]+)", re.IGNORECASE
)


class RuleModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RuleSource(RuleModel):
    """One log source the rule reads and the payload fields that name a destination."""

    product: ConnectorId
    category: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    fields: tuple[str, ...] = Field(min_length=1, max_length=10)
    action_types: tuple[str, ...] = Field(default=(), max_length=20)
    """``actionType`` values the event must have; empty: any."""


class CtiRule(RuleModel):
    """The rule's data: ``cti.yaml`` of the ``detection`` domain enables it."""

    id: str = Field(default=RULE_ID, pattern=r"^[a-z][a-z0-9_-]{1,63}$")
    title: str = Field(
        default="Traffic or DNS to an active CTI indicator", min_length=1, max_length=200
    )
    enabled: bool = False
    sources: tuple[RuleSource, ...] = Field(min_length=1, max_length=10)
    high_from_confidence: int = Field(default=80, ge=0, le=100)
    techniques: tuple[str, ...] = ("T1071",)


DEFAULT_RULE: Final = CtiRule(
    sources=(
        RuleSource(product="fortigate", category="traffic", fields=("dstip",)),
        RuleSource(
            product="defender-endpoint",
            category="device_event",
            fields=("remoteIP", "remoteUrl"),
            action_types=(
                "ConnectionSuccess",
                "ConnectionAttempt",
                "ConnectionFailed",
                "DnsConnectionInspected",
                "DnsQueryResponse",
            ),
        ),
    ),
)
"""The shipped rule: disabled until a ``cti.yaml`` enables it (CT3)."""


@dataclass(frozen=True)
class IndicatorHit:
    """An active CTI indicator that names an entity (from its ``cti.<instance>``
    attribute)."""

    entity_id: str
    instance_id: str
    stix_id: str
    confidence: int | None


@dataclass(frozen=True)
class CtiDetection:
    """What the decision emits: rule id, severity, title, entities and techniques."""

    rule_id: str
    severity: Literal["high", "medium"]
    title: str
    entity_refs: tuple[str, ...]
    techniques: tuple[str, ...]
    hits: tuple[IndicatorHit, ...]


def _address(text: str) -> str | None:
    try:
        return ipaddress.ip_address(text).compressed
    except ValueError:
        return None


def entity_of(value: JsonValue) -> str | None:
    """The entity a destination field names: an IP address, a URL's host or a host name.
    The same steps as the Decide notebook's ``cti_entity`` (a test keeps them equal)."""
    if not isinstance(value, str) or not value.strip() or len(value) > 2048:
        return None
    text = value.strip()
    address = _address(text)
    if address is not None:
        return f"ip:{address}"
    match = _URL.match(text)
    host = match.group("host") if match else text
    address = _address(host.strip("[]"))
    if address is not None:
        return f"ip:{address}"
    host = host.lower().rstrip(".")
    return f"domain:{host}" if _DOMAIN.match(host) else None


def destination_entities(rule: CtiRule, context: Mapping[str, JsonValue]) -> list[str]:
    """The destinations of an event of one of the rule's sources, as entity ids."""
    payload = context.get("payload")
    if not isinstance(payload, dict):
        return []
    found: dict[str, None] = {}
    for source in rule.sources:
        if source.product != context.get("sourceId") or source.category != context.get("kind"):
            continue
        if source.action_types and payload.get("actionType") not in source.action_types:
            continue
        for name in source.fields:
            entity = entity_of(payload.get(name))
            if entity is not None:
                found.setdefault(entity, None)
    return list(found)


def detect(
    rule: CtiRule,
    context: Mapping[str, JsonValue],
    active: Callable[[str], Sequence[IndicatorHit]],
) -> CtiDetection | None:
    """The detection of one event, or ``None``: disabled, not a source of the rule, or no
    destination an active CTI indicator names. ``active(entity_id)`` answers the active
    indicators of an entity at the time of the decision."""
    if not rule.enabled:
        return None
    hits = [hit for entity in destination_entities(rule, context) for hit in active(entity)]
    if not hits:
        return None
    high = any(h.confidence is not None and h.confidence >= rule.high_from_confidence for h in hits)
    refs = context.get("entityRefs")
    listed = (
        [r for r in refs if isinstance(r, str) and _ENTITY.match(r)]
        if isinstance(refs, list)
        else []
    )
    entities = dict.fromkeys([*listed, *(h.entity_id for h in hits)])
    return CtiDetection(
        rule_id=rule.id,
        severity="high" if high else "medium",
        title=rule.title,
        entity_refs=tuple(list(entities)[:MAX_ENTITY_REFS]),
        techniques=rule.techniques,
        hits=tuple(hits),
    )


def hits_of(entity_id: str, attributes: Mapping[str, JsonValue]) -> list[IndicatorHit]:
    """The active indicators of an entity's attributes (every ``cti.<instance>``)."""
    found: list[IndicatorHit] = []
    for name, value in sorted(attributes.items()):
        if (
            not name.startswith("cti.")
            or not isinstance(value, dict)
            or value.get("active") is not True
        ):
            continue
        listed = value.get("indicators")
        for entry in listed if isinstance(listed, list) else []:
            if not isinstance(entry, dict) or entry.get("active") is not True:
                continue
            confidence = entry.get("confidence")
            found.append(
                IndicatorHit(
                    entity_id=entity_id,
                    instance_id=name.removeprefix("cti."),
                    stix_id=str(entry.get("stixId")),
                    confidence=confidence if isinstance(confidence, int) else None,
                )
            )
    return found
