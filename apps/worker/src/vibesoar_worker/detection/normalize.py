"""Turn connector events into ``Alert``s. Every payload is validated here (NFR-11).

A product payload is untrusted input: it is parsed with a Pydantic model per product and
anything that does not fit raises ``AlertRejectedError``. Events that are not alerts (device
events, traffic logs, machine actions) give ``None``.
"""

import re
from collections.abc import Callable, Sequence

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from pydantic.alias_generators import to_camel

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.enums import Capability, EntityKind
from vibesoar_contracts.ids import entity_kind_of
from vibesoar_worker.detection.models import Alert, AlertSeverity

ALERT_KIND = "alert"

PRIMARY_KIND_ORDER: tuple[EntityKind, ...] = (
    EntityKind.DEVICE,
    EntityKind.USER,
    EntityKind.MAIL,
    EntityKind.IP,
    EntityKind.DOMAIN,
    EntityKind.FILE,
)
"""Which entity an alert is primarily about, when the product does not say."""

_SLUG_SAFE = re.compile(r"[^a-z0-9_-]+")
_KNOWN_KINDS = frozenset(k.value for k in EntityKind)


class AlertRejectedError(ValueError):
    """An alert payload failed validation. The message never contains payload values."""


class _Payload(BaseModel):
    """Vendor payloads carry many more fields; only the ones used here are validated."""

    model_config = ConfigDict(
        alias_generator=to_camel, validate_by_name=True, extra="ignore", str_strip_whitespace=True
    )


class DefenderAlertPayload(_Payload):
    """Microsoft Defender for Endpoint alert (``/api/alerts``), the fields KNOTS uses."""

    id: str = Field(min_length=1, max_length=200, pattern=r"^[^\s]+$")
    title: str = Field(min_length=1, max_length=500)
    severity: AlertSeverity
    category: str | None = Field(default=None, max_length=100)
    computer_dns_name: str | None = Field(default=None, max_length=255)
    mitre_techniques: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("severity", mode="before")
    @classmethod
    def _lower(cls, value: object) -> object:
        return value.lower() if isinstance(value, str) else value


class GenericAlertPayload(_Payload):
    """Any other product that reports ``kind == "alert"`` with a title and a severity."""

    title: str = Field(min_length=1, max_length=500)
    severity: AlertSeverity
    category: str | None = Field(default=None, max_length=100)

    @field_validator("severity", mode="before")
    @classmethod
    def _lower(cls, value: object) -> object:
        return value.lower() if isinstance(value, str) else value


def known_entities(entity_ids: Sequence[str]) -> list[str]:
    """Entity ids of a known kind, normalised to lower case, in order, without repeats."""
    seen: dict[str, None] = {}
    for raw in entity_ids:
        kind, _, key = raw.partition(":")
        if kind.lower() in _KNOWN_KINDS and key:
            seen.setdefault(f"{kind.lower()}:{key.lower()}", None)
    return list(seen)


def primary_entity(entity_ids: Sequence[str]) -> str | None:
    for kind in PRIMARY_KIND_ORDER:
        for entity_id in entity_ids:
            if entity_kind_of(entity_id) == kind.value:
                return entity_id
    return entity_ids[0] if entity_ids else None


def slug(value: str | None) -> str | None:
    """``CredentialAccess`` -> ``credentialaccess``; ``None`` when nothing usable is left."""
    if value is None:
        return None
    cleaned = _SLUG_SAFE.sub("-", value.lower()).strip("-")[:64]
    return cleaned if len(cleaned) >= 2 and cleaned[0].isalpha() else None


def techniques(values: Sequence[str]) -> list[str]:
    pattern = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
    return sorted({v.upper() for v in values if pattern.match(v.upper())})


def _rejected(event: ConnectorEvent, error: ValidationError) -> AlertRejectedError:
    fields = sorted({".".join(str(p) for p in e["loc"]) for e in error.errors()})
    return AlertRejectedError(
        f"{event.kind} {event.id}: invalid payload fields {', '.join(fields) or '(root)'}"
    )


def _build(event: ConnectorEvent, connector_id: str, **fields: object) -> Alert:
    entities = known_entities(event.entity_ids)
    try:
        return Alert.model_validate(
            {
                "via": connector_id,
                "occurred_at": event.occurred_at,
                "entity_ids": entities,
                "primary_entity_id": primary_entity(entities),
                **fields,
            }
        )
    except ValidationError as error:
        raise _rejected(event, error) from None


def normalize_defender(event: ConnectorEvent, connector_id: str) -> Alert | None:
    if event.kind != ALERT_KIND:
        return None
    try:
        payload = DefenderAlertPayload.model_validate(event.payload)
    except ValidationError as error:
        raise _rejected(event, error) from None
    title = payload.title
    if payload.computer_dns_name:
        title = f"{title} on {payload.computer_dns_name.split('.')[0].upper()}"
    return _build(
        event,
        connector_id,
        provider=connector_id,
        external_id=payload.id,
        capability=Capability.DETECTION,
        title=title[:300],
        severity=payload.severity,
        category=slug(payload.category),
        techniques=techniques(payload.mitre_techniques),
    )


def normalize_generic(event: ConnectorEvent, connector_id: str) -> Alert | None:
    if event.kind != ALERT_KIND:
        return None
    try:
        payload = GenericAlertPayload.model_validate(event.payload)
    except ValidationError as error:
        raise _rejected(event, error) from None
    return _build(
        event,
        connector_id,
        provider=connector_id,
        external_id=event.id,
        title=payload.title[:300],
        severity=payload.severity,
        category=slug(payload.category),
    )


Normalizer = Callable[[ConnectorEvent, str], Alert | None]

NORMALIZERS: dict[str, Normalizer] = {"defender-endpoint": normalize_defender}
"""Per connector id. Connectors without an entry use ``normalize_generic``."""


def normalize(event: ConnectorEvent, connector_id: str) -> Alert | None:
    """The alert in ``event``, ``None`` for other events, or ``AlertRejectedError``."""
    return NORMALIZERS.get(connector_id, normalize_generic)(event, connector_id)
