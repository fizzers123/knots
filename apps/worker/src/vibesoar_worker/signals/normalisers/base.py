"""The normaliser interface and the helpers every normaliser shares.

A **normaliser** turns a batch of raw items of one source (``ConnectorEvent``s in the
product's shape) into **records**: plain JSON objects with the fields of
:class:`SignalRecord`. It never decides the source, the disposition or the work item;
the intake does that. KN-014 replaces these Python normalisers with notebook flows that
emit the same records through ``knots.emit_signal()``; anything with the
:class:`Normaliser` protocol can be registered (``normalisers.register``).

The intake validates every record with :class:`SignalRecord` and then with the contract
``Signal`` (``vibesoar_worker.signals.intake``), whatever produced it, so a normaliser
(or a flow) that emits something broken only gets that item rejected and counted.

Rejection reasons and field names are safe to log; payload values never are (NFR-07).
"""

import functools
import hashlib
import ipaddress
import re
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Annotated, ClassVar, Protocol

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    ValidationError,
    field_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.ids import EntityId, Slug
from vibesoar_contracts.signals import MAX_ENTITY_REFS, SignalKind, SignalSeverity
from vibesoar_worker.detection.text import plain_text

ExternalId = Annotated[str, StringConstraints(pattern=r"^[\x21-\x7e]{1,200}$")]
"""Printable ASCII without spaces: the item's id in the product."""
Technique = Annotated[str, StringConstraints(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")]

MAX_TECHNIQUES = 20


class SignalRecord(ContractModel):
    """What a normaliser emits for one item (camelCase JSON, unknown fields rejected).

    No ``id``, ``sourceId``, ``receivedAt``, ``ticketId`` or ``disposition``: the intake
    sets those, so a normaliser can neither pose as another source nor link a work item.
    """

    external_id: ExternalId
    kind: SignalKind
    severity: SignalSeverity
    title: str = Field(min_length=1, max_length=300)
    """Plain text: whatever a normaliser or flow emits is cleaned here (``plain_text``)."""
    observed_at: AwareDatetime
    entity_refs: list[EntityId] = Field(default_factory=list, max_length=MAX_ENTITY_REFS)
    classification: Classification = Classification.INTERNAL
    category: Slug | None = None
    techniques: list[Technique] = Field(default_factory=list, max_length=MAX_TECHNIQUES)

    @field_validator("title", mode="before")
    @classmethod
    def _plain(cls, value: object) -> object:
        return plain_text(value) if isinstance(value, str) else value


class Status(StrEnum):
    EMITTED = "emitted"
    IGNORED = "ignored"
    """Not a signal (for example a machine action in the same feed). Counted, not stored."""
    REJECTED = "rejected"


@dataclass(frozen=True)
class Outcome:
    """What became of one raw item."""

    event_id: str
    status: Status
    record: dict[str, JsonValue] | None = None
    reason: str | None = None
    """For a rejection: a code such as ``schema``, ``oversize`` or ``bad_time``."""
    fields: tuple[str, ...] = field(default_factory=tuple)
    """For a rejection: the names of the offending fields, never their values."""


class Normaliser(Protocol):
    """The interface the intake depends on (KN-014 implements it with flows)."""

    @property
    def source_id(self) -> str: ...

    def normalise(self, batch: Sequence[ConnectorEvent]) -> list[Outcome]:
        """One outcome per item of ``batch``, in order. Must not raise for bad items."""
        ...


class RejectedError(ValueError):
    """Raised inside a normaliser for an item that cannot become a signal."""

    def __init__(self, reason: str, *fields: str) -> None:
        super().__init__(reason)
        self.reason = reason
        self.fields = tuple(fields)


class Payload(BaseModel):
    """Base of product payload models: only the fields used are read, the rest ignored."""

    model_config = ConfigDict(extra="ignore", frozen=True, str_strip_whitespace=True)


def emitted(event: ConnectorEvent, record: dict[str, JsonValue]) -> Outcome:
    return Outcome(event_id=event.id, status=Status.EMITTED, record=record)


def rejected(event: ConnectorEvent, reason: str, fields: Sequence[str] = ()) -> Outcome:
    return Outcome(event_id=event.id, status=Status.REJECTED, reason=reason, fields=tuple(fields))


def ignored(event: ConnectorEvent) -> Outcome:
    return Outcome(event_id=event.id, status=Status.IGNORED)


def error_fields(error: ValidationError) -> list[str]:
    return sorted({".".join(str(p) for p in e["loc"]) or "(root)" for e in error.errors()})


class ProductNormaliser[P: Payload](ABC):
    """A normaliser for one product: validate the payload model, then map it."""

    source_id: ClassVar[str]
    payload_model: type[P]
    kinds: ClassVar[frozenset[str]]
    """Event kinds that are signals; other kinds are ignored."""

    @abstractmethod
    def record(self, payload: P, event: ConnectorEvent) -> dict[str, JsonValue]: ...

    def normalise(self, batch: Sequence[ConnectorEvent]) -> list[Outcome]:
        return [self.normalise_one(event) for event in batch]

    def normalise_one(self, event: ConnectorEvent) -> Outcome:
        """Anything one hostile item can provoke (deep nesting, odd numbers) is that
        item's rejection, never the batch's."""
        if event.kind not in self.kinds:
            return ignored(event)
        try:
            payload = self.payload_model.model_validate(event.payload)
            return emitted(event, self.record(payload, event))
        except ValidationError as error:
            return rejected(event, "schema", error_fields(error))
        except RejectedError as error:
            return rejected(event, error.reason, error.fields)
        except (RecursionError, ValueError, TypeError, KeyError, OverflowError):
            return rejected(event, "normaliser_error")


_LOGIN = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
_HOST = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SLUG_SAFE = re.compile(r"[^a-z0-9_-]+")


def title(*parts: str) -> str:
    text = plain_text(" ".join(p for p in parts if p))
    if not text:
        raise RejectedError("empty_title", "title")
    return text


def slug(value: str | None) -> str | None:
    """``CredentialAccess`` -> ``credentialaccess``; ``None`` when nothing usable is left."""
    if not value:
        return None
    cleaned = _SLUG_SAFE.sub("-", value.lower()).strip("-")[:64]
    return cleaned if len(cleaned) >= 2 and cleaned[0].isalpha() else None


class Directory(BaseSettings):
    """Which account names KNOTS can trust as the bank's own (``VIBESOAR_SIGNALS_*``).

    Only a UPN or e-mail address in an internal domain, or ``NETBIOS\\login`` of an
    internal NetBIOS domain, becomes ``user:<login>`` (the bank's directory id). Other
    domains stay qualified (``user:<login>@<domain>``); a bare name without a domain is
    unverified and becomes no entity at all."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_SIGNALS_", env_file=".env", extra="ignore", frozen=True
    )

    internal_domains: frozenset[str] = frozenset({"privatbank.example", "corp.privatbank.example"})
    internal_netbios: frozenset[str] = frozenset({"PRIVATBANK"})


@functools.cache
def directory() -> Directory:
    return Directory()


def user_ref(value: str | None, *, trusted: bool = False) -> str | None:
    """``user:<login>`` for an internal account, ``user:<login>@<domain>`` for another
    domain, ``None`` for anything unverified. ``trusted``: a bare login KNOTS itself
    authenticated (the staff portal)."""
    if not value:
        return None
    raw = value.strip()
    config = directory()
    if "\\" in raw:
        netbios, _, login = raw.rpartition("\\")
        login = login.lower()
        if not _LOGIN.match(login):
            return None
        if netbios.upper() in {n.upper() for n in config.internal_netbios}:
            return f"user:{login}"
        domain = netbios.lower()
        return (
            f"user:{login}@{domain}" if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", domain) else None
        )
    if "@" in raw:
        login, _, domain = raw.lower().rpartition("@")
        if not _LOGIN.match(login) or not _DOMAIN.match(domain):
            return None
        if domain in {d.lower() for d in config.internal_domains}:
            return f"user:{login}"
        return f"user:{login}@{domain}"
    login = raw.lower()
    return f"user:{login}" if trusted and _LOGIN.match(login) else None


def device_ref(value: str | None) -> str | None:
    """``device:<host>`` from a host name or FQDN (the first label, lower case)."""
    if not value:
        return None
    host = value.strip().lower().split(".", 1)[0]
    return f"device:{host}" if _HOST.match(host) else None


def ip_ref(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return f"ip:{ipaddress.ip_address(value.strip())}"
    except ValueError:
        return None


def domain_ref(value: str | None) -> str | None:
    if not value:
        return None
    domain = value.strip().lower().rstrip(".").rsplit("@", 1)[-1]
    return f"domain:{domain}" if _DOMAIN.match(domain) else None


def file_ref(sha256: str | None) -> str | None:
    if not sha256:
        return None
    digest = sha256.strip().lower()
    return f"file:{digest}" if _SHA256.match(digest) else None


def message_ref(message_id: str | None) -> str | None:
    """``mail:<message-id>`` from an Internet Message-ID (angle brackets dropped)."""
    if not message_id:
        return None
    value = message_id.strip().strip("<>").lower()
    return (
        f"mail:{value}" if re.fullmatch(r"[\x21-\x7e]{3,250}", value) and "/" not in value else None
    )


def report_id(*parts: str) -> str:
    """A stable id for one report of an item (``rpt-`` and 40 hex digits): two people
    reporting the same mail are two reports."""
    digest = hashlib.sha256("\x1f".join(parts).encode()).hexdigest()
    return f"rpt-{digest[:40]}"


def mail_ref(network_message_id: str | None) -> str | None:
    if not network_message_id:
        return None
    value = network_message_id.strip().lower()
    return f"mail:{value}" if _UUID.match(value) else None


def refs(*values: str | None) -> list[str]:
    """Usable entity ids in order, without repeats, at most ``MAX_ENTITY_REFS``."""
    return list(dict.fromkeys(v for v in values if v is not None))[:MAX_ENTITY_REFS]


def techniques(values: Sequence[str]) -> list[str]:
    pattern = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
    return sorted({v.strip().upper() for v in values if pattern.match(v.strip().upper())})[
        :MAX_TECHNIQUES
    ]
