"""Helpers for source flows: product payloads into signal records.

The same rules as the KN-013 normalisers (``vibesoar_worker.signals.normalisers.base``),
so a flow and the built-in normaliser produce the same record for the same item:
entity ids only for values that parse, users only in the bank's own domains, titles as
one line of plain text. :func:`normalise_items` is the per-item loop every source flow
uses: ignore other event kinds, validate the payload model, map it, and report a
rejection with the offending field names (never values).

Runs inside the sandbox: standard library and Pydantic only.
"""

import hashlib
import ipaddress
import re
import unicodedata
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from typing import Annotated

from pydantic import BaseModel, ConfigDict, StringConstraints, ValidationError

import knots
from knots._backend import JsonObject

MAX_ENTITY_REFS = 50
MAX_TECHNIQUES = 20
ExternalId = Annotated[str, StringConstraints(pattern=r"^[\x21-\x7e]{1,200}$")]
"""Printable ASCII without spaces: the item's id in the product."""
Login = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.-]{1,63}$")]
"""A KNOTS directory login (``UserId``)."""

_SPACE = re.compile(r"\s+")
_LOGIN = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
_HOST = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SLUG_SAFE = re.compile(r"[^a-z0-9_-]+")
_TECHNIQUE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")


class RejectedError(ValueError):
    """Raise in a mapping for an item that cannot become a signal."""

    def __init__(self, reason: str, *fields: str) -> None:
        super().__init__(reason)
        self.reason = reason
        self.fields = tuple(fields)


class Payload(BaseModel):
    """Base of product payload models: only the fields used are read, the rest ignored."""

    model_config = ConfigDict(extra="ignore", frozen=True, str_strip_whitespace=True)


@dataclass(frozen=True)
class Directory:
    """The bank's own account domains (flow parameters ``internal_domains`` and
    ``internal_netbios``)."""

    domains: frozenset[str]
    netbios: frozenset[str]

    @classmethod
    def of(cls, domains: Collection[str], netbios: Collection[str]) -> "Directory":
        return cls(frozenset(d.lower() for d in domains), frozenset(n.upper() for n in netbios))


def plain_text(value: str, limit: int = 300) -> str:
    """One line: control and format characters removed, whitespace collapsed."""
    kept = "".join(
        " " if ch.isspace() else ch
        for ch in unicodedata.normalize("NFC", value)
        if ch.isspace() or unicodedata.category(ch)[0] != "C"
    )
    return _SPACE.sub(" ", kept).strip()[:limit].rstrip()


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


def user_ref(value: str | None, directory: Directory, *, trusted: bool = False) -> str | None:
    """``user:<login>`` for an internal account, ``user:<login>@<domain>`` for another
    domain, ``None`` for anything unverified. ``trusted``: a bare login KNOTS itself
    authenticated (the staff portal)."""
    if not value:
        return None
    raw = value.strip()
    if "\\" in raw:
        netbios, _, login = raw.rpartition("\\")
        login = login.lower()
        if not _LOGIN.match(login):
            return None
        if netbios.upper() in directory.netbios:
            return f"user:{login}"
        domain = netbios.lower()
        return (
            f"user:{login}@{domain}" if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", domain) else None
        )
    if "@" in raw:
        login, _, domain = raw.lower().rpartition("@")
        if not _LOGIN.match(login) or not _DOMAIN.match(domain):
            return None
        if domain in directory.domains:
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


def mail_ref(network_message_id: str | None) -> str | None:
    if not network_message_id:
        return None
    value = network_message_id.strip().lower()
    return f"mail:{value}" if _UUID.match(value) else None


def report_id(*parts: str) -> str:
    """A stable id for one report of an item (``rpt-`` and 40 hex digits)."""
    digest = hashlib.sha256("\x1f".join(parts).encode()).hexdigest()
    return f"rpt-{digest[:40]}"


def refs(*values: str | None) -> list[str]:
    """Usable entity ids in order, without repeats, at most ``MAX_ENTITY_REFS``."""
    return list(dict.fromkeys(v for v in values if v is not None))[:MAX_ENTITY_REFS]


def techniques(values: Sequence[str]) -> list[str]:
    return sorted({v.strip().upper() for v in values if _TECHNIQUE.match(v.strip().upper())})[
        :MAX_TECHNIQUES
    ]


def error_fields(error: ValidationError) -> list[str]:
    return sorted({".".join(str(p) for p in e["loc"]) or "(root)" for e in error.errors()})


def normalise_items[P: Payload](
    items: Sequence[JsonObject],
    kinds: Collection[str],
    model: type[P],
    record: Callable[[P, JsonObject], JsonObject],
) -> None:
    """For each batch item: an event of another kind is ignored; the payload is validated
    with ``model`` and mapped with ``record``; a schema error, a :class:`RejectedError` or
    anything else one hostile item can provoke rejects that item only."""
    for item in items:
        item_id = str(item.get("id", ""))
        if item.get("kind") not in kinds:
            knots.skip(item_id)
            continue
        try:
            payload = model.model_validate(item.get("payload"))
            knots.emit_signal(record(payload, item), item=item_id)
        except ValidationError as error:
            knots.skip(item_id, "schema", error_fields(error))
        except RejectedError as error:
            knots.skip(item_id, error.reason, error.fields)
        except (RecursionError, ValueError, TypeError, KeyError, OverflowError):
            knots.skip(item_id, "normaliser_error")
