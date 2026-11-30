"""What a ticket is about: the devices, users, mails, files and IPs that enrichment looks up.

Subjects come from the ticket (task payload, activity entity references, identifiers in the
title and description) and grow while sections run: the endpoint section adds the users,
mails and files named in the Defender alerts, the email section adds attachment hashes.
Only well-formed identifiers are accepted, and each kind is capped so one noisy ticket
cannot fan out into hundreds of connector calls.
"""

import re
from collections.abc import Iterable, Mapping

from vibesoar_contracts.enums import ContextSectionKind, EntityKind

MAX_PER_KIND = 10
"""At most this many subjects of one kind are looked up per ticket."""

TRACKED = (
    EntityKind.DEVICE,
    EntityKind.USER,
    EntityKind.MAIL,
    EntityKind.FILE,
    EntityKind.IP,
)

_ENTITY_ID = re.compile(r"^[a-z_]+:[^\s/]{1,250}$")
_LOGIN = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_DEVICE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,252}$")
_MAIL = re.compile(r"^[A-Za-z0-9._@<>+-]{1,250}$")
_IP = re.compile(r"^[0-9a-fA-F:.]{2,45}$")


def normalise(entity_id: str) -> str | None:
    """The canonical form of a tracked entity id, or ``None`` if it is not one we look up.

    ``user:jmeier@privatbank.example`` becomes ``user:jmeier`` (the directory login),
    ``file:<SHA256>`` is lower-cased and must be a SHA-256, device names are lower-cased.
    """
    if not _ENTITY_ID.match(entity_id):
        return None
    kind, _, key = entity_id.partition(":")
    match kind:
        case EntityKind.DEVICE:
            key = key.lower()
            valid = bool(_DEVICE.match(key))
        case EntityKind.USER:
            key = key.lower().split("@", 1)[0].split("\\")[-1]
            valid = bool(_LOGIN.match(key))
        case EntityKind.FILE:
            key = key.lower()
            valid = bool(_SHA256.match(key))
        case EntityKind.MAIL:
            valid = bool(_MAIL.match(key))
        case EntityKind.IP:
            valid = bool(_IP.match(key))
        case _:
            valid = False
    return f"{kind}:{key}" if valid else None


_LOOKED_UP: dict[ContextSectionKind, tuple[tuple[str, str | None, str], ...]] = {
    ContextSectionKind.ENDPOINT: (("devices", "deviceId", ""), ("notFound", None, "")),
    ContextSectionKind.NETWORK: (
        ("nac", "deviceId", ""),
        ("nacNotFound", None, ""),
        ("paths", "deviceId", ""),
        ("devicesWithoutIp", None, ""),
        ("indicatorTraffic", "indicatorId", ""),
    ),
    ContextSectionKind.EMAIL: (("messages", "mailId", ""), ("notFound", None, "")),
    ContextSectionKind.SANDBOX: (("reports", "fileId", ""), ("notAnalysed", None, "file:")),
    ContextSectionKind.IDENTITY_RISK: (("users", "userId", ""), ("notFound", None, "")),
    ContextSectionKind.VULNERABILITIES: (("devices", "deviceId", ""), ("notFound", None, "")),
    ContextSectionKind.ACCESS: (("users", "userId", ""), ("notFound", None, "")),
}
"""Per section: the list in its data, the key of each item (``None``: the item itself)
and a prefix, that name the subjects the section looked up (found or not)."""


def looked_up(kind: ContextSectionKind, data: Mapping[str, object]) -> list[str]:
    """The tracked entity ids a saved section of ``kind`` was built for (BD-013).

    Only the ids the section asked about: a device's own paths, never the relay a path
    of an IP indicator came from (``srcDeviceId``). Canonical, in the section's order;
    anything malformed is dropped.
    """
    found: dict[str, None] = {}
    for list_key, item_key, prefix in _LOOKED_UP.get(kind, ()):
        items = data.get(list_key)
        if not isinstance(items, list):
            continue
        for item in items:
            if item_key is None:
                value = item
            elif isinstance(item, dict):
                value = item.get(item_key)
            else:
                continue
            if isinstance(value, str) and (canonical := normalise(prefix + value)) is not None:
                found[canonical] = None
    return list(found)


class Subjects:
    """Ordered, de-duplicated subjects per kind, plus the IP address known for each device:
    ``device_ips`` maps a device entity id to its current IP address (NAC first, else the
    EDR)."""

    def __init__(self, entity_ids: Iterable[str] = ()) -> None:
        self._by_kind: dict[str, dict[str, None]] = {kind.value: {} for kind in TRACKED}
        self.device_ips: dict[str, str] = {}
        self.add_all(entity_ids)

    def add(self, entity_id: str) -> bool:
        """Add one entity id. Returns ``True`` if it was new and accepted."""
        canonical = normalise(entity_id)
        if canonical is None:
            return False
        bucket = self._by_kind[canonical.split(":", 1)[0]]
        if canonical in bucket or len(bucket) >= MAX_PER_KIND:
            return False
        bucket[canonical] = None
        return True

    def add_all(self, entity_ids: Iterable[str]) -> None:
        for entity_id in entity_ids:
            self.add(entity_id)

    def ids(self, kind: EntityKind) -> list[str]:
        """Entity ids of one kind, in the order they were added."""
        return list(self._by_kind[kind.value])

    def keys(self, kind: EntityKind) -> list[str]:
        """The part after ``<kind>:``, for example logins or SHA-256 hashes."""
        return [entity_id.split(":", 1)[1] for entity_id in self._by_kind[kind.value]]

    def all_ids(self) -> list[str]:
        return [entity_id for kind in TRACKED for entity_id in self._by_kind[kind.value]]

    def set_device_ip(self, device_id: str, ip: str, *, prefer: bool) -> None:
        """Record a device's IP. ``prefer`` overwrites a value from a weaker source."""
        if not _IP.match(ip):
            return
        if prefer or device_id not in self.device_ips:
            self.device_ips[device_id] = ip
