"""The pseudonymising serializer (ADR 0029 IR4): every reference to the subject becomes the
case's pseudonym, for every reader without an active reveal.

What it replaces, case-insensitively and with any run of white space between the words of
a name, longest alias first so a mail address goes before the login inside it:

- the subject's user entity id (``user:<login>``) and its aliases: the login, the UPN, the
  mail addresses (``mail``, ``proxyAddresses``, ``otherMails``), the display names (the
  entity's, the directory cache's, and a display name without its parenthesised login),
  the given name with the surname, and every row of ``entity_aliases``;
- the subject's devices (an edge between the user and a ``device`` entity, either way),
  by id, name and alias, as ``Subject A's device 1``, ``... device 2``, in id order.

Aliases of three characters or more are replaced wherever they occur, inside a longer
token too (the stricter choice: ``C:\\Users\\u10227\\Downloads`` loses the login); a
shorter one only as a token of its own. Entity references become ``psn-<16 hex>`` for the
subject and ``psn-<16 hex>/device-<n>`` for a device (``InsiderEntityRef``). JSON is walked
whole, keys included.

**Who the subject is** is never stored outside ``insider_case_subjects`` (0050). At opening
the opener names them; afterwards :func:`resolve_subject` finds them on the server with
``insider_subject_match`` (the server's own check, 0050) by bisection over candidate user
entities: those the case and its trigger reference first, then every user entity. The
answer stays in the request's memory; it is never returned, logged or written.

The serializer runs twice: on every write (description, summary, reasons, notes,
comments are stored pseudonymised) and on every read without a reveal. A reveal holder
reads the stored text without the second pass (one ``insider.subject_read``).
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import EntityKind
from vibesoar_contracts.insider import SubjectPseudonym
from vibesoar_db.models import ActivityEntry, Edge, Entity, EntityAlias, Signal, User

MIN_ANYWHERE: Final = 3
"""Aliases at least this long are replaced inside longer tokens too."""
MAIL_ATTRIBUTES: Final = ("mail", "userPrincipalName", "proxyAddresses", "otherMails")
NAME_ATTRIBUTES: Final = ("sAMAccountName", "displayName", "cn", "name", "login")
MATCH: Final = text(
    "SELECT in_entities, earlier_cases FROM insider_subject_match(:case_id, CAST(:ids AS text[]))"
)
_PAREN = re.compile(r"\s*\([^)]*\)\s*$")
_SMTP = re.compile(r"^(smtp|sip):", re.IGNORECASE)


def _pattern(alias: str) -> re.Pattern[str]:
    words = alias.split()
    body = r"\s+".join(re.escape(w) for w in words)
    if len(alias) < MIN_ANYWHERE:
        body = rf"(?<![0-9A-Za-z]){body}(?![0-9A-Za-z])"
    return re.compile(body, re.IGNORECASE)


def _literal_replacement(label: str) -> str:
    """The label as a literal replacement: never read as a template (``\\1``, ``\\g<0>``)."""
    return label.replace("\\", "\\\\")


@dataclass(frozen=True)
class Subject:
    """The subject's names as the directory holds them (never leaves the request)."""

    entity_id: str
    aliases: frozenset[str]
    devices: tuple[tuple[str, frozenset[str]], ...] = ()
    """``(device entity id, its names)``, in id order."""


@dataclass(frozen=True)
class Pseudonymiser:
    """Replaces the subject (:class:`Subject`) with ``pseudonym``. With no subject (a
    deleted case, whose link is gone) it changes nothing but still maps nothing."""

    pseudonym: SubjectPseudonym
    subject: Subject | None
    _rules: tuple[tuple[re.Pattern[str], str], ...] = field(default=(), repr=False)
    _refs: Mapping[str, str] = field(default_factory=dict, repr=False)

    @classmethod
    def build(cls, pseudonym: SubjectPseudonym, subject: Subject | None) -> "Pseudonymiser":
        if subject is None:
            return cls(pseudonym, None)
        label = pseudonym.label
        names: dict[str, str] = {}
        refs: dict[str, str] = {subject.entity_id: pseudonym.id}
        for number, (device_id, device_names) in enumerate(subject.devices, start=1):
            device_label = f"{label}'s device {number}"
            refs[device_id] = f"{pseudonym.id}/device-{number}"
            for name in {device_id, *device_names}:
                names.setdefault(name.casefold(), device_label)
        for name in {subject.entity_id, *subject.aliases}:
            names[name.casefold()] = label
        ordered = sorted(
            ((n, lab) for n, lab in names.items() if n.strip()), key=lambda i: (-len(i[0]), i[0])
        )
        return cls(pseudonym, subject, tuple((_pattern(n), lab) for n, lab in ordered), refs)

    def text(self, value: str) -> str:
        for pattern, label in self._rules:
            value = pattern.sub(_literal_replacement(label), value)
        return value

    def maybe(self, value: str | None) -> str | None:
        return None if value is None else self.text(value)

    def json(self, value: JsonValue) -> JsonValue:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.json(v) for v in value]
        if isinstance(value, dict):
            return {self.text(k): self.json(v) for k, v in value.items()}
        return value

    def object(self, value: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
        return {self.text(k): self.json(v) for k, v in value.items()}

    def ref(self, entity_id: str) -> str:
        """An entity reference as the reader sees it (``InsiderEntityRef``)."""
        found = self._refs.get(entity_id)
        if found is not None:
            return found
        lowered = entity_id.casefold()
        for known, mapped in self._refs.items():
            if known.casefold() == lowered:
                return mapped
        return entity_id

    def refs(self, entity_ids: Iterable[str]) -> list[str]:
        return [self.ref(e) for e in entity_ids]


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def entity_names(entity_id: str, display_name: str, attributes: Mapping[str, object]) -> set[str]:
    """Every name of one entity the serializer replaces."""
    found: set[str] = {entity_id, display_name}
    key = entity_id.split(":", 1)[1] if ":" in entity_id else entity_id
    found.add(key)
    stripped = _PAREN.sub("", display_name)
    if stripped:
        found.add(stripped)
    for name in (*MAIL_ATTRIBUTES, *NAME_ATTRIBUTES):
        for value in _strings(attributes.get(name)):
            found.add(_SMTP.sub("", value))
    given = attributes.get("givenName")
    surname = attributes.get("sn")
    if isinstance(given, str) and isinstance(surname, str):
        found.update({f"{given} {surname}", f"{surname} {given}", f"{surname}, {given}"})
    for mail in [n for n in found if "@" in n]:
        local = mail.split("@", 1)[0]
        if local:
            found.add(local)
    return {n.strip() for n in found if n and n.strip()}


async def directory_subject(session: AsyncSession, entity_id: str) -> Subject:
    """The subject's names from the entity graph and the directory cache. The caller runs
    it in system scope; nothing of it is returned or logged."""
    names: set[str] = {entity_id}
    entity = await session.scalar(select(Entity).where(Entity.id == entity_id))
    if entity is not None:
        names |= entity_names(entity.id, entity.display_name, entity.attributes)
    login = entity_id.split(":", 1)[1]
    user = await session.scalar(select(User).where(User.id == login))
    if user is not None:
        names |= entity_names(f"user:{user.id}", user.display_name, {})
    names.update(
        await session.scalars(select(EntityAlias.alias).where(EntityAlias.entity_id == entity_id))
    )
    linked = set(await session.scalars(select(Edge.to_id).where(Edge.from_id == entity_id))) | set(
        await session.scalars(select(Edge.from_id).where(Edge.to_id == entity_id))
    )
    devices: list[tuple[str, frozenset[str]]] = []
    if linked:
        rows = await session.scalars(
            select(Entity)
            .where(Entity.id.in_(sorted(linked)), Entity.kind == EntityKind.DEVICE)
            .order_by(Entity.id)
        )
        for device in rows:
            device_names = entity_names(device.id, device.display_name, device.attributes)
            device_names.update(
                await session.scalars(
                    select(EntityAlias.alias).where(EntityAlias.entity_id == device.id)
                )
            )
            devices.append((device.id, frozenset(device_names)))
    return Subject(entity_id=entity_id, aliases=frozenset(names), devices=tuple(devices))


async def subject_among(session: AsyncSession, case_id: str, entity_ids: Sequence[str]) -> bool:
    row = (await session.execute(MATCH, {"case_id": case_id, "ids": list(entity_ids)})).first()
    return bool(row is not None and row.in_entities)


async def earlier_cases(session: AsyncSession, case_id: str) -> list[str]:
    """The other cases with the same keyed hash of the subject, opened before (0050)."""
    row = (await session.execute(MATCH, {"case_id": case_id, "ids": []})).first()
    return [] if row is None else [str(c) for c in row.earlier_cases or []]


async def _bisect(session: AsyncSession, case_id: str, candidates: Sequence[str]) -> str | None:
    if not candidates or not await subject_among(session, case_id, candidates):
        return None
    pool = list(candidates)
    while len(pool) > 1:
        half = pool[: len(pool) // 2]
        pool = half if await subject_among(session, case_id, half) else pool[len(pool) // 2 :]
    return pool[0]


async def candidates_of(session: AsyncSession, ticket_ids: Sequence[str]) -> list[str]:
    """The user entities the case and its trigger reference: signals and activity."""
    found: set[str] = set()
    for refs in await session.scalars(
        select(Signal.entity_refs).where(Signal.ticket_id.in_(ticket_ids))
    ):
        found.update(r for r in refs if isinstance(r, str) and r.startswith("user:"))
    found.update(
        r
        for r in await session.scalars(
            select(ActivityEntry.entity_ref).where(
                ActivityEntry.ticket_id.in_(ticket_ids), ActivityEntry.entity_ref.like("user:%")
            )
        )
        if r is not None
    )
    return sorted(found)


async def resolve_subject(
    session: AsyncSession, case_id: str, near: Sequence[str] = ()
) -> str | None:
    """The subject's user entity id, found with ``insider_subject_match`` (system scope by
    the caller): the user entities of ``near`` (the case and its trigger) first, then every
    user entity. ``None`` once the retention sweep deleted the link."""
    first = await candidates_of(session, near) if near else []
    found = await _bisect(session, case_id, first)
    if found is not None:
        return found
    users = list(
        await session.scalars(
            select(Entity.id).where(Entity.kind == EntityKind.USER).order_by(Entity.id)
        )
    )
    users += [f"user:{u}" for u in await session.scalars(select(User.id).order_by(User.id))]
    return await _bisect(session, case_id, sorted(set(users) - set(first)))


async def pseudonymiser(
    session: AsyncSession, case_id: str, pseudonym: SubjectPseudonym, near: Sequence[str] = ()
) -> Pseudonymiser:
    """The case's serializer (system scope by the caller)."""
    entity_id = await resolve_subject(session, case_id, near)
    if entity_id is None:
        return Pseudonymiser.build(pseudonym, None)
    return Pseudonymiser.build(pseudonym, await directory_subject(session, entity_id))
