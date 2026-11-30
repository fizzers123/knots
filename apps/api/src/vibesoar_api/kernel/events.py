"""Domain events go to the outbox in the same transaction as the change.

The activity writer (VS-014) and the audit writer (VS-012) consume them, so every
mutation yields exactly one activity entry and one audit record.

**Active roles on every record (LV-040 R6).** The session middleware binds the caller and
the roles they work in now (:func:`bind_actor`). Before every flush in this process, each
new outbox event whose ``actor_id`` is that caller gets ``actorRoles`` (sorted role ids)
in its payload, whichever module wrote it, so the audit record shows the roles at that
moment. The value is always overwritten, so no module can claim other roles, and an
event of another actor written during the request loses any ``actorRoles`` it brought.
Events of other actors (KNOTS itself, a sweep) and of processes without a request (the
worker) carry none; background authority checks eligibility, not activation (R5).

**The RBAC version on every record (ADR 0017, CF-001).** A second ``before_flush`` hook
writes ``policyVersion``, the RBAC version in force (:func:`current_policy_version`), on
**every** new outbox event of a flush that runs inside a request or task, whoever the
event's actor is, so every audit record a request writes names the rules that decided it.
It is always overwritten, so no module can claim another version. A request or task is
recognised by a bound version (:func:`bind_policy_version`, which CF-021's per-request
snapshot and the worker's tasks call) or a bound caller (:func:`bind_actor`, the session
middleware). Until the API loads versioned rules (CF-021) the version is ``"code"``: the
rule tables of ``vibesoar_policy``. Flushes outside both (a test calling a service
directly, a sign-in before its session exists) are left as they are until CF-021 binds
the version for every request and task.

The hooks see ORM objects only: in the API, outbox events are written with
``session.add`` (``emit``), never with a Core ``insert(OutboxEvent)`` (review RR-4;
``apps/api/tests/kernel/test_outbox_writes.py`` keeps it so).
"""

from collections.abc import Iterable
from contextvars import ContextVar, Token
from dataclasses import dataclass

from pydantic import JsonValue
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session, UOWTransaction

from vibesoar_contracts.config import CODE_POLICY_VERSION, POLICY_VERSION_KEY
from vibesoar_db.models import OutboxEvent

ACTOR_ROLES_KEY = "actorRoles"


@dataclass(frozen=True)
class RequestActor:
    user_id: str
    roles: tuple[str, ...]


_ACTOR: ContextVar[RequestActor | None] = ContextVar("vibesoar_request_actor", default=None)


def bind_actor(user_id: str, roles: Iterable[str]) -> Token[RequestActor | None]:
    """Bind the request's caller; reset with :func:`unbind_actor` and the token."""
    return _ACTOR.set(RequestActor(user_id, tuple(sorted(roles))))


def unbind_actor(token: Token[RequestActor | None]) -> None:
    _ACTOR.reset(token)


def current_actor() -> RequestActor | None:
    return _ACTOR.get()


def _stamp_actor_roles(session: Session, _: UOWTransaction, __: object) -> None:
    actor = _ACTOR.get()
    if actor is None:
        return
    for obj in session.new:
        if not isinstance(obj, OutboxEvent):
            continue
        payload: dict[str, object] = dict(obj.payload or {})
        if obj.actor_id == actor.user_id:
            payload[ACTOR_ROLES_KEY] = list(actor.roles)
        elif payload.pop(ACTOR_ROLES_KEY, None) is None:
            continue
        obj.payload = payload


if not event.contains(Session, "before_flush", _stamp_actor_roles):
    event.listen(Session, "before_flush", _stamp_actor_roles)


_POLICY_VERSION: ContextVar[str | None] = ContextVar("vibesoar_policy_version", default=None)


def bind_policy_version(version: str) -> Token[str | None]:
    """Bind the RBAC version a request (or task) decides with; reset with
    :func:`unbind_policy_version` and the token. CF-021 binds it once per request."""
    return _POLICY_VERSION.set(version)


def unbind_policy_version(token: Token[str | None]) -> None:
    _POLICY_VERSION.reset(token)


def current_policy_version() -> str:
    """The bound version, else ``"code"`` (the rule tables of ``vibesoar_policy``)."""
    return _POLICY_VERSION.get() or CODE_POLICY_VERSION


def _stamp_policy_version(session: Session, _: UOWTransaction, __: object) -> None:
    if _POLICY_VERSION.get() is None and _ACTOR.get() is None:
        return
    version = current_policy_version()
    for obj in session.new:
        if not isinstance(obj, OutboxEvent):
            continue
        payload: dict[str, object] = dict(obj.payload or {})
        if payload.get(POLICY_VERSION_KEY) == version:
            continue
        payload[POLICY_VERSION_KEY] = version
        obj.payload = payload


if not event.contains(Session, "before_flush", _stamp_policy_version):
    event.listen(Session, "before_flush", _stamp_policy_version)


def emit(
    session: AsyncSession,
    *,
    event_type: str,
    aggregate_type: str,
    aggregate_id: str,
    actor_id: str | None,
    payload: dict[str, JsonValue] | None = None,
) -> None:
    """Queue a domain event such as ``ticket.transitioned``. Never put secrets or CID in it."""
    session.add(
        OutboxEvent(
            event_type=event_type,
            aggregate_type=aggregate_type,
            aggregate_id=aggregate_id,
            actor_id=actor_id,
            payload=dict(payload or {}),
        )
    )
