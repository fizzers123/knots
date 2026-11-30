"""Outbox events of the API are ORM objects, so ``actorRoles`` is always stamped (RR-4).

The ``before_flush`` hook of ``vibesoar_api.kernel.events`` sees ``session.new`` only; a
Core ``insert(OutboxEvent)`` would bypass it and leave the audit record without the
caller's active roles.
"""

import re
from pathlib import Path

from sqlalchemy.orm import Session, UOWTransaction

from vibesoar_api.kernel.events import ACTOR_ROLES_KEY, _stamp_actor_roles, bind_actor, unbind_actor
from vibesoar_db.models import OutboxEvent

SRC = Path(__file__).resolve().parents[2] / "src" / "vibesoar_api"
CORE_INSERT = re.compile(r"\binsert\(\s*(?:db\.|models\.)?OutboxEvent\b")


def test_no_core_inserts_into_the_outbox() -> None:
    offenders = [
        str(path.relative_to(SRC))
        for path in SRC.rglob("*.py")
        if CORE_INSERT.search(
            path.read_text(encoding="utf-8").replace("``insert(OutboxEvent)``", "")
        )
    ]
    assert offenders == []


def _event(actor: str | None, payload: dict[str, object]) -> OutboxEvent:
    return OutboxEvent(
        event_type="probe.changed",
        aggregate_type="probe",
        aggregate_id="1",
        actor_id=actor,
        payload=payload,
    )


def test_actor_roles_are_always_overwritten_and_never_claimed_for_others() -> None:
    session = Session()
    own = _event("rkeller", {ACTOR_ROLES_KEY: ["platform_admin"], "x": 1})
    other = _event("vibesoar", {ACTOR_ROLES_KEY: ["auditor"]})
    untouched = _event(None, {"y": 2})
    session.add_all([own, other, untouched])
    token = bind_actor("rkeller", ["employee", "analyst_l2"])
    try:
        _stamp_actor_roles(session, UOWTransaction(session), None)
    finally:
        unbind_actor(token)
    assert own.payload == {ACTOR_ROLES_KEY: ["analyst_l2", "employee"], "x": 1}
    assert other.payload == {}
    assert untouched.payload == {"y": 2}
