"""``policyVersion`` on every outbox event a worker job writes (ADR 0017, G10).

The API's kernel hook does this for requests; the worker has no kernel, so this
``before_flush`` hook does it for jobs. Inside a job's snapshot (``core.context``) every
new outbox event gets the snapshot's label, always overwritten, so no module can claim
another version. Outside a snapshot (the loader itself, a test calling a service
directly) nothing is changed.
"""

from sqlalchemy import event
from sqlalchemy.orm import Session

from vibesoar_contracts.config import POLICY_VERSION_KEY
from vibesoar_db.models import OutboxEvent
from vibesoar_worker.config.core.context import current_snapshot


def stamp_policy_version(session: Session, *_: object) -> None:
    """``before_flush(session, flush_context, instances)``."""
    snapshot = current_snapshot()
    if snapshot is None:
        return
    label = snapshot.label
    for obj in session.new:
        if not isinstance(obj, OutboxEvent):
            continue
        payload: dict[str, object] = dict(obj.payload or {})
        if payload.get(POLICY_VERSION_KEY) == label:
            continue
        payload[POLICY_VERSION_KEY] = label
        obj.payload = payload


def install() -> None:
    if not event.contains(Session, "before_flush", stamp_policy_version):
        event.listen(Session, "before_flush", stamp_policy_version)
