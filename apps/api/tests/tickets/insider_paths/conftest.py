"""AN-023 test world: AN-022's insider world (``tests/insider_cases/conftest.py``: a throwaway
database, the demo's insider ``rbac`` version, ``insider`` version 1, the DLP story
``SEC-INC-48198`` about ``user:u10227``), plus an opened, investigated case with evidence
that names the subject and an active reveal, and **a reader with every other right**.

``omni`` holds every business role, the case roles, ``platform_admin``, every team of the
world (the owning team ``insider-risk`` with the topic ``insider`` among them), the grant
``need-to-know:hr``, clearance ``cid``, and is a named reader of the case's active reveal.
If any path leads ``omni`` from the person to the case, it leads anyone there.

AN-022's world is reused, never copied: its test package ``insider_cases`` sits beside
``tickets`` under ``apps/api/tests`` (the root mypy sees too), which pytest's importlib mode
does not put on the path, so ``TESTS`` is added to it.
"""

import sys
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.kernel.principal import Principal
from vibesoar_audit.writer import append_all
from vibesoar_contracts.enums import ActivityKind, Classification, Role
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.models import ActivityEntry, GroupMember, Signal, User
from vibesoar_db.rls import system_writes

TESTS = str(Path(__file__).resolve().parents[2])
if TESTS not in sys.path:
    sys.path.append(TESTS)

from insider_cases.conftest import (  # noqa: E402, F401 fixtures of AN-022's world
    DEVICE,
    DLP,
    MEMBERS,
    PRINCIPALS,
    REASON,
    SUBJECT,
    SUBJECT_ALIASES,
    Caller,
    app,
    caller,
    client,
    database_url,
    frozen_now,
    open_case,
    session,
    subject_keys,
    system,
    world,
)

__all__ = [
    "CASE_READERS",
    "DEVICE",
    "DLP",
    "OMNI",
    "READERS",
    "SUBJECT",
    "SUBJECT_ALIASES",
    "Caller",
    "Opened",
    "no_case_in",
    "open_revealed",
    "system",
    "use",
    "world",
]

OMNI = Principal(
    user_id="omni",
    display_name="Omni",
    roles=frozenset(Role) - {Role.EMPLOYEE},
    group_ids=frozenset(MEMBERS),
    max_classification=Classification.CID,
    grants=frozenset({"need-to-know:hr"}),
)
"""Every right but the path: all business and case roles, every team, ``hr``, ``cid``."""
READERS = ("omni", "pfrei", "irt2", "irt3", "aweber", "rkeller", "hbaer", "ylang", "tadmin")
"""The owning team (``irt2`` holds the reveal), the auditor, SOC L2, HR, Legal, the admin."""
CASE_READERS = frozenset({"omni", "pfrei", "irt2", "irt3", "aweber"})
"""Who reads the case itself (level ``case`` or ``identity``) once the reveal is decided."""


def use(calling: Caller, who: str) -> None:
    calling.principal = OMNI if who == "omni" else PRINCIPALS[who]


@dataclass(frozen=True)
class Opened:
    case_id: str
    signal_id: str
    entry_id: str


async def _omni_in_directory(db: AsyncSession) -> None:
    async with system_writes(db):
        db.add(
            User(
                id="omni",
                display_name="Omni",
                roles=sorted(r.value for r in OMNI.roles),
                clearance=Classification.CID,
                group_ids=sorted(OMNI.group_ids),
            )
        )
        await db.flush()
        db.add_all(GroupMember(group_id=g, user_id="omni") for g in sorted(OMNI.group_ids))
        await db.flush()


async def _evidence(db: AsyncSession, case_id: str) -> tuple[str, str]:
    """A signal and a system note of the case that name the subject: what a path from the
    person would follow if it did not leave the case out."""
    signal_id, entry_id = uuid.uuid4(), uuid.uuid4()
    async with system_writes(db):
        db.add(
            Signal(
                id=signal_id,
                source_id="dlp-gateway",
                external_id="dlp-an023-0001",
                kind=SignalKind.ALERT,
                severity=SignalSeverity.HIGH,
                title="Evidence of the case",
                observed_at=datetime(2026, 11, 1, tzinfo=UTC),
                received_at=datetime(2026, 11, 1, tzinfo=UTC),
                entity_refs=[SUBJECT],
                ticket_id=case_id,
                disposition=SignalDisposition.CORRELATED,
                classification=Classification.CONFIDENTIAL,
            )
        )
        db.add(
            ActivityEntry(
                id=entry_id,
                ticket_id=case_id,
                kind=ActivityKind.SYSTEM,
                actor_id="pfrei",
                text_md="Subject A",
                entity_ref=SUBJECT,
                classification=Classification.CONFIDENTIAL,
                created_at=datetime(2026, 11, 1, tzinfo=UTC),
            )
        )
        await db.flush()
    return str(signal_id), str(entry_id)


async def _decide(http: httpx.AsyncClient, calling: Caller, path: str, who: str) -> None:
    use(calling, who)
    decided = await http.post(
        path, json={"decision": "approve", "note": "Proportionate to the trigger."}
    )
    assert decided.status_code == 200, (who, decided.text)


async def open_revealed(http: httpx.AsyncClient, calling: Caller, db: AsyncSession) -> Opened:
    """The case about ``user:u10227`` from the DLP incident, investigated, with evidence and
    a reveal to ``irt2`` and ``omni`` that HR and Legal approved; the events consumed into
    activity and audit records. Call inside :func:`world`."""
    await _omni_in_directory(db)
    calling.now = frozen_now()
    opened = await open_case(http, calling)
    assert opened.status_code == 201, opened.text
    case_id = str(opened.json()["ticketId"])
    started = await http.post(f"/insider-cases/{case_id}/investigation")
    assert started.status_code == 200, started.text
    requested = await http.post(
        f"/insider-cases/{case_id}/reveals",
        json={"reason": REASON, "readers": ["irt2", "omni"], "durationDays": 14},
    )
    assert requested.status_code == 201, requested.text
    decision = f"/insider-cases/{case_id}/reveals/{requested.json()['id']}/decision"
    await _decide(http, calling, decision, "hbaer")
    await _decide(http, calling, decision, "ylang")
    signal_id, entry_id = await _evidence(db, case_id)
    await process_pending(db, limit=1000)
    await db.run_sync(lambda s: append_all(s))
    use(calling, "omni")
    subject = await http.get(f"/insider-cases/{case_id}/subject")
    assert subject.status_code == 200, "omni holds the reveal: every right, the identity too"
    return Opened(case_id=case_id, signal_id=signal_id, entry_id=entry_id)


def no_case_in(text: str, case_id: str) -> bool:
    """Neither the case's id nor any insider case id is in ``text``."""
    return case_id not in text and "SEC-ITP-" not in text
