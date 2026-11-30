"""AN-107: an approval's note follows its ticket's masked title and description.

S. Kaufmann (cid-cleared, works the SOC queue) asks to disable an account on the ``cid``
incident SEC-INC-47702; P. Frei (an approver cleared ``cid``) rejects it with a note that
repeats what the incident is about. M. Steiner, an approver cleared ``cid`` who is not
involved, lists the decided approvals: he may see the step (he could decide such steps),
but the incident's title is masked for him, so the note keeps the marker and
``maskedFields`` names it. P. Frei reads his own note; S. Kaufmann reads everything as
before, with an empty ``maskedFields``.
"""

from typing import Final

import httpx
import pytest
import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.approvals import Approval, ApprovalMaskedField
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import Classification, Role
from vibesoar_policy import CID_MASK

from .conftest import CID_INCIDENT, Caller, _principal, outbox_count, outbox_since

NOTE: Final = "Client Example Holding's mandate is under review; not this account."
REQUESTER: Final = _principal(
    "skaufmann", Role.INCIDENT_RESPONDER, groups=("soc-l2",), clearance=Classification.CID
)
DECIDER: Final = _principal(
    "pfrei", Role.APPROVER, groups=("ciso-office",), clearance=Classification.CID
)
OUTSIDER: Final = _principal(
    "msteiner", Role.APPROVER, groups=("finance",), clearance=Classification.CID
)


async def _rejected_with_note(client: httpx.AsyncClient, caller: Caller) -> str:
    caller.principal = REQUESTER
    run = await client.post(
        f"/tickets/{CID_INCIDENT}/action-runs",
        json={
            "actionId": "fake.disable_account",
            "params": {},
            "dryRun": False,
            "idempotencyKey": "an107-note-0001",
        },
    )
    assert run.status_code == 202, run.text
    run_id = str(run.json()["id"])
    pending = Page[Approval].model_validate((await client.get("/approvals")).json())
    (approval,) = [a for a in pending.items if a.subject_id == run_id]
    caller.principal = DECIDER
    decided = await client.post(
        f"/approvals/{approval.id}/decision", json={"decision": "reject", "note": NOTE}
    )
    assert decided.status_code == 200, decided.text
    assert Approval.model_validate(decided.json()).note == NOTE
    return run_id


async def _decided(client: httpx.AsyncClient, run_id: str) -> tuple[Approval, str]:
    response = await client.get("/approvals", params={"pending": "false"})
    assert response.status_code == 200, response.text
    page = Page[Approval].model_validate(response.json())
    (approval,) = [a for a in page.items if a.subject_id == run_id]
    return approval, response.text


async def test_a_decider_without_need_to_know_reads_the_marker(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    run_id = await _rejected_with_note(client, caller)
    caller.principal = OUTSIDER
    before = await outbox_count(session)
    with structlog.testing.capture_logs() as logs:
        approval, raw = await _decided(client, run_id)

    assert approval.note == CID_MASK
    assert approval.masked_fields == [ApprovalMaskedField.NOTE]
    assert approval.approver_id == "pfrei"
    assert NOTE not in raw
    assert NOTE not in repr(logs)
    assert all(NOTE not in repr(e.payload) for e in await outbox_since(session, before))


@pytest.mark.parametrize("reader", ["requester", "decider"])
async def test_a_cleared_reader_and_the_decider_read_the_note(
    client: httpx.AsyncClient, caller: Caller, reader: str
) -> None:
    run_id = await _rejected_with_note(client, caller)
    caller.principal = REQUESTER if reader == "requester" else DECIDER
    approval, raw = await _decided(client, run_id)

    assert approval.note == NOTE
    assert approval.masked_fields == []
    assert '"maskedFields":[]' in raw.replace(" ", "")
