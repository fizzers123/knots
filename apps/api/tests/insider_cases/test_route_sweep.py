"""AN-022 (stop point 3, option B): one closed door. Every generic contract route that reaches
a ticket (by ``{ticketId}``, or through a signal or an attachment of it) answers an insider
case exactly as a ticket that does not exist: 404, to every caller, the owning team, a reveal
holder and the auditor included. A case's content leaves only through the routes of
:data:`ALLOWLIST`, the ``insider_cases`` tag (the pseudonymising serializer) and the
``legal_holds`` tag (ids and dates only). A new ticket-bound route is swept automatically,
so it fails here until it refuses an insider case too."""

import hashlib
import uuid
from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_compliance.privacy.active import use_privacy
from vibesoar_compliance.privacy.compiler import compile_baseline as privacy_baseline
from vibesoar_contracts.activity import AttachmentKind, AttachmentMediaType, AttachmentScanStatus
from vibesoar_contracts.enums import ActivityKind, Classification
from vibesoar_contracts.fixtures import VALID
from vibesoar_contracts.routes import ROUTES, Route
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.models import ActivityEntry, CommentAttachment, Signal
from vibesoar_db.rls import system_writes

from .conftest import SUBJECT, Caller, open_case, world

ALLOWLIST = frozenset({"insider_cases", "legal_holds"})
"""The tags whose routes may answer for an insider case."""
NOWHERE = "SEC-INC-99999"
"""A ticket id that does not exist: the answer an insider case must equal."""
ROLE_FIRST = frozenset(
    {
        "decideAccessReviewItem",
        "getAccessReview",
        "listIdentityActionRuns",
        "listLakehouseHuntTemplates",
        "listLakehouseHunts",
        "runLakehouseHunt",
        "correctBreachDiscoveredAt",
        "createBreachDraft",
        "decideBreachDiscoveredAt",
        "createBreachNotice",
        "decideBreachDraft",
        "decideBreachNotice",
        "decideBreachSignOff",
        "getBreachAssessment",
        "getBreachDiscovery",
        "giveBreachDelayReason",
        "listBreachDrafts",
        "listBreachNotices",
        "recordBreachNoticeSent",
        "requestBreachSignOff",
        "updateBreachAssessment",
    }
)
"""Routes that refuse a caller without the role (403) before they look at any ticket: for
them an insider case and a missing ticket get the same 403 (checked), never 2xx. AN-013's
breach routes refuse a caller without a ``data_breach`` right first; a DPO who passes that
check reaches tickets only through ``tickets.load`` (the closed door)."""
VALUES = {"regimeId": "finma", "tagId": "insider", "draftId": None, "noticeId": None}


@pytest.fixture(autouse=True)
def _limits_for_the_sweep(monkeypatch: pytest.MonkeyPatch) -> None:
    """The sweep sends a few hundred writes from one address in a minute: the address and
    user limits of NFR-11 would answer 429 before the route did (they are tested elsewhere)."""
    for name in ("MUTATIONS_PER_WINDOW", "MUTATIONS_PER_ADDRESS_PER_WINDOW"):
        monkeypatch.setenv(f"VIBESOAR_SECURITY_RATE_LIMIT_{name}", "100000")


def _swept() -> list[Route]:
    return [r for r in ROUTES if "{ticketId}" in r.path and r.tag not in ALLOWLIST]


def _path(route: Route, ticket_id: str, ids: dict[str, str]) -> str:
    path = route.path.replace("{ticketId}", ticket_id)
    for name in route.path_params:
        if name == "ticketId":
            continue
        value = ids.get(name) or VALUES.get(name) or str(uuid.uuid4())
        path = path.replace("{" + name + "}", value)
    return path


def _body(route: Route) -> object | None:
    if route.body is None:
        return None
    examples = next((v for k, v in VALID.items() if k is route.body), None)
    assert examples, f"{route.operation_id}: no valid example of {route.body.__name__}"
    return examples[0]


async def _call(client: httpx.AsyncClient, route: Route, path: str) -> httpx.Response:
    body = _body(route)
    if body is None:
        return await client.request(route.method, path)
    return await client.request(route.method, path, json=body)


async def _evidence(session: AsyncSession, case_id: str) -> dict[str, str]:
    """A signal, a comment and a file of the case, so the routes by their ids are swept too
    (``getAttachment`` with a real file of the case, AN-061)."""
    signal_id = uuid.uuid4()
    entry_id = uuid.uuid4()
    attachment_id = uuid.uuid4()
    async with system_writes(session):
        session.add(
            Signal(
                id=signal_id,
                source_id="dlp-gateway",
                external_id="dlp-sweep-0001",
                kind=SignalKind.ALERT,
                severity=SignalSeverity.HIGH,
                title="Linked to the case",
                observed_at=datetime(2026, 11, 1, tzinfo=UTC),
                received_at=datetime(2026, 11, 1, tzinfo=UTC),
                entity_refs=[SUBJECT],
                ticket_id=case_id,
                disposition=SignalDisposition.CORRELATED,
                classification=Classification.CONFIDENTIAL,
            )
        )
        session.add(
            ActivityEntry(
                id=entry_id,
                ticket_id=case_id,
                kind=ActivityKind.COMMENT,
                actor_id="pfrei",
                text_md="Subject A",
                classification=Classification.CID,
                created_at=datetime(2026, 11, 1, tzinfo=UTC),
            )
        )
        await session.flush()
        content = b"%PDF-1.4\n%sweep\n"
        session.add(
            CommentAttachment(
                id=attachment_id,
                ticket_id=case_id,
                entry_id=entry_id,
                file_name="sweep.pdf",
                media_type=AttachmentMediaType.PDF,
                kind=AttachmentKind.DOCUMENT,
                size_bytes=len(content),
                sha256=hashlib.sha256(content).hexdigest(),
                scan_status=AttachmentScanStatus.SCANNING,
                content=content,
                created_by="pfrei",
            )
        )
        await session.flush()
        await session.execute(
            text("UPDATE comment_attachments SET scan_status = 'clean' WHERE id = :i"),
            {"i": attachment_id},
        )
    return {
        "signalId": str(signal_id),
        "entryId": str(entry_id),
        "attachmentId": str(attachment_id),
    }


async def test_every_generic_ticket_route_answers_an_insider_case_as_nothing(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Each answer is a 404, or (for a route that checks the caller's role before any ticket)
    the very answer a ticket that does not exist gets: no oracle either way."""
    routes = _swept()
    assert len(routes) > 40, "the sweep finds the generic ticket-bound routes"
    names = {r.operation_id for r in routes}
    assert {"getTicket", "updateTicket", "transitionTicket", "listActivity"} <= names
    with world():
        opened = await open_case(client, caller)
        assert opened.status_code == 201, opened.text
        case_id = opened.json()["ticketId"]
        ids = await _evidence(session, case_id)
        leaks: list[tuple[str, str, int, int]] = []
        role_first: set[str] = set()
        for who in ("pfrei", "irt2", "aweber", "rkeller", "ylang"):
            for route in routes:
                caller.use(who)
                answered = await _call(client, route, _path(route, case_id, ids))
                nothing = await _call(client, route, _path(route, NOWHERE, ids))
                same = (answered.status_code, answered.json().get("details", {}).get("reason")) == (
                    nothing.status_code,
                    nothing.json().get("details", {}).get("reason"),
                )
                if answered.status_code >= 400 and answered.status_code != 404 and same:
                    role_first.add(route.operation_id)
                    continue
                if answered.status_code != 404 or not same:
                    leaks.append(
                        (who, route.operation_id, answered.status_code, nothing.status_code)
                    )
        assert leaks == [], "\n".join(map(str, leaks))
        assert role_first <= ROLE_FIRST, role_first - ROLE_FIRST

        for who in ("pfrei", "aweber"):
            caller.use(who)
            missing = uuid.uuid4()
            for suffix in ("", "/raw"):
                linked = await client.get(f"/signals/{ids['signalId']}{suffix}")
                nothing = await client.get(f"/signals/{missing}{suffix}")
                assert linked.status_code >= 400, (who, suffix, linked.text)
                assert (linked.status_code, linked.json().get("details")) == (
                    nothing.status_code,
                    nothing.json().get("details"),
                ), (who, suffix)
            listed = await client.get("/signals", params={"ticketId": case_id})
            assert listed.status_code in {200, 403}, listed.text
            if listed.status_code == 200:
                assert listed.json()["items"] == []


async def test_the_delay_reason_route_answers_an_insider_case_as_nothing(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """AN-081: the sweep above meets every breach route at 503 ``privacy_config_unavailable``
    (no ``privacy`` version in the insider world), the same answer for a case and for a
    ticket that does not exist. With the ``privacy`` baseline in force,
    ``giveBreachDelayReason`` reaches the ticket and answers a case 404, exactly as a ticket
    that does not exist, to every caller."""
    [route] = [r for r in ROUTES if r.operation_id == "giveBreachDelayReason"]
    with world(), use_privacy(privacy_baseline()):
        opened = await open_case(client, caller)
        assert opened.status_code == 201, opened.text
        case_id = opened.json()["ticketId"]
        for who in ("pfrei", "irt2", "aweber", "rkeller", "ylang"):
            caller.use(who)
            answered = await _call(client, route, _path(route, case_id, {}))
            nothing = await _call(client, route, _path(route, NOWHERE, {}))
            assert (answered.status_code, nothing.status_code) == (404, 404), who
            assert answered.json().get("details") == nothing.json().get("details"), who


async def test_no_generic_route_creates_an_insider_case(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        for who in ("pfrei", "hbaer", "ylang"):
            caller.use(who)
            created = await client.post(
                "/tickets",
                json={
                    "type": "insider_case",
                    "title": "Insider risk case",
                    "priority": "medium",
                    "assignmentGroupId": "insider-risk",
                    "classification": "cid",
                },
            )
            assert created.status_code in {403, 422}, (who, created.text)


NO_CASE = "SEC-ITP-99999"
"""A case id that does not exist: the answer a case must equal for whoever reads none of it."""
NON_READERS = ("tadmin", "nmarti", "hr-outsider", "hbaer", "rkeller")
"""Nobody of these reads the case (``rkeller`` and ``hbaer`` see at most the stub)."""


async def test_the_case_routes_answer_a_non_reader_as_a_case_that_does_not_exist(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The closed door of the module's own routes (AN-044 included): every ``insider_cases``
    route by ``{ticketId}`` answers a person who reads nothing of the case exactly as a case
    that does not exist. No route of the tag refuses by role first (``ROLE_FIRST``). A real
    file of the case (AN-061) is among them: its download answers a non-reader as nothing.
    The stub is the SOC's to read (IR3)."""
    routes = [r for r in ROUTES if r.tag == "insider_cases" and "{ticketId}" in r.path]
    names = {r.operation_id for r in routes}
    assert {
        "requestInsiderStartApproval",
        "decideInsiderStartApproval",
        "downloadInsiderCaseFile",
    } <= names
    assert not names & ROLE_FIRST
    with world():
        opened = await open_case(
            client,
            caller,
            trigger={
                "kind": "whistleblowing_report",
                "reference": "WB-2026-0007",
                "summary": "A whistleblowing report names the person; the report stays there.",
            },
        )
        assert opened.status_code == 201, opened.text
        case_id = opened.json()["ticketId"]
        asked = await client.post(f"/insider-cases/{case_id}/start-approvals")
        assert asked.status_code == 201, asked.text
        files = await _evidence(session, case_id)
        ids = {"approvalId": asked.json()["id"], "attachmentId": files["attachmentId"]}
        leaks: list[tuple[str, str, int, int]] = []
        for who in NON_READERS:
            caller.use(who)
            for route in routes:
                soc_reads_the_stub = route.operation_id == "getInsiderCaseStub" and who == "rkeller"
                if soc_reads_the_stub:
                    continue
                answered = await _call(client, route, _path(route, case_id, ids))
                nothing = await _call(client, route, _path(route, NO_CASE, ids))
                pair = (answered.status_code, answered.json().get("details", {}).get("reason"))
                if answered.status_code != 404 or pair != (
                    nothing.status_code,
                    nothing.json().get("details", {}).get("reason"),
                ):
                    leaks.append(
                        (who, route.operation_id, answered.status_code, nothing.status_code)
                    )
        assert leaks == [], "\n".join(map(str, leaks))
