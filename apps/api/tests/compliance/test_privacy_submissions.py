"""AN-011 (ADR 0028 PD5): the privacy regimes on a ``data_breach`` ticket through the API.

The app serves the shipped regimes plus demo version 2's three privacy regimes, and
decides under the demo's next ``rbac`` version (``config/rbac/next/``, AN-010): without it
nobody reads a breach (NFR-04). Every clock is frozen (``caller.now``), every anchor fixed.

- the FADP target is labelled ``target`` in the answers, the GDPR Art. 33 notification is
  a legal deadline (``kind`` left out: ``statutory``);
- a privacy submission needs an approved draft (``409 draft_not_approved``): AN-013's
  breach store answers the seam, and these breaches have no approved draft;
- a late ``statutory`` submission needs its reasons (``422 delay_reason_required``), which
  are stored, returned and hashed in the event, never written into it.
"""

from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path

import httpx
import pytest
from pydantic import JsonValue, TypeAdapter
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.breaches.store import BreachStore
from vibesoar_api.compliance import service
from vibesoar_api.compliance.privacy import (
    NoticeState,
    breach_records,
    use_breach_records,
)
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_compliance import BreachFacts
from vibesoar_contracts.breaches import BreachAssessmentContent, Jurisdiction
from vibesoar_contracts.compliance import (
    DeadlineDispensation,
    ObligationMaskedField,
    ReportingObligation,
    ReportingRegime,
)
from vibesoar_contracts.enums import Capability, Classification, Priority, Role, TicketType
from vibesoar_db.models import AssignmentGroup, GroupMember, Ticket, User
from vibesoar_db.models import ReportSubmission as SubmissionRow
from vibesoar_policy import CID_MASK
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.baseline import BASELINE
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_rbac
from vibesoar_policy.model import Resource

from .conftest import INCIDENT, Caller, make_principal, outbox_count, outbox_since

ROOT = Path(__file__).resolve().parents[4]
NEXT_RBAC = ROOT / "config" / "rbac" / "next"
V2 = ROOT / "config" / "compliance" / "demo-v2"
V3 = ROOT / "config" / "compliance" / "demo-v3"
CH_BREACH = "SEC-PDB-48301"
EU_BREACH = "SEC-PDB-48302"
AWARE = datetime(2026, 10, 27, 8, 0, tzinfo=UTC)
"""When each controller became aware: the GDPR notification is due at 10-30 08:00 UTC."""
DUE = AWARE + timedelta(hours=72)
OBLIGATIONS: TypeAdapter[list[ReportingObligation]] = TypeAdapter(list[ReportingObligation])
REGIMES: TypeAdapter[list[ReportingRegime]] = TypeAdapter(list[ReportingRegime])
APPLIES_EU = {
    "applies": True,
    "criteriaMet": ["controller-eu", "risk"],
    "rationale": "Client correspondence exfiltrated from the print provider.",
}
APPLIES_CH = {
    "applies": True,
    "criteriaMet": ["controller-ch", "high-risk"],
    "rationale": "Mailbox with invoices reachable with stolen session cookies.",
}


@cache
def next_rbac() -> CompiledRbac:
    return compile_rbac({p.stem: p.read_bytes() for p in sorted(NEXT_RBAC.glob("*.yaml"))})


@pytest.fixture(autouse=True)
def demo_rbac() -> Iterator[None]:
    """The next ``rbac`` version, which names ``data_breach`` and the DPO teams."""
    compiled = next_rbac()
    with use_policy(compiled.policy), use_attributes(compiled.attributes):
        yield


@pytest.fixture(autouse=True)
def privacy_regimes(data_dir: Path) -> None:
    """Demo version 2's regimes in the data directory the app under test serves, with demo
    version 3's documents over them (AN-051)."""
    for path in [*V2.glob("regime-*.yaml"), *V3.glob("regime-*.yaml")]:
        (data_dir / "regimes" / f"{path.stem.removeprefix('regime-')}.yaml").write_bytes(
            path.read_bytes()
        )


@pytest.fixture(autouse=True)
async def breaches(session: AsyncSession, caller: Caller) -> None:
    """Two breaches, one per controller, each worked by its DPO team, seeded as the owner
    like conftest's rows."""
    await session.execute(text("RESET ROLE"))
    session.add_all(
        [
            User(id="dpo-ch-1", display_name="Dpo-ch-1"),
            User(id="dpo-eu-1", display_name="Dpo-eu-1"),
            AssignmentGroup(id="dpo-ch", name="DPO Switzerland", capability=Capability.TICKETING),
            AssignmentGroup(id="dpo-eu", name="DPO EU", capability=Capability.TICKETING),
        ]
    )
    await session.flush()
    session.add_all(
        [
            GroupMember(group_id="dpo-ch", user_id="dpo-ch-1"),
            GroupMember(group_id="dpo-eu", user_id="dpo-eu-1"),
            Ticket(
                id=CH_BREACH,
                type=TicketType.DATA_BREACH,
                title="Mailbox reachable with stolen session cookies",
                state="assessing",
                priority=Priority.HIGH,
                classification=Classification.CONFIDENTIAL,
                assignment_group_id="dpo-ch",
                assignee_id="dpo-ch-1",
                parent_id=INCIDENT,
                discovered_at=AWARE,
                created_at=AWARE + timedelta(minutes=30),
            ),
            Ticket(
                id=EU_BREACH,
                type=TicketType.DATA_BREACH,
                title="Print spool files exfiltrated at the print provider",
                state="assessing",
                priority=Priority.HIGH,
                classification=Classification.CONFIDENTIAL,
                assignment_group_id="dpo-eu",
                assignee_id="dpo-eu-1",
                discovered_at=AWARE,
                created_at=AWARE + timedelta(minutes=30),
            ),
        ]
    )
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))
    as_dpo(caller, "eu")
    caller.now = AWARE + timedelta(days=5)


def as_dpo(caller: Caller, controller: str) -> None:
    """An ``approver`` of the controller's DPO team (``dpo-ch`` or ``dpo-eu``)."""
    caller.principal = make_principal(
        f"dpo-{controller}-1",
        Role.APPROVER,
        groups=(f"dpo-{controller}",),
        clearance=Classification.CONFIDENTIAL,
    )


class ApprovedDrafts:
    """A stand-in for AN-013's store: the drafts approved, by ticket, regime and rule."""

    def __init__(self, *approved: tuple[str, str, str]) -> None:
        self.approved = set(approved)
        self.asked: list[tuple[str, str, str]] = []

    async def has_approved_draft(
        self,
        session: AsyncSession,
        ticket: LoadedTicket,
        regime_id: str,
        rule_id: str,
        *,
        notice_rule: bool,
        approved_by: datetime | None = None,
    ) -> bool:
        """With ``approved_by``, an approved draft counts as approved long before any
        submission of these tests; the timing is AN-013's store's
        (``test_a_submission_dated_before_its_drafts_approval_is_refused``)."""
        del session, notice_rule
        if approved_by is not None:
            return (ticket.model.id, regime_id, rule_id) in self.approved
        self.asked.append((ticket.model.id, regime_id, rule_id))
        return (ticket.model.id, regime_id, rule_id) in self.approved

    async def notice_states(
        self, session: AsyncSession, tickets: Sequence[LoadedTicket]
    ) -> dict[str, NoticeState]:
        """No notice sent, no dispensation: every data-subject clock runs."""
        del session, tickets
        return {}

    def withholds_dispensation_time(
        self, principal: Principal, ticket: LoadedTicket, dispensation: DeadlineDispensation
    ) -> bool:
        """It knows no dispensation (AN-110); were one asked, it would be withheld."""
        del principal, ticket, dispensation
        return True

    async def breach_facts(self, session: AsyncSession, ticket: LoadedTicket) -> BreachFacts | None:
        del session
        if ticket.model.id != EU_BREACH:
            return None
        content = BreachAssessmentContent.model_validate(
            {"dataCategories": ["contact"], "riskRating": "risk", "rationaleMd": "Assessed."}
        )
        return BreachFacts("eu-subsidiary", Jurisdiction.LU, content, 1)


async def obligations(client: httpx.AsyncClient, ticket: str) -> dict[str, ReportingObligation]:
    response = await client.get(f"/tickets/{ticket}/reporting")
    assert response.status_code == 200, response.text
    return {o.regime_id: o for o in OBLIGATIONS.validate_python(response.json())}


RAW: TypeAdapter[list[dict[str, JsonValue]]] = TypeAdapter(list[dict[str, JsonValue]])


def rows(value: JsonValue) -> list[dict[str, JsonValue]]:
    return RAW.validate_python(value)


async def raw_deadlines(
    client: httpx.AsyncClient, ticket: str, regime: str
) -> dict[str, dict[str, JsonValue]]:
    """The deadlines of one obligation as the JSON answer has them, by rule id."""
    response = await client.get(f"/tickets/{ticket}/reporting")
    assert response.status_code == 200, response.text
    item = next(o for o in rows(response.json()) if o["regimeId"] == regime)
    return {str(d["ruleId"]): d for d in rows(item["deadlines"])}


async def decide(
    client: httpx.AsyncClient, ticket: str, regime: str, body: Mapping[str, object]
) -> None:
    response = await client.put(f"/tickets/{ticket}/reporting/{regime}/assessment", json=body)
    assert response.status_code == 200, response.text


async def submit(
    client: httpx.AsyncClient, ticket: str, regime: str, body: Mapping[str, object]
) -> httpx.Response:
    return await client.post(f"/tickets/{ticket}/reporting/{regime}/submissions", json=body)


def notification(at: datetime, **extra: object) -> dict[str, object]:
    return {
        "ruleId": "notification",
        "submittedAt": at.isoformat(),
        "authorityReference": "CNPD-DEMO-0001",
        **extra,
    }


async def test_a_breach_gets_the_privacy_regimes_only(client: httpx.AsyncClient) -> None:
    assert sorted(await obligations(client, EU_BREACH)) == [
        "fadp-art24",
        "gdpr-art33",
        "gdpr-art34",
    ]


async def test_the_fadp_target_is_labelled_target_in_the_answers(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    as_dpo(caller, "ch")
    fadp = await raw_deadlines(client, CH_BREACH, "fadp-art24")
    assert fadp["report"]["kind"] == "target"
    assert fadp["report"]["dueAt"] == "2026-10-30T08:00:00Z"
    gdpr = await raw_deadlines(client, CH_BREACH, "gdpr-art33")
    assert "kind" not in gdpr["notification"], "statutory, the default, is left out"
    regimes = {
        r.id: r for r in REGIMES.validate_python((await client.get("/reporting/regimes")).json())
    }
    assert {d.id: d.kind.value for d in regimes["fadp-art24"].deadlines} == {
        "report": "target",
        "follow_up": "target",
        "subjects": "target",
    }


async def test_the_deadline_overview_labels_each_kind(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    as_dpo(caller, "ch")
    await decide(client, CH_BREACH, "fadp-art24", APPLIES_CH)
    response = await client.get("/reporting/deadlines")
    assert response.status_code == 200, response.text
    mine = [i for i in rows(response.json()) if i["ticketId"] == CH_BREACH]
    report = next(i for i in mine if (i["regimeId"], i["ruleId"]) == ("fadp-art24", "report"))
    assert report["kind"] == "target"
    gdpr = next(i for i in mine if (i["regimeId"], i["ruleId"]) == ("gdpr-art33", "notification"))
    assert "kind" not in gdpr


async def test_the_assessment_suggests_the_regimes_through_the_seam(
    client: httpx.AsyncClient,
) -> None:
    before = await obligations(client, EU_BREACH)
    assert before["gdpr-art33"].assessment.suggestion is not None
    assert before["gdpr-art33"].assessment.suggestion.applies is False, (
        "no breach record, no assessment"
    )
    with use_breach_records(ApprovedDrafts()):
        after = await obligations(client, EU_BREACH)
    suggestion = after["gdpr-art33"].assessment.suggestion
    assert suggestion is not None
    assert (suggestion.applies, suggestion.criteria_met) == (True, ["controller-eu", "risk"])
    assert {link.ref for link in suggestion.evidence} == {EU_BREACH}


async def test_without_an_approved_draft_every_privacy_submission_is_refused(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The approved draft is AN-013's store; ``apps/api/tests/breaches`` drafts and
    approves."""
    assert isinstance(breach_records(), BreachStore)
    await decide(client, EU_BREACH, "gdpr-art33", APPLIES_EU)
    before = await outbox_count(session)
    response = await submit(client, EU_BREACH, "gdpr-art33", notification(DUE - timedelta(hours=1)))
    assert response.status_code == 409, response.text
    assert response.json()["details"]["reason"] == "draft_not_approved"
    as_dpo(caller, "ch")
    await decide(client, CH_BREACH, "fadp-art24", APPLIES_CH)
    fadp = {"ruleId": "report", "submittedAt": AWARE.isoformat(), "authorityReference": "FDPIC-1"}
    refused = await submit(client, CH_BREACH, "fadp-art24", fadp)
    assert refused.json()["details"]["reason"] == "draft_not_approved"
    assert await outbox_count(session) == before + 1, "only the FADP decision was recorded"
    stored = await session.scalars(select(SubmissionRow.id))
    assert list(stored) == []


async def test_an_approved_draft_for_another_rule_is_not_enough(client: httpx.AsyncClient) -> None:
    drafts = ApprovedDrafts((EU_BREACH, "gdpr-art33", "follow_up"))
    await decide(client, EU_BREACH, "gdpr-art33", APPLIES_EU)
    with use_breach_records(drafts):
        response = await submit(
            client, EU_BREACH, "gdpr-art33", notification(DUE - timedelta(hours=1))
        )
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "draft_not_approved"
    assert drafts.asked == [(EU_BREACH, "gdpr-art33", "notification")]


async def test_an_approved_draft_lets_a_timely_notification_through(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await decide(client, EU_BREACH, "gdpr-art33", APPLIES_EU)
    before = await outbox_count(session)
    with use_breach_records(ApprovedDrafts((EU_BREACH, "gdpr-art33", "notification"))):
        response = await submit(client, EU_BREACH, "gdpr-art33", notification(DUE))
    assert response.status_code == 201, response.text
    item = ReportingObligation.model_validate(response.json())
    (submission,) = item.submissions
    assert submission.delay_reason is None
    (event,) = await outbox_since(session, before)
    assert event.event_type == "reporting.submitted"
    assert event.payload["late"] is False
    assert "delayReasonSha256" not in event.payload


async def test_a_late_notification_without_reasons_is_refused(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await decide(client, EU_BREACH, "gdpr-art33", APPLIES_EU)
    due = (await obligations(client, EU_BREACH))["gdpr-art33"].deadlines[0]
    assert (due.rule_id, due.due_at) == ("notification", DUE)
    before = await outbox_count(session)
    with use_breach_records(ApprovedDrafts((EU_BREACH, "gdpr-art33", "notification"))):
        response = await submit(
            client, EU_BREACH, "gdpr-art33", notification(DUE + timedelta(seconds=1))
        )
    assert response.status_code == 422, response.text
    assert response.json()["details"] == {"field": "delayReason", "reason": "delay_reason_required"}
    assert await outbox_count(session) == before


async def test_without_a_draft_a_late_notification_names_the_missing_reasons_first(
    client: httpx.AsyncClient,
) -> None:
    await decide(client, EU_BREACH, "gdpr-art33", APPLIES_EU)
    response = await submit(client, EU_BREACH, "gdpr-art33", notification(DUE + timedelta(hours=2)))
    assert response.status_code == 422
    assert response.json()["details"]["reason"] == "delay_reason_required"


async def test_a_late_notification_with_its_reasons_is_recorded_and_the_text_stays_out(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    reason = "The processor's report reached the subsidiary only after the weekend."
    await decide(client, EU_BREACH, "gdpr-art33", APPLIES_EU)
    before = await outbox_count(session)
    with use_breach_records(ApprovedDrafts((EU_BREACH, "gdpr-art33", "notification"))):
        response = await submit(
            client,
            EU_BREACH,
            "gdpr-art33",
            notification(DUE + timedelta(hours=6), delayReason=reason),
        )
    assert response.status_code == 201, response.text
    (submission,) = ReportingObligation.model_validate(response.json()).submissions
    assert submission.delay_reason == reason
    row = await session.scalar(select(SubmissionRow).where(SubmissionRow.ticket_id == EU_BREACH))
    assert row is not None
    assert row.delay_reason == reason
    (event,) = await outbox_since(session, before)
    assert event.payload["late"] is True
    assert len(str(event.payload["delayReasonSha256"])) == 64
    assert reason not in str(event.payload)
    reloaded = (await obligations(client, EU_BREACH))["gdpr-art33"]
    assert reloaded.submissions[0].delay_reason == reason


async def test_a_late_target_needs_no_reasons(client: httpx.AsyncClient, caller: Caller) -> None:
    as_dpo(caller, "ch")
    await decide(client, CH_BREACH, "fadp-art24", APPLIES_CH)
    late = {
        "ruleId": "report",
        "submittedAt": (DUE + timedelta(days=1)).isoformat(),
        "authorityReference": "FDPIC-DEMO-0001",
    }
    with use_breach_records(ApprovedDrafts((CH_BREACH, "fadp-art24", "report"))):
        response = await submit(client, CH_BREACH, "fadp-art24", late)
    assert response.status_code == 201, response.text


async def test_a_late_finma_report_needs_its_reasons_and_still_no_draft(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """A late FINMA report needs the reasons for the delay, as every statutory deadline does
    (AN-051), and still no draft: the draft check stays with the privacy regimes."""
    caller.use("rkeller")
    finma = {"applies": True, "criteriaMet": ["successful-attack"], "rationale": "C2 reached."}
    await decide(client, INCIDENT, "finma", finma)
    late = {
        "ruleId": "initial",
        "submittedAt": "2026-10-29T09:00:00Z",
        "authorityReference": "FINMA-DEMO-0002",
    }
    refused = await submit(client, INCIDENT, "finma", late)
    assert refused.status_code == 422, refused.text
    assert refused.json()["details"] == {"field": "delayReason", "reason": "delay_reason_required"}
    reasons = {**late, "delayReason": "The criticality assessment took longer than planned."}
    response = await submit(client, INCIDENT, "finma", reasons)
    assert response.status_code == 201, response.text


async def test_a_later_phase_after_a_timely_notification_needs_no_reasons(
    client: httpx.AsyncClient,
) -> None:
    await decide(client, EU_BREACH, "gdpr-art33", APPLIES_EU)
    with use_breach_records(ApprovedDrafts((EU_BREACH, "gdpr-art33", "notification"))):
        first = await submit(
            client, EU_BREACH, "gdpr-art33", notification(DUE - timedelta(hours=3))
        )
        assert first.status_code == 201, first.text
        later = notification(DUE + timedelta(days=1), authorityReference="CNPD-DEMO-0002")
        response = await submit(client, EU_BREACH, "gdpr-art33", later)
    assert response.status_code == 201, response.text


async def test_under_the_shipped_rbac_nobody_reads_a_breachs_obligations(
    client: httpx.AsyncClient,
) -> None:
    """Deny by default (NFR-04): the tests above decide under the next ``rbac`` version."""
    with use_policy(BASELINE):
        response = await client.get(f"/tickets/{EU_BREACH}/reporting")
        refused = await submit(client, EU_BREACH, "gdpr-art33", notification(DUE))
    assert (response.status_code, refused.status_code) == (404, 404)


CID_BREACH = "SEC-PDB-48303"
CID_REASON = "The processor's report reached the subsidiary only after the weekend."


async def _cid_breach_with_a_late_notification(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A ``cid`` breach of the EU subsidiary, worked by ``dpo-eu-1`` (its assignee) and
    ``dpo-eu-2`` (same team), with a late GDPR notification and its reasons, seeded as the
    owner."""
    await session.execute(text("RESET ROLE"))
    session.add_all(
        [
            User(id="dpo-eu-2", display_name="Dpo-eu-2"),
            Ticket(
                id=CID_BREACH,
                type=TicketType.DATA_BREACH,
                title="Statements of named clients exfiltrated at the print provider",
                state="assessing",
                priority=Priority.HIGH,
                classification=Classification.CID,
                assignment_group_id="dpo-eu",
                assignee_id="dpo-eu-1",
                discovered_at=AWARE,
                created_at=AWARE + timedelta(minutes=30),
            ),
        ]
    )
    await session.flush()
    session.add(GroupMember(group_id="dpo-eu", user_id="dpo-eu-2"))
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))
    cid_dpo(caller, "dpo-eu-1")
    await decide(client, CID_BREACH, "gdpr-art33", APPLIES_EU)
    with use_breach_records(ApprovedDrafts((CID_BREACH, "gdpr-art33", "notification"))):
        response = await submit(
            client,
            CID_BREACH,
            "gdpr-art33",
            notification(DUE + timedelta(hours=6), delayReason=CID_REASON),
        )
    assert response.status_code == 201, response.text
    row = await session.scalar(select(SubmissionRow).where(SubmissionRow.ticket_id == CID_BREACH))
    assert row is not None
    assert row.delay_reason == CID_REASON, "stored in full, masked only when served"


def cid_dpo(caller: Caller, user_id: str) -> None:
    caller.principal = make_principal(
        user_id, Role.APPROVER, groups=("dpo-eu",), clearance=Classification.CID
    )


async def test_the_reasons_for_a_delay_are_masked_on_a_cid_breach_without_need_to_know(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """NFR-07: the reasons are free text, so on a ``cid`` breach they are served only with
    need-to-know (``cid.reveal``), like the rationale. Under the demo's next ``rbac``
    version only a member of the breach's DPO team with ``cid`` clearance holds
    ``cid.reveal`` on it (AN-046, ``revealByTicketType``), so the assignee and a colleague
    of the same DPO team without ``cid`` clearance and the auditor (who reads every
    breach, cleared for ``cid``) all get the mask, on a reload, and nowhere in the raw
    JSON. The masked fields name every replaced value (AN-079)."""
    await _cid_breach_with_a_late_notification(client, caller, session)
    for reader in ("dpo-eu-1", "dpo-eu-2", "aweber"):
        if reader == "aweber":
            caller.principal = make_principal(reader, Role.AUDITOR, clearance=Classification.CID)
        else:
            caller.principal = make_principal(
                reader, Role.APPROVER, groups=("dpo-eu",), clearance=Classification.CONFIDENTIAL
            )
        raw = await client.get(f"/tickets/{CID_BREACH}/reporting")
        assert raw.status_code == 200, (reader, raw.text)
        assert CID_REASON not in raw.text, reader
        item = {o.regime_id: o for o in OBLIGATIONS.validate_python(raw.json())}["gdpr-art33"]
        (submission,) = item.submissions
        assert submission.delay_reason == CID_MASK, reader
        assert item.assessment.rationale == CID_MASK, reader
        assert submission.authority_reference == "CNPD-DEMO-0001", "the rest is not masked"
        assert item.masked_fields == [
            ObligationMaskedField.ASSESSMENT_RATIONALE,
            ObligationMaskedField.SUBMISSIONS_DELAY_REASON,
        ], reader


async def test_the_reasons_for_a_delay_are_shown_to_a_caller_with_need_to_know(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The other side of NFR-07: a caller whose ``cid.reveal`` decision allows it (here
    the assignee, ``dpo-eu-1``, with the decision granted to them only) reads the reasons
    and the rationale in full; the colleague without it still gets the mask. The decision
    is the policy's (``authz.serializers.may_reveal_cid``); no shipped ``rbac`` version
    grants it on a breach yet, so the test grants it to one person."""
    await _cid_breach_with_a_late_notification(client, caller, session)

    def reveal_to_assignee(principal: Principal, resource: Resource) -> bool:
        return principal.user_id == "dpo-eu-1" and resource.id == CID_BREACH

    monkeypatch.setattr(service, "may_reveal_cid", reveal_to_assignee)
    cid_dpo(caller, "dpo-eu-1")
    shown = (await obligations(client, CID_BREACH))["gdpr-art33"]
    assert shown.submissions[0].delay_reason == CID_REASON
    assert shown.assessment.rationale == APPLIES_EU["rationale"]
    assert shown.masked_fields == []
    cid_dpo(caller, "dpo-eu-2")
    masked = (await obligations(client, CID_BREACH))["gdpr-art33"]
    assert masked.submissions[0].delay_reason == CID_MASK
    assert masked.assessment.rationale == CID_MASK


async def test_the_cid_cleared_dpo_team_reads_the_reasons_in_full(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """AN-046: the members of the breach's DPO team with ``cid`` clearance (the realm's
    dpo-eu people) hold ``cid.reveal`` on it and read the reasons and the rationale."""
    await _cid_breach_with_a_late_notification(client, caller, session)
    for reader in ("dpo-eu-1", "dpo-eu-2"):
        cid_dpo(caller, reader)
        raw = await client.get(f"/tickets/{CID_BREACH}/reporting")
        assert raw.status_code == 200, (reader, raw.text)
        item = {o.regime_id: o for o in OBLIGATIONS.validate_python(raw.json())}["gdpr-art33"]
        (submission,) = item.submissions
        assert submission.delay_reason == CID_REASON, reader
        assert item.assessment.rationale != CID_MASK, reader
        assert item.masked_fields == [], reader
