"""AN-022: opening a case from a trigger, with the floors IRG1 to IRG8 (ADR 0029 IR2)."""

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import InsiderCaseRecord, Ticket

from .conftest import (
    CONTRACTOR,
    DLP,
    LU_SUBJECT,
    OTHER_INCIDENT,
    SUBJECT,
    SUBJECT_ALIASES,
    SUMMARY,
    UEBA_INCIDENT,
    Caller,
    assert_one_entry_and_record,
    open_case,
    outbox_count,
    outbox_since,
    system,
    world,
)


def _refused(answer: httpx.Response, status: int, reason: str, floor: str | None = None) -> None:
    assert answer.status_code == status, answer.text
    details = answer.json()["details"]
    assert details["reason"] == reason, details
    if floor is not None:
        assert details["floor"] == floor


async def test_a_dlp_incident_opens_a_case_linked_never_parented(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """AN-063: the opener reads the summary in clear. The review is due after 30 days
    (version 1)."""
    with world():
        before = await outbox_count(session)
        opened = await open_case(
            client, caller, description="u10227 copied the list on LAPTOP-ZH-0322."
        )
        assert opened.status_code == 201, opened.text
        case = opened.json()
        assert case["ticketId"].startswith("SEC-ITP-")
        assert case["state"] == "open"
        assert case["pseudonym"]["label"].startswith("Subject ")
        assert case["legalEntityId"] == "example-privatbank-ag"
        assert case["trigger"] == {
            "kind": "dlp_incident",
            "reference": DLP,
            "summary": SUMMARY,
            "masked": False,
        }
        assert case["reviewAt"] == "2026-12-17T10:00:00Z"
        label = case["pseudonym"]["label"]
        assert case["descriptionMd"] == f"{label} copied the list on {label}'s device 1."
        dumped = opened.text.casefold()
        assert not any(alias.casefold() in dumped for alias in SUBJECT_ALIASES)
        [ticket] = await system(session, select(Ticket).where(Ticket.id == case["ticketId"]))
        assert ticket.parent_id is None, "a link, never the parent (IR1)"
        assert ticket.title == "Insider risk case"
        assert ticket.assignee_id == "pfrei"
        assert "u10227" not in ticket.description_md, "stored pseudonymised"
        [record] = await system(
            session, select(InsiderCaseRecord).where(InsiderCaseRecord.ticket_id == ticket.id)
        )
        assert record.trigger_ticket_id == DLP
        await assert_one_entry_and_record(session, await outbox_since(session, before))


async def test_irg1_a_ueba_trigger_is_refused(client: httpx.AsyncClient, caller: Caller) -> None:
    with world():
        from_score = await open_case(
            client,
            caller,
            trigger={"kind": "security_incident", "reference": UEBA_INCIDENT, "summary": SUMMARY},
        )
        _refused(from_score, 422, "trigger_ueba_not_allowed", "IRG1")
        caller.use("hbaer")
        referral = await open_case(
            client,
            caller,
            who="hbaer",
            trigger={
                "kind": "hr_referral",
                "reference": "HR-UEBA-score-88",
                "summary": "HR forwards the UEBA score of the person for a review.",
            },
        )
        _refused(referral, 422, "trigger_ueba_not_allowed", "IRG1")


async def test_irg2_an_automation_actor_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        answer = await open_case(client, caller, who="svc-playbook")
        _refused(answer, 403, "trigger_not_by_person", "IRG2")


async def test_irg4_a_subject_not_in_the_trigger_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        answer = await open_case(
            client,
            caller,
            trigger={"kind": "dlp_incident", "reference": OTHER_INCIDENT, "summary": SUMMARY},
        )
        _refused(answer, 422, "subject_not_in_trigger", "IRG4")


async def test_irg8_a_subject_of_no_covered_legal_entity_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        answer = await open_case(client, caller, subject=CONTRACTOR)
        _refused(answer, 422, "legal_entity_not_covered", "IRG8")
        unknown = await open_case(client, caller, subject="user:nobody")
        assert unknown.status_code == 422, unknown.text
        assert "legal_entity_not_covered" in unknown.json()["details"]["reasons"]


async def test_irg8_an_lu_subject_is_accepted_under_the_swiss_rules(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        answer = await open_case(client, caller, subject=LU_SUBJECT)
        assert answer.status_code == 201, answer.text
        assert answer.json()["legalEntityId"] == "eu-subsidiary"


async def test_hr_and_legal_open_from_their_own_references_only(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    referral = {
        "kind": "hr_referral",
        "reference": "HR-ER-2026-0099",
        "summary": "HR referred the person in writing; the text stays with HR.",
    }
    with world():
        by_hr = await open_case(client, caller, who="hbaer", trigger=referral)
        assert by_hr.status_code == 201, by_hr.text
        assert by_hr.json()["assigneeId"] is None
        by_team = await open_case(client, caller, who="pfrei", trigger=referral)
        _refused(by_team, 403, "no_rule")
        legal = {**referral, "kind": "legal_request", "reference": "LEGAL-2026-0042"}
        by_legal = await open_case(client, caller, who="ylang", trigger=legal)
        assert by_legal.status_code == 201, by_legal.text
        by_hr_for_legal = await open_case(client, caller, who="hbaer", trigger=legal)
        _refused(by_hr_for_legal, 403, "no_rule")


async def test_nobody_outside_the_owning_team_opens_from_an_incident(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        for who in ("rkeller", "aweber", "tadmin", "nmarti"):
            answer = await open_case(client, caller, who=who)
            assert answer.status_code == 403, (who, answer.text)


async def test_with_baseline_version_1_nobody_opens_a_case(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    from vibesoar_policy.config.insider.active import use_insider
    from vibesoar_policy.config.insider.compiler import compile_baseline

    with use_insider(compile_baseline()):
        answer = await open_case(client, caller)
    _refused(answer, 403, "no_rule")


async def test_the_key_comes_from_the_secrets_provider_or_nothing_opens(
    client: httpx.AsyncClient, caller: Caller, app: object
) -> None:
    from fastapi import FastAPI

    from vibesoar_api.insider_cases.subject_key import SubjectKeys, get_subject_keys

    from .conftest import MemorySecrets

    assert isinstance(app, FastAPI)
    app.dependency_overrides[get_subject_keys] = lambda: SubjectKeys(
        MemorySecrets({}), "insider/subject-key"
    )
    with world():
        answer = await open_case(client, caller)
    _refused(answer, 503, "insider_subject_key_unavailable")


async def test_the_same_subject_shows_earlier_cases_to_the_owning_team_only(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        first = (await open_case(client, caller)).json()["ticketId"]
        second = await open_case(client, caller)
        assert second.status_code == 201, second.text
        assert second.json()["earlierCases"] == [first]
        other = await open_case(client, caller, subject=LU_SUBJECT)
        assert other.json()["earlierCases"] == []
        caller.use("aweber")
        audited = await client.get(f"/insider-cases/{second.json()['ticketId']}")
        assert audited.status_code == 200, audited.text
        assert audited.json()["earlierCases"] == []
    assert SUBJECT.startswith("user:")
