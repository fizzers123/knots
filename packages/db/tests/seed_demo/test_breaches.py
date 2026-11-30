"""AN-015 (ADR 0028 PD9): the seeded breaches and the live breach stories.

The records must be what AN-013's API would have written: the same hashes (compared with
``vibesoar_api.breaches.records``), complete where they are signed off, four-eyes on every
decision by the controller's DPO team, free text that passes the CID check, clocks that the
closure check of a closed breach would accept. The seeded database holds them, and the
API's record loader accepts every stored hash.
"""

import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from vibesoar_api.breaches import records, service, text
from vibesoar_compliance.privacy.compiler import baseline_documents, compile_privacy
from vibesoar_compliance.privacy.method import classification_for, suggest_rating
from vibesoar_contracts.breaches import BreachAssessmentContent, SubjectInformation
from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalSubjectType,
    Classification,
    TicketType,
)
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db import models as db
from vibesoar_db.seed.demo import breaches, live, org, tickets
from vibesoar_db.seed.demo.model import DEMO_DAY
from vibesoar_db.seed.demo.rows import build

from .conftest import SeededDatabase

REALM = (
    Path(__file__).resolve().parents[4] / "infra" / "keycloak" / "import" / "vibesoar-realm.json"
)

PRIVACY = compile_privacy(baseline_documents())
ROWS = {t.model.__tablename__: t.rows for t in build("catalog")}
TICKETS = {str(r["id"]): r for r in ROWS["tickets"]}
SEED = {t.id: t for t in tickets.TICKETS}
TEAMS = {g.id: set(g.members) for g in org.GROUPS}


def _free_texts(content: BreachAssessmentContent) -> list[str]:
    return [content.consequences_md, content.measures_md, content.rationale_md]


def test_six_history_breaches_numbered_48207_to_48212() -> None:
    assert [b.id for b in breaches.HISTORY] == [f"SEC-PDB-{n}" for n in range(48207, 48213)]
    assert all(live.is_history(b.id) for b in breaches.HISTORY)
    assert {b.ticket.type for b in breaches.HISTORY} == {TicketType.DATA_BREACH}


def test_every_state_and_both_dpo_queues() -> None:
    states = {str(TICKETS[b.id]["state"]) for b in breaches.HISTORY}
    assert states == set(workflow_for(TicketType.DATA_BREACH).states)
    by_team: dict[str, set[bool]] = defaultdict(set)
    for b in breaches.HISTORY:
        by_team[str(TICKETS[b.id]["assignment_group_id"])].add(TICKETS[b.id]["state"] == "closed")
    assert by_team == {"dpo-ch": {True, False}, "dpo-eu": {True, False}}


def test_breaches_have_no_sla_and_every_other_ticket_has_one() -> None:
    """AN-026: ``openInsiderCase`` sets no SLA policy either (the review date is its clock)."""
    for ticket in tickets.TICKETS:
        if ticket.type in {TicketType.DATA_BREACH, TicketType.INSIDER_CASE}:
            assert ticket.sla_policy_id is None, ticket.id
        else:
            assert ticket.sla_policy_id in {p.id for p in org.SLA_POLICIES}, ticket.id
    clocked = {str(r["ticket_id"]) for r in ROWS["ticket_sla_clocks"]}
    assert not clocked & {b.id for b in breaches.HISTORY}


def test_routed_to_the_controllers_dpo_team_by_its_members() -> None:
    """A history breach is stand-alone: a DPO of the team opens it."""
    for b in breaches.HISTORY:
        row = TICKETS[b.id]
        assert row["assignment_group_id"] == breaches.CONTROLLERS[b.controller_id][1]
        assert row["created_by"] in TEAMS[b.team], b.id
        assert row["assignee_id"] in TEAMS[b.team] | {None}, b.id
        assert row["classification"] is Classification.CONFIDENTIAL
        for watcher in b.ticket.watchers:
            assert watcher in TEAMS[b.team]


def test_awareness_is_never_after_the_ticket() -> None:
    """A history breach is stand-alone (PD1), no history incident's child."""
    for b in breaches.HISTORY:
        discovered = b.ticket.discovered_at
        assert discovered is not None
        assert discovered <= b.ticket.created_at <= DEMO_DAY, b.id
        assert b.ticket.parent is None


def test_the_hashes_are_the_apis() -> None:
    found = breaches.rows({b.id for b in breaches.HISTORY})
    for row in found.revisions:
        content = BreachAssessmentContent.model_validate(row["content"])
        assert row["sha256"] == records.content_sha256(content)
        assert row["content"] == records.content_json(content)
    for row in found.drafts:
        assert row["sha256"] == records.draft_sha256(
            str(row["regime_id"]), str(row["rule_id"]), str(row["text_md"])
        )
    for b in breaches.HISTORY:
        for notice in b.notices:
            assert breaches.notice_sha256(notice.template_id, notice.sections) == (
                records.notice_sha256(notice.template_id, list(notice.sections))
            )
    for story in breaches.LIVE_STORIES:
        assert breaches.content_sha256(story.content) == records.content_sha256(story.content)


def test_revisions_are_numbered_and_the_ratings_follow_the_method() -> None:
    for b in breaches.HISTORY:
        assert [r.number for r in b.revisions] == list(range(1, len(b.revisions) + 1))
        for revision in b.revisions:
            content = revision.content
            assert revision.by in TEAMS[b.team]
            assert not service.missing_parts(content), (b.id, revision.number)
            assert not service.missing_for_sign_off(content), (b.id, revision.number)
            assert content.likelihood is not None
            assert content.severity is not None
            suggested = suggest_rating(
                PRIVACY, content.likelihood, content.severity, content.data_categories
            )
            assert suggested is not None
            assert suggested.rating is content.risk_rating, (b.id, revision.number)
            assert classification_for(PRIVACY, content.data_categories) is not Classification.CID


def test_four_eyes_by_the_dpo_team() -> None:
    for b in breaches.HISTORY:
        team = TEAMS[b.team]
        sign_off = b.sign_off
        if sign_off is not None:
            revision = b.revisions[sign_off.revision - 1]
            current_revision = len(b.revisions)
            assert sign_off.revision == current_revision
            assert sign_off.requested_by in team
            if sign_off.decision is not None:
                approver = sign_off.decision.approver
                assert approver in team
                assert approver not in {revision.by, b.ticket.created_by, b.ticket.requester}
                assert approver != sign_off.requested_by
                assert sign_off.decision.decided_at >= sign_off.requested_at >= revision.at
        items: list[breaches.SeedDraft | breaches.SeedNotice] = [*b.drafts, *b.notices]
        for item in items:
            assert item.author in team
            if item.decision is not None:
                assert item.decision.approver in team
                assert item.decision.approver != item.author
                assert item.decision.decided_at > item.created_at
    states = {b.id: str(TICKETS[b.id]["state"]) for b in breaches.HISTORY}
    for b in breaches.HISTORY:
        signed = b.sign_off is not None and b.sign_off.decision is not None
        assert signed == (states[b.id] in {"signed_off", "notifying", "closed"}), b.id


def test_decisions_drafts_and_submissions_agree() -> None:
    for b in breaches.HISTORY:
        state = str(TICKETS[b.id]["state"])
        decided = {o.regime_id: o for o in b.obligations}
        if state in {"notifying", "closed"}:
            assert set(decided) == set(breaches.PRIVACY_REGIMES), b.id
        applying = {r for r, o in decided.items() if o.assessment["status"] == "applies"}
        assert bool(applying) == (state == "notifying"), b.id
        for submission in b.submissions:
            assert submission.regime_id in applying
            approved = [
                d
                for d in b.drafts
                if (d.regime_id, d.rule_id) == (submission.regime_id, submission.rule_id)
                and d.decision is not None
                and d.decision.decision is ApprovalDecision.APPROVE
                and d.decision.decided_at <= submission.submitted_at
            ]
            assert approved, (b.id, "draft_not_approved")
            assert submission.submitted_by in TEAMS[b.team]
            assert b.ticket.discovered_at is not None


def test_the_applicant_files_report_is_within_its_bank_target() -> None:
    b = next(b for b in breaches.HISTORY if b.id == "SEC-PDB-48210")
    discovered = b.ticket.discovered_at
    assert discovered is not None
    (report,) = b.submissions
    assert (report.submitted_at - discovered).total_seconds() <= 72 * 3600
    (notice,) = b.notices
    assert notice.sent is None, "approved, waiting for the client communication"
    assert b.revisions[-1].content.subject_information_needed is SubjectInformation.YES


def test_closed_breaches_meet_the_closure_check() -> None:
    """AN-013's closure check in data: documentation, the current revision signed off,
    every regime decided, nothing applying (no clock, no notice open)."""
    for b in breaches.HISTORY:
        if TICKETS[b.id]["state"] != "closed":
            continue
        assert b.sign_off is not None
        assert b.sign_off.decision is not None
        assert {o.assessment["status"] for o in b.obligations} == {"not_applicable"}
        assert not b.notices
        assert b.revisions[-1].content.subject_information_needed is SubjectInformation.NO


def test_free_text_passes_the_cid_check() -> None:
    """``refuse_cid_patterns`` raises (422 ``cid_pattern_remains``) on a value that fails."""
    values: list[str] = []
    for b in breaches.HISTORY:
        values += [b.ticket.title, b.discovered_rationale]
        for revision in b.revisions:
            values += _free_texts(revision.content)
        values += [d.text_md for d in b.drafts]
        values += [s.text_md for n in b.notices for s in n.sections]
        values += [str(o.assessment["rationale"]) for o in b.obligations]
        values += [s.authority_reference for s in b.submissions]
    for story in breaches.LIVE_STORIES:
        values += [story.title, story.awareness_rationale, *_free_texts(story.content)]
        values += [story.draft.text_md, story.draft.reference, story.notice.mailing_reference]
        values += [s.text_md for s in story.notice.sections]
        values += [rationale for *_, rationale in story.decisions]
    for value in values:
        text.refuse_cid_patterns(value, "text")


def test_the_live_stories_are_pd9_one_and_two() -> None:
    mailbox, spool = breaches.LIVE_STORIES
    assert (mailbox.parent_id, mailbox.controller_id) == ("SEC-INC-48213", breaches.CH)
    assert (spool.parent_id, spool.controller_id) == ("SEC-INC-48226", breaches.EU)
    assert not live.is_history(mailbox.parent_id)
    assert not live.is_history(spool.parent_id)
    assert mailbox.content.subjects_approx is not None
    assert mailbox.content.subjects_approx.max == 350
    assert mailbox.notice.recipient_count == 350
    assert spool.content.subjects_approx is not None
    assert spool.content.subjects_approx.max == 140
    assert mailbox.draft.regime_id == breaches.FADP
    assert spool.draft.regime_id == breaches.GDPR33


@pytest.mark.parametrize("story", breaches.LIVE_STORIES, ids=lambda s: s.key)
def test_a_live_story_is_complete_and_four_eyes(story: breaches.LiveStory) -> None:
    """The SOC opens a live story's breach from the incident it works, never the DPO team."""
    team = TEAMS[story.team]
    assert {story.assessor, story.signer} <= team
    assert story.assessor != story.signer
    assert story.opener not in team
    assert not service.missing_parts(story.content)
    assert not service.missing_for_sign_off(story.content)
    content = story.content
    assert content.likelihood is not None
    assert content.severity is not None
    suggested = suggest_rating(
        PRIVACY, content.likelihood, content.severity, content.data_categories
    )
    assert suggested is not None
    assert suggested.rating is content.risk_rating
    assert [regime for regime, *_ in story.decisions] == list(breaches.PRIVACY_REGIMES)
    applying = {regime for regime, applies, *_ in story.decisions if applies}
    assert story.draft.regime_id in applying
    cid = classification_for(PRIVACY, content.data_categories) is Classification.CID
    assert cid == story.needs_cid_clearance


def test_the_cid_story_is_played_by_the_cid_cleared_dpo_eu_people() -> None:
    """AN-046: the 48226 breach is client-identifying; its assessor and signer are the
    dpo-eu people, and the realm gives exactly them ``cid`` among the DPOs (the dpo-ch
    people and everyone else stay below it, but for AN-047's Insider Risk investigator, whose
    ``cid`` counts on insider cases only)."""
    story = breaches.PRINT_SPOOL_48226
    assert story.needs_cid_clearance
    assert "client_identifying" in story.content.data_categories
    assert {story.assessor, story.signer} == breaches.CID_ASSESSORS
    assert story.team == "dpo-eu"
    assert not breaches.MAILBOX_48213.needs_cid_clearance
    realm = json.loads(REALM.read_text(encoding="utf-8"))
    cleared = {
        str(u["username"])
        for u in realm["users"]
        if u.get("attributes", {}).get("clearance") == ["cid"]
    }
    insider_risk_investigator = "esutter"
    assert cleared == breaches.CID_ASSESSORS | {insider_risk_investigator}


def test_the_seeded_database_holds_the_breaches(demo_db: SeededDatabase) -> None:
    """``revision_of`` refuses (409 ``hash_mismatch``) a revision whose hash is wrong."""
    with Session(demo_db.engine) as session:
        found = {
            str(row.ticket_id): str(row.controller_id)
            for row in session.scalars(select(db.BreachRow))
        }
        assert found == {b.id: b.controller_id for b in breaches.HISTORY}
        for revision in session.scalars(select(db.BreachAssessmentRevision)):
            records.revision_of(revision)
        for draft in session.scalars(select(db.BreachDraftRow)):
            records.check_draft(draft)
        for notice in session.scalars(select(db.BreachNoticeRow)):
            records.notice_sections(notice)
        pending = [
            (str(a.subject_id), a.approver_group_id)
            for a in session.scalars(
                select(db.Approval).where(
                    db.Approval.subject_type == ApprovalSubjectType.BREACH_ASSESSMENT,
                    db.Approval.decision.is_(None),
                )
            )
        ]
        assert pending == [("SEC-PDB-48211:1", "dpo-eu")]
        rows = session.scalars(
            select(db.Ticket).where(db.Ticket.type == TicketType.DATA_BREACH)
        ).all()
        assert {r.id: r.sla_policy_id for r in rows} == {b.id: None for b in breaches.HISTORY}
        assert all(isinstance(r.discovered_at, datetime) for r in rows)
