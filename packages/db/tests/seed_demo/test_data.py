"""The scenario data is consistent with the contracts, the workflows and four-eyes.

These tests need no database: they check the rows ``build("catalog")`` produces, the whole
catalogue of the demo bank. The seed writes its history (``test_history.py``); the live
demo creates the rest, following these same definitions.
"""

import json
import re
from datetime import timedelta
from pathlib import Path

import pytest

from vibesoar_contracts.activity import ActivityEntry
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.compliance import Assessment
from vibesoar_contracts.entities import Edge, Entity, Provenance
from vibesoar_contracts.enums import (
    ActivityKind,
    ApprovalDecision,
    Capability,
    Classification,
    Priority,
    Role,
    Step,
    TicketType,
)
from vibesoar_contracts.org import AssignmentGroup, StepProvider, User
from vibesoar_contracts.tickets import SlaPolicy, Ticket
from vibesoar_contracts.workflows import can_transition, workflow_for
from vibesoar_db.models import (
    ActivityEntry as ActivityRow,
)
from vibesoar_db.models import (
    Approval as ApprovalRow,
)
from vibesoar_db.models import (
    Ticket as TicketRow,
)
from vibesoar_db.models import (
    TicketSlaClock,
    ticket_number_seq,
)
from vibesoar_db.seed.demo import breaches, cases, graph, insider, org, reporting, tickets
from vibesoar_db.seed.demo.model import (
    SYSTEM_ACTOR,
    Assign,
    Comment,
    Created,
    Decision,
    SeedTicket,
    SlaTargetSpec,
    Transition,
    at,
    clocks,
    replay,
)
from vibesoar_db.seed.demo.rows import ENTITIES as ALL_ENTITIES
from vibesoar_db.seed.demo.rows import Row, build, highest_ticket_number

ROWS = {table.model.__tablename__: table.rows for table in build("catalog")}
TICKETS = {row["id"]: row for row in ROWS[TicketRow.__tablename__]}
SEED_TICKETS = {t.id: t for t in tickets.TICKETS}
USERS = {u.id: u for u in org.USERS}
GROUPS = {g.id: g for g in org.GROUPS}
ENTITIES = {e.id: e for e in ALL_ENTITIES}
OPEN_STATES_EXCLUDED = {"resolved", "closed", "rejected"}
REALM = Path(__file__).parents[4] / "infra" / "keycloak" / "import" / "vibesoar-realm.json"


def _pick(row: Row, *keys: str) -> Row:
    return {k: row[k] for k in keys}


def _activity(ticket_id: str) -> list[Row]:
    return [r for r in ROWS[ActivityRow.__tablename__] if r["ticket_id"] == ticket_id]


def _approvals(ticket_id: str) -> list[Row]:
    return [r for r in ROWS[ApprovalRow.__tablename__] if r["subject_id"] == ticket_id]


def test_login_users_match_the_keycloak_realm() -> None:
    realm = json.loads(REALM.read_text(encoding="utf-8"))
    expected = {
        u["username"]: (f"{u['firstName']} {u['lastName']}", sorted(u["realmRoles"]))
        for u in realm["users"]
    }
    seeded = {u.id: (u.display_name, sorted(r.value for r in u.roles)) for u in org.REALM_USERS}
    assert seeded == expected


def test_demo_roles_as_the_backlog_names_them() -> None:
    """LV-040 R8: these are eligible roles; a session starts with the default one only.
    KNOTS (KN-003) adds SOC leads, a second admin and staff portal users."""
    roles = {u.id: set(u.roles) for u in org.USERS}
    assert roles["rkeller"] == {
        Role.EMPLOYEE,
        Role.ANALYST_L1,
        Role.ANALYST_L2,
        Role.INCIDENT_RESPONDER,
    }
    assert roles["avogel"] == {Role.ANALYST_L1}
    assert roles["msteiner"] == {Role.APPROVER, Role.AUDITOR}
    assert roles["pfrei"] == {Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD}
    assert roles["rhuber"] == {Role.APPROVER}
    assert roles["auditor1"] == {Role.AUDITOR}
    assert roles["admin1"] == {Role.PLATFORM_ADMIN}
    assert "msteiner" in GROUPS["network-security"].members
    assert Role.SOC_LEAD in roles["pfrei"]
    assert {u for u, r in roles.items() if Role.SOC_LEAD in r} == {"pfrei", "kzimmermann"}
    assert {"pfrei", "kzimmermann"} <= set(GROUPS["soc-leads"].members)
    assert {u for u, r in roles.items() if Role.PLATFORM_ADMIN in r} == {"admin1", "admin2"}
    for employee in ("jmeier", "tmeyer", "droth", "nammann"):
        assert roles[employee] == {Role.EMPLOYEE}
    assert USERS["jmeier"].manager == USERS["tmeyer"].manager == "droth"


def test_managers_are_seeded_before_the_people_they_manage() -> None:
    order = [u.id for u in org.USERS]
    for user in org.USERS:
        if user.manager is not None:
            assert order.index(user.manager) < order.index(user.id), user.id


def test_system_actor_is_inactive_without_roles() -> None:
    actor = USERS[SYSTEM_ACTOR]
    assert actor.active is False
    assert actor.roles == ()
    assert all(SYSTEM_ACTOR not in g.members for g in org.GROUPS)
    assert all(t["assignee_id"] != SYSTEM_ACTOR for t in TICKETS.values())


def test_jana_meier_is_finance_zh_with_only_the_portal_role() -> None:
    assert USERS["jmeier"].display_name == "Jana Meier"
    assert USERS["jmeier"].roles == (Role.EMPLOYEE,)
    person = ENTITIES["user:jmeier"]
    assert person.display_name == "Jana Meier"
    assert person.attributes["department"] == "Finance ZH"


def test_users_and_groups_validate_against_the_contract() -> None:
    for user in org.USERS:
        User(id=user.id, display_name=user.display_name, roles=list(user.roles))
    for group in org.GROUPS:
        AssignmentGroup(
            id=group.id,
            name=group.name,
            capability=group.capability,
            topic=group.topic,
            members=list(group.members),
        )
        assert set(group.members) <= USERS.keys()


def test_required_assignment_groups_exist_and_every_capability_owns_one() -> None:
    assert {"soc-l1", "soc-l2", "network-security"} <= GROUPS.keys()
    assert {g.capability for g in org.GROUPS} == set(Capability)


def test_one_step_provider_per_capability_and_step() -> None:
    keys = [(s.capability, s.step) for s in org.STEP_PROVIDERS]
    assert sorted(keys) == sorted((c, s) for c in Capability for s in Step)
    for provider in org.STEP_PROVIDERS:
        StepProvider(capability=provider.capability, step=provider.step, provider=provider.provider)
    providers = {(s.capability, s.step): s.provider for s in org.STEP_PROVIDERS}
    assert providers[(Capability.DETECTION, Step.DETECT)] == "defender-endpoint"
    assert providers[(Capability.UEBA, Step.DETECT)] == "builtin"


def test_sla_policies_validate_and_cover_every_priority() -> None:
    for policy in org.SLA_POLICIES:
        SlaPolicy.model_validate(
            {
                "id": policy.id,
                "name": policy.name,
                "priority": policy.priority,
                "targets": [t.as_json() for t in policy.targets],
            }
        )
    incident = {p.priority for p in org.SLA_POLICIES if p.id.startswith("incident-")}
    assert len(incident) == 4
    assert all(r["targets"] for r in ROWS["sla_policies"])


def test_backlog_tickets_exist_with_about_110_work_items() -> None:
    """KN-030: about 110 work items, besides the analyst run's breaches (AN-015) and insider
    cases with their UEBA-only incident (AN-026), each counted by its own tests."""
    required = {
        "SEC-INC-48213",
        "FW-REQ-31402",
        "FW-CHG-20231",
        "FW-CHG-18877",
        "ACC-REQ-27760",
        "ACC-REQ-29815",
        "ACC-REQ-30551",
        "SEC-INC-47702",
    }
    assert required <= TICKETS.keys()
    analyst = {b.id for b in breaches.HISTORY} | {t.id for t in insider.TICKETS}
    assert analyst <= TICKETS.keys()
    assert 100 <= len(TICKETS.keys() - analyst) <= 125
    assert len(TICKETS) == len(tickets.TICKETS), "ids are unique"
    numbers = [t.number for t in tickets.TICKETS]
    assert len(numbers) == len(set(numbers)), "one ticket number sequence for every prefix"


def test_every_ticket_validates_against_the_contract() -> None:
    for row in TICKETS.values():
        Ticket.model_validate(
            _pick(
                row,
                "id",
                "type",
                "title",
                "description_md",
                "state",
                "priority",
                "classification",
                "cid_fields",
                "assignment_group_id",
                "assignee_id",
                "requester_id",
                "created_by",
                "parent_id",
                "created_at",
                "updated_at",
                "sla_policy_id",
            )
        )


def test_ticket_numbers_stay_below_the_sequence_start() -> None:
    """The seed writes the history only; the live numbers start right after it (LV-020)."""
    start = ticket_number_seq.start
    assert start is not None
    assert max(t.number for t in tickets.TICKETS) < start
    assert highest_ticket_number() == max(t.number for t in tickets.TICKETS if t.number < 48213)


CASE_DECISION_TEAMS = {"hr-er", "legal"}
"""HR and Legal (AN-026, ADR 0029 IR3): they decide steps of insider cases and own no work
item, so their queues stay empty (``test_bank_in_motion``)."""


def test_every_queue_has_open_work() -> None:
    open_groups = {
        t["assignment_group_id"] for t in TICKETS.values() if t["state"] not in OPEN_STATES_EXCLUDED
    }
    assert open_groups == GROUPS.keys() - CASE_DECISION_TEAMS


def test_tickets_cover_every_domain_prefix() -> None:
    prefixes = {str(t).rsplit("-", 1)[0] for t in TICKETS}
    assert {"SEC-INC", "SEC-HUN", "SEC-PRB", "SEC-VUL", "FW-REQ", "FW-CHG", "FW-RCT"} <= prefixes
    assert {"ACC-REQ", "ACC-JNR", "ACC-REV", "SVC-REQ"} <= prefixes


def test_references_point_to_known_rows() -> None:
    """``createBreach`` sets no SLA policy: a breach's clocks are its regimes' (AN-015).
    ``openInsiderCase`` sets none either: a case's clock is its review date (AN-026)."""
    for row in TICKETS.values():
        assert row["assignment_group_id"] in GROUPS
        if row["type"] in {TicketType.DATA_BREACH, TicketType.INSIDER_CASE}:
            assert row["sla_policy_id"] is None, row["id"]
        else:
            assert row["sla_policy_id"] in {p.id for p in org.SLA_POLICIES}, row["id"]
        for key in ("assignee_id", "requester_id", "created_by"):
            assert row[key] is None or row[key] in USERS, (row["id"], key)
        assert row["parent_id"] is None or row["parent_id"] in TICKETS


def test_assignees_are_active_members_of_their_group() -> None:
    for row in TICKETS.values():
        assignee = row["assignee_id"]
        if assignee is None:
            continue
        assert isinstance(assignee, str)
        assert USERS[assignee].active
        assert assignee in GROUPS[str(row["assignment_group_id"])].members, row["id"]


def test_histories_follow_the_workflows() -> None:
    for ticket in tickets.TICKETS:
        assert isinstance(ticket.events[0], Created)
        assert sum(isinstance(e, Created) for e in ticket.events) == 1
        state = workflow_for(ticket.type).initial_state
        times = [e.at for e in ticket.events]
        assert times == sorted(times), ticket.id
        for event in ticket.events:
            if isinstance(event, Transition):
                assert event.to_state not in {"approved", "rejected"}, "only decisions"
                assert can_transition(ticket.type, state, event.to_state), (ticket.id, event)
                state = event.to_state
            elif isinstance(event, Decision):
                deciding = (
                    "assessing"
                    if ticket.type is TicketType.SECURITY_EXCEPTION
                    else "waiting_for_approval"
                )
                assert state == deciding, ticket.id
                if event.decision is ApprovalDecision.REJECT or event.step == event.steps:
                    state = "approved" if event.decision is ApprovalDecision.APPROVE else "rejected"
        assert TICKETS[ticket.id]["state"] == state


def test_four_eyes_holds_for_every_decision() -> None:
    """A routed step (portal) is decided only by the person assigned to it, an active
    employee or approver (ADR 0012)."""
    for ticket in tickets.TICKETS:
        decisions = [e for e in ticket.events if isinstance(e, Decision)]
        if not decisions:
            continue
        assert ticket.requester is not None
        approvers = [d.approver for d in decisions]
        assert len(set(approvers)) == len(approvers), f"{ticket.id}: one person per step"
        assert [d.step for d in decisions] == list(range(1, len(decisions) + 1))
        for decision in decisions:
            parties = {ticket.requester, ticket.created_by, ticket.requested_for}
            assert decision.approver not in parties, ticket.id
            if ticket.step_assignees:
                assert decision.approver == ticket.step_assignees[decision.step - 1]
                assert {Role.APPROVER, Role.EMPLOYEE} & set(USERS[decision.approver].roles)
            else:
                assert Role.APPROVER in USERS[decision.approver].roles
            assert decision.approver_group is None or decision.approver_group in GROUPS


def test_approval_rows_validate_against_the_contract() -> None:
    rows = ROWS[ApprovalRow.__tablename__]
    assert rows
    for row in rows:
        Approval.model_validate(
            {
                **_pick(
                    row,
                    "subject_type",
                    "subject_id",
                    "step",
                    "requested_by",
                    "approver_group_id",
                    "approver_id",
                    "decision",
                    "note",
                    "decided_at",
                ),
                "id": str(row["id"]),
            }
        )


def test_activity_entries_validate_and_mention_only_known_logins() -> None:
    """An entry's entity is a seeded entity, or one a history story plants with the reset
    (FT-094; the stories check that they plant every one, vibesoar_demo_stories tests)."""
    rows = ROWS[ActivityRow.__tablename__]
    for row in rows:
        ActivityEntry.model_validate(
            {
                **_pick(
                    row,
                    "ticket_id",
                    "kind",
                    "actor_id",
                    "via",
                    "text_md",
                    "entity_ref",
                    "classification",
                    "contains_cid",
                    "version",
                    "created_at",
                ),
                "id": str(row["id"]),
            }
        )
        mentions = re.findall(r"(?<![\w`])@([a-z][a-z0-9_.-]+)", str(row["text_md"]))
        assert set(mentions) <= USERS.keys() - {SYSTEM_ACTOR}
        assert row["classification"] == TICKETS[str(row["ticket_id"])]["classification"]
        assert (
            row["entity_ref"] is None
            or row["entity_ref"] in ENTITIES
            or row["entity_ref"] in cases.STORY_ENTITY_REFS
        )


CREATION_VERBS = (
    "created this ticket",
    "requested access from the catalog via Staff portal",
    "requested a firewall rule from the catalog via Staff portal",
    "reported a security issue via Staff portal",
    "opened a possible personal-data breach of",
    "opened this insider risk case",
)
"""The last two are ``createBreach`` (``breach.created``, AN-013) and ``openInsiderCase``
(``insider.case_opened``, AN-022)."""


def test_every_ticket_has_a_system_note_for_its_creation() -> None:
    for ticket in tickets.TICKETS:
        first = _activity(ticket.id)[0]
        assert first["kind"] is ActivityKind.SYSTEM
        text = str(first["text_md"])
        assert any(verb in text for verb in CREATION_VERBS), (ticket.id, text)
        assert ticket.portal == ("Staff portal" in text), ticket.id


def test_sec_inc_48213_matches_the_pitch() -> None:
    row = TICKETS["SEC-INC-48213"]
    assert row["state"] == "contained"
    assert row["priority"] == "high"
    assert row["classification"] is Classification.CONFIDENTIAL
    assert row["assignment_group_id"] == "soc-l2"
    assert row["assignee_id"] == "rkeller"
    assert row["created_by"] == SYSTEM_ACTOR
    assert row["requester_id"] is None
    description = str(row["description_md"])
    for fact in ("LAPTOP-ZH-0412", "203.0.113.47", "7-Zip", "isolated"):
        assert fact in description


def test_sec_inc_48213_timeline_has_comments_from_vogel_and_keller() -> None:
    entries = _activity("SEC-INC-48213")
    comments = [e for e in entries if e["kind"] is ActivityKind.COMMENT]
    authors = {e["actor_id"] for e in comments}
    assert authors == {"avogel", "rkeller"}
    texts = [str(e["text_md"]) for e in comments]
    assert "Rule #88 is wider than FW-REQ-31402 asked for. @rkeller please check." in texts
    notes = [str(e["text_md"]) for e in entries if e["kind"] is ActivityKind.SYSTEM]
    assert notes[0].startswith("KNOTS created this ticket from alert da638662145103912345")
    assert notes[0].endswith("via Microsoft Defender for Endpoint")
    assert "A. Vogel moved this ticket to SOC L2" in notes
    assert "R. Keller changed the state from in progress to contained" in notes


def test_sec_inc_48213_containment_was_met_in_time() -> None:
    rows = [r for r in ROWS[TicketSlaClock.__tablename__] if r["ticket_id"] == "SEC-INC-48213"]
    by_name = {r["name"]: r for r in rows}
    assert set(by_name) == {"containment", "analyst-review", "resolution"}
    assert by_name["containment"]["met_at"] == at(2026, 10, 27, 8, 12)
    assert by_name["containment"]["breached"] is False
    assert by_name["resolution"]["met_at"] is None


def test_rule_88_links_to_fw_req_31402_with_steiner_approval() -> None:
    provenance = {p.object_id: p for p in graph.PROVENANCE}[graph.RULE_88]
    assert provenance.request_ticket_id == "FW-REQ-31402"
    assert provenance.business_owner_id == "rhuber"
    assert provenance.technical_owner_group_id == "network-security"
    assert "until FSSO is live" in provenance.reason
    approvals = _approvals("FW-REQ-31402")
    assert len(approvals) == 1
    assert approvals[0]["approver_id"] == "msteiner"
    assert approvals[0]["note"] == "Finance staff only, until FSSO is live."
    assert approvals[0]["decision"] is ApprovalDecision.APPROVE
    assert TICKETS["FW-REQ-31402"]["created_at"] == at(2022, 3, 14, 10, 0)
    comments = [e for e in _activity("FW-REQ-31402") if e["kind"] is ActivityKind.COMMENT]
    assert comments[0]["actor_id"] == "msteiner"


def test_rule_88_is_wider_than_the_request() -> None:
    policy = ENTITIES[graph.RULE_88].attributes["policy"]
    assert isinstance(policy, dict)
    assert policy["sourceAddresses"] == [{"name": "Office-Clients-Net", "network": "192.0.2.0/24"}]
    assert policy["sourceZoneId"] == graph.ZONE_OFFICE
    assert policy["destinationZoneId"] == graph.ZONE_FINANCE
    assert policy["services"] == ["SMB"]
    assert policy["ports"] == [445]
    changes = [t for t in tickets.TICKETS if t.parent == "FW-REQ-31402"]
    assert {t.id for t in changes} == {"FW-CHG-18877", "FW-CHG-20231"}
    assert TICKETS["FW-CHG-20231"]["state"] == "closed"
    assert [a["decision"] for a in _approvals("FW-CHG-20231")] == [ApprovalDecision.REJECT]


def test_orphaned_rules_each_have_one_open_recertification() -> None:
    orphaned = {
        p.object_id
        for p in graph.PROVENANCE
        if p.object_id.startswith("firewall_rule:")
        and "~" not in p.object_id
        and p.request_ticket_id is None
    }
    assert orphaned == set(graph.ORPHAN_RECERTIFICATIONS)
    for rule_id, ticket_id in graph.ORPHAN_RECERTIFICATIONS.items():
        record = ENTITIES[graph.record_id(rule_id, ticket_id)]
        assert record.attributes["ticketId"] == ticket_id
        assert record.attributes["ruleId"] == rule_id
        assert TICKETS[ticket_id]["state"] == "open"


def test_entities_and_edges_validate_against_the_contract() -> None:
    for entity in graph.ENTITIES:
        Entity(
            id=entity.id,
            kind=entity.kind,
            display_name=entity.display_name,
            attributes=entity.attributes,
            sources=list(entity.sources),
        )
    for edge in graph.EDGES:
        Edge.model_validate(
            {"from": edge.from_id, "to": edge.to_id, "kind": edge.kind, "sources": edge.sources}
        )
        assert edge.from_id in ENTITIES
        assert edge.to_id in ENTITIES
        assert edge.from_id != edge.to_id
    keys = [(e.from_id, e.to_id, e.kind) for e in graph.EDGES]
    assert len(keys) == len(set(keys))


def test_section_one_entities_exist() -> None:
    for entity_id in (
        "device:laptop-zh-0412",
        "device:fs-zh01",
        "ip:203.0.113.47",
        "firewall_rule:fw-zh-01-88",
        "zone:office-clients",
        "zone:srv-finance",
        "user:jmeier",
    ):
        assert entity_id in ENTITIES
    assert ENTITIES["device:laptop-zh-0412"].attributes["isolated"] is True


def test_provenance_validates_with_its_approvals() -> None:
    approvals_by_ticket: dict[str, list[Row]] = {}
    for row in ROWS[ApprovalRow.__tablename__]:
        approvals_by_ticket.setdefault(str(row["subject_id"]), []).append(row)
    for provenance in graph.PROVENANCE:
        assert provenance.object_id in ENTITIES
        assert provenance.request_ticket_id is None or provenance.request_ticket_id in TICKETS
        assert provenance.business_owner_id is None or provenance.business_owner_id in USERS
        approvals = approvals_by_ticket.get(provenance.request_ticket_id or "", [])
        Provenance.model_validate(
            {
                "objectId": provenance.object_id,
                "requestTicketId": provenance.request_ticket_id,
                "businessOwnerId": provenance.business_owner_id,
                "technicalOwnerGroupId": provenance.technical_owner_group_id,
                "reason": provenance.reason,
                "nextReviewAt": provenance.next_review_at,
                "approvals": [
                    {
                        "id": str(a["id"]),
                        "subjectType": a["subject_type"],
                        "subjectId": a["subject_id"],
                        "step": a["step"],
                        "requestedBy": a["requested_by"],
                        "approverId": a["approver_id"],
                        "decision": a["decision"],
                        "decidedAt": a["decided_at"],
                    }
                    for a in approvals
                ],
            }
        )


def test_jana_meier_has_three_groups_each_with_its_request_ticket() -> None:
    """The data owner decides the first step (``REQUEST_REQUIREMENTS``)."""
    expected = {
        "gg-zh-office-users": "ACC-REQ-27760",
        "gg-zh-finance": "ACC-REQ-29815",
        "gg-fs-zh01-finance-rw": "ACC-REQ-30551",
    }
    provenance = {p.object_id: p for p in graph.PROVENANCE}
    member_of = {
        e.to_id for e in graph.EDGES if e.from_id == "user:jmeier" and e.kind == "member_of"
    }
    assert member_of == {f"group:{g}" for g in expected}
    for group_id, request in expected.items():
        membership_id = graph.membership_id("jmeier", group_id)
        membership = ENTITIES[membership_id].attributes
        assert membership["objectType"] == "membership"
        assert membership["state"] == "active"
        assert membership["requestTicketId"] == request
        row = provenance[membership_id]
        assert row.request_ticket_id == request
        owner = provenance[f"group:{group_id}"].business_owner_id
        assert row.business_owner_id == owner
        ticket = TICKETS[request]
        assert ticket["state"] == "implemented"
        assert ticket["requester_id"] == "jmeier"
        steps = sorted(_approvals(request), key=lambda a: int(str(a["step"])))
        assert steps[0]["approver_id"] == owner, "the data owner decides first"
        assert len(steps) == 2


def test_group_owners_are_never_their_own_beneficiary() -> None:
    owners = {p.object_id: p.business_owner_id for p in graph.PROVENANCE}
    for group_id in graph.JANA_MEMBERSHIPS:
        assert owners[f"group:{group_id}"] != "jmeier"


def test_reporting_assessments_validate() -> None:
    for obligation in reporting.OBLIGATIONS:
        assessment = Assessment.model_validate(obligation.assessment)
        assert obligation.regime_id in {"finma", "ch-isg", "dora"}
        assert (obligation.classified_at is not None) == (assessment.status == "applies")
        assert TICKETS[obligation.ticket_id]["type"] == "incident"


def test_sec_inc_47702_is_cid_and_its_finma_reports_were_on_time() -> None:
    row = TICKETS["SEC-INC-47702"]
    assert row["classification"] is Classification.CID
    assert row["cid_fields"] == ["descriptionMd"]
    discovered = SEED_TICKETS["SEC-INC-47702"].discovered_at
    assert discovered is not None
    due = {"initial": discovered + timedelta(hours=24), "full": discovered + timedelta(hours=72)}
    submitted = {
        s.rule_id: s
        for s in reporting.SUBMISSIONS
        if s.regime_id == "finma" and s.ticket_id == "SEC-INC-47702"
    }
    assert set(submitted) == set(due)
    for rule_id, submission in submitted.items():
        assert submission.submitted_at <= due[rule_id], rule_id
        assert submission.submitted_at >= discovered
        assert submission.submitted_by in USERS
    assert all(r["classification"] is Classification.CID for r in _activity("SEC-INC-47702"))


def _ticket(*events: Created | Transition | Assign | Comment | Decision) -> SeedTicket:
    return SeedTicket(
        id="SVC-REQ-1234",
        type=TicketType.SERVICE_REQUEST,
        title="t",
        priority=Priority.LOW,
        classification=Classification.INTERNAL,
        group="service-desk",
        sla_policy_id="request-low",
        requester="avogel",
        events=events,
    )


def test_replay_rejects_events_out_of_order() -> None:
    ticket = _ticket(Created(at(2026, 1, 2), "avogel"), Comment(at(2026, 1, 1), "avogel", "x"))
    with pytest.raises(ValueError, match="time order"):
        replay(ticket, {"avogel": "A. Vogel"}, {})


def test_replay_needs_created_first() -> None:
    ticket = _ticket(Comment(at(2026, 1, 1), "avogel", "x"))
    with pytest.raises(ValueError, match="first event must be Created"):
        replay(ticket, {"avogel": "A. Vogel"}, {})


def test_a_rejection_ends_the_request() -> None:
    ticket = _ticket(
        Created(at(2026, 1, 1), "avogel"),
        Transition(at(2026, 1, 1, 1), "avogel", "waiting_for_approval"),
        Decision(at(2026, 1, 1, 2), "msteiner", 1, 2, ApprovalDecision.REJECT, "no"),
    )
    result = replay(ticket, {"avogel": "A. Vogel", "msteiner": "M. Steiner"}, {})
    assert result.state == "rejected"
    assert result.entries[-1].text_md == "M. Steiner rejected approval step 1 of 2"


def test_clocks_are_breached_only_when_met_late() -> None:
    start = at(2026, 10, 27, 7, 0)
    containment, review, resolution = clocks(
        start,
        (
            SlaTargetSpec("containment", 60),
            SlaTargetSpec("analyst-review", 120),
            SlaTargetSpec("resolution", 600),
        ),
        [(at(2026, 10, 27, 7, 30), "contained")],
        "new",
    )
    assert (containment.name, containment.breached) == ("containment", False)
    assert (review.name, review.met_at) == ("analyst-review", at(2026, 10, 27, 7, 30))
    assert (resolution.name, resolution.met_at, resolution.breached) == ("resolution", None, False)
    (breached,) = clocks(
        start, (SlaTargetSpec("containment", 10),), [(at(2026, 10, 27, 8), "contained")], "new"
    )
    assert breached.breached is True


def test_business_hour_clocks_skip_the_weekend() -> None:
    friday_17_00_in_zurich = at(2026, 10, 30, 16, 0)
    (clock,) = clocks(
        friday_17_00_in_zurich,
        (SlaTargetSpec("resolution", 1440, business_hours=True),),
        [],
        "open",
    )
    assert clock.due_at == at(2026, 11, 2, 16, 0)
