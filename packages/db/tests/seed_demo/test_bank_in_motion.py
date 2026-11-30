"""KN-030 acceptance: a bank in motion.

- every queue has open and closed items, and every workflow state occurs;
- the reporting view shows several cases at different deadlines;
- every demo user who may read business data has items in "Involved";
- the new tables (inventory, details, watchers, signals, automations, handovers) hold
  consistent data.

The data checks need no database and cover the whole catalogue (``build("catalog")``),
which the live demo follows; the last tests read the seeded database (the history).
"""

import json
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from vibesoar_contracts.automations import AutomationRule as AutomationContract
from vibesoar_contracts.enums import (
    ApprovalSubjectType,
    Classification,
    EntityKind,
    Role,
    TicketType,
)
from vibesoar_contracts.shifts import ShiftHandover as HandoverContract
from vibesoar_contracts.signals import Signal as SignalContract
from vibesoar_contracts.signals import SignalDisposition
from vibesoar_contracts.tickets import Ticket as TicketContract
from vibesoar_contracts.workflows import WORKFLOWS, is_closed_state
from vibesoar_db.models import Service, ServiceInstance, TicketWatcher
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.seed.demo import (
    cases,
    graph,
    intel,
    inventory,
    operations,
    org,
    remediation,
    reporting,
    tickets,
)
from vibesoar_db.seed.demo.model import DEMO_DAY, SYSTEM_ACTOR, at
from vibesoar_db.seed.demo.rows import ENTITIES, Row, build

from .conftest import SeededDatabase

ROWS = {table.model.__tablename__: table.rows for table in build("catalog")}
HISTORY_ROWS = {table.model.__tablename__: table.rows for table in build()}
TICKETS = {str(row["id"]): row for row in ROWS["tickets"]}
SEED = {t.id: t for t in tickets.TICKETS}
USERS = {u.id: u for u in org.USERS}
REALM = Path(__file__).parents[4] / "infra" / "keycloak" / "import" / "vibesoar-realm.json"
REALM_USERS = json.loads(REALM.read_text(encoding="utf-8"))["users"]


PENDING_DEMO_WORKFLOWS: dict[str, str] = {}
"""Workflows of the contract (by ``WorkflowDefinition.id``) that the demo seed has no
ticket of yet, by the issue that seeds them. A pending workflow has no seeded ticket at all;
the owning issue removes its entry when it seeds every state. ``breach`` (ADR 0028 PD1) came
with AN-015's history breaches (``seed.demo.breaches``), ``insider_case`` (ADR 0029 IR1)
with AN-026's cases (``seed.demo.insider``)."""

CASE_DECISION_TEAMS = frozenset({"hr-er", "legal"})
"""HR and Legal (AN-026, ADR 0029 IR3, IR5, IR7): they decide steps of insider cases and
own no work item; an insider case belongs to ``insider-risk``. Their queues stay empty."""
CASE_ROLES = frozenset({Role.HR_CASE_OFFICER, Role.LEGAL_COUNSEL})


def _closed(row: Row) -> bool:
    ticket_type = row["type"]
    assert isinstance(ticket_type, TicketType)
    return is_closed_state(ticket_type, str(row["state"]))


def test_every_queue_has_open_and_closed_items() -> None:
    open_items: dict[str, int] = defaultdict(int)
    closed_items: dict[str, int] = defaultdict(int)
    for row in TICKETS.values():
        counts = closed_items if _closed(row) else open_items
        counts[str(row["assignment_group_id"])] += 1
    for group in org.GROUPS:
        if group.id in CASE_DECISION_TEAMS:
            assert open_items[group.id] == closed_items[group.id] == 0, group.id
            continue
        assert open_items[group.id] >= 1, f"{group.id} has no open item"
        assert closed_items[group.id] >= 1, f"{group.id} has no closed item"


def test_every_workflow_state_occurs() -> None:
    assert set(PENDING_DEMO_WORKFLOWS) <= {w.id for w in WORKFLOWS}
    for workflow in WORKFLOWS:
        states = {
            str(row["state"]) for row in TICKETS.values() if row["type"] in workflow.ticket_types
        }
        if workflow.id in PENDING_DEMO_WORKFLOWS:
            assert states == set(), (workflow.id, states)
            continue
        assert states == set(workflow.states), (workflow.id, set(workflow.states) - states)


def test_every_new_prefix_is_seeded() -> None:
    prefixes = {ticket_id.rsplit("-", 1)[0] for ticket_id in TICKETS}
    assert {"SEC-RPT", "SEC-ADV", "SEC-FND", "SEC-EXC", "ACC-MVR", "ACC-LVR"} <= prefixes


def test_most_work_items_are_from_the_last_90_days_and_none_from_the_future() -> None:
    recent = [t for t in tickets.TICKETS if t.created_at >= DEMO_DAY - timedelta(days=90)]
    assert len(recent) >= 90
    for ticket in tickets.TICKETS:
        assert all(event.at <= DEMO_DAY for event in ticket.events), ticket.id


def test_ticket_rows_validate_with_the_knots_fields() -> None:
    for row in TICKETS.values():
        TicketContract.model_validate(
            {
                **{
                    k: row[k]
                    for k in (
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
                        "closed_at",
                        "due_at",
                        "source",
                        "sla_policy_id",
                    )
                },
            }
        )
        assert (row["closed_at"] is not None) == _closed(row), row["id"]


def test_scenario_cases_are_in_their_stages() -> None:
    """The KN-030 scenario cases: 48263 e-banking credential phishing; 48243 DDoS; 48252
    CEO fraud; 48180 lost laptop; 48198 departing relationship manager; 48235 API token on a
    public code site; 48226 managed print provider breach; 48267 domain admin outside JIT;
    48240 beacon on Payments Hub TEST; 48262 password spray."""
    expected = {
        "SEC-INC-48213": "contained",
        "SEC-INC-48263": "in_progress",
        "SEC-INC-48243": "recovery",
        "SEC-INC-48252": "eradication",
        "SEC-INC-48180": "resolved",
        "SEC-INC-48198": "in_progress",
        "SEC-INC-48235": "contained",
        "SEC-INC-48226": "in_progress",
        "SEC-INC-48267": "new",
        "SEC-INC-48240": "eradication",
        "SEC-INC-48262": "new",
    }
    assert {k: TICKETS[k]["state"] for k in expected} == expected
    assert TICKETS["SEC-INC-48267"]["priority"] == "high"
    assert TICKETS["SEC-INC-48198"]["classification"] is Classification.CID
    assert "examp1e-privatbank.example" in str(TICKETS["SEC-INC-48263"]["title"])
    assert "480,000" in str(TICKETS["SEC-INC-48252"]["title"])
    historic = [
        t
        for t in TICKETS.values()
        if str(t["id"]).startswith(("SEC-INC", "SEC-HUN", "SEC-PRB"))
        and _closed(t)
        and SEED[str(t["id"])].created_at >= DEMO_DAY - timedelta(days=90)
    ]
    assert len(historic) >= 25


def test_sec_inc_48213_stays_unassessed_for_the_live_demo() -> None:
    assert not [o for o in reporting.OBLIGATIONS if o.ticket_id == "SEC-INC-48213"]
    assert not reporting.notes_for("SEC-INC-48213")
    assert SEED["SEC-INC-48213"] is tickets.INCIDENT_48213


def _latest(times: list[datetime]) -> datetime | None:
    return max(times) if times else None


def _unmet_deadlines(ticket_id: str) -> list[tuple[str, str, datetime]]:
    """The unmet deadlines ``listReportingDeadlines`` lists for a ticket, from the regime
    data (packages/compliance), without weekend extensions."""
    row = TICKETS[ticket_id]
    discovered = SEED[ticket_id].discovered_at
    assert discovered is not None
    decided = {o.regime_id: o for o in reporting.OBLIGATIONS if o.ticket_id == ticket_id}
    submitted: dict[tuple[str, str], list[datetime]] = defaultdict(list)
    for s in reporting.SUBMISSIONS:
        if s.ticket_id == ticket_id:
            submitted[(s.regime_id, s.rule_id)].append(s.submitted_at)
    found: list[tuple[str, str, datetime]] = []
    for regime in (reporting.FINMA, reporting.BACS, reporting.DORA):
        obligation = decided.get(regime)
        status = obligation.assessment["status"] if obligation else "pending"
        if status == "not_applicable" or (status == "pending" and _closed(row)):
            continue
        classified = obligation.classified_at if obligation else None
        day = timedelta(hours=24)
        initial = _latest(submitted[(regime, "initial")])
        rules: dict[str, datetime | None] = {}
        if regime == reporting.FINMA:
            rules = {"initial": discovered + day, "full": discovered + 3 * day}
        elif regime == reporting.BACS:
            rules = {
                "initial": discovered + day,
                "completion": initial + 14 * day if initial else None,
            }
        else:
            first = discovered + day
            if classified is not None:
                first = min(first, classified + timedelta(hours=4))
            intermediate = _latest(submitted[(regime, "intermediate")])
            rules = {
                "initial": first,
                "intermediate": initial + 3 * day if initial else None,
                "final": intermediate + 30 * day if intermediate else None,
            }
        for rule, due in rules.items():
            if due is not None and not submitted[(regime, rule)]:
                found.append((regime, rule, due))
    return found


def test_reporting_view_shows_several_cases_at_different_deadlines() -> None:
    incidents = [t for t, row in TICKETS.items() if row["type"] is TicketType.INCIDENT]
    view = {t: d for t in incidents if (d := _unmet_deadlines(t))}
    assert len(view) >= 6, sorted(view)
    next_due = {t: min(due for _, _, due in d) for t, d in view.items()}
    assert len(set(next_due.values())) == len(next_due), "each case at its own deadline"
    regimes = {regime for d in view.values() for regime, _, _ in d}
    assert regimes == {reporting.FINMA, reporting.BACS, reporting.DORA}
    rules = {(regime, rule) for d in view.values() for regime, rule, _ in d}
    assert {("dora", "intermediate"), ("dora", "final"), ("ch-isg", "completion")} <= rules
    assert ("finma", "full") in rules
    assert any(due > DEMO_DAY for due in next_due.values())
    resolved_case_owing_its_dora_final_report = "SEC-INC-47805"
    assert resolved_case_owing_its_dora_final_report in view
    assert TICKETS[resolved_case_owing_its_dora_final_report]["state"] == "resolved"
    overdue_assessed_live_case = "SEC-INC-48213"
    assert next_due[overdue_assessed_live_case] < DEMO_DAY


def _assert_the_feed_notes_are_those_of_the_data() -> None:
    for ticket_id in {o.ticket_id for o in reporting.OBLIGATIONS} - {reporting.CID_TICKET}:
        texts = [str(r["text_md"]) for r in ROWS["activity_entries"] if r["ticket_id"] == ticket_id]
        assessed = [t for t in texts if " assessed " in t]
        assert len(assessed) == len([o for o in reporting.OBLIGATIONS if o.ticket_id == ticket_id])


def test_reporting_decisions_and_submissions_are_consistent() -> None:
    for obligation in reporting.OBLIGATIONS:
        assessment = obligation.assessment
        assert assessment["decidedBy"] in USERS
        decided_at = datetime.fromisoformat(str(assessment["decidedAt"]))
        assert decided_at >= SEED[obligation.ticket_id].created_at, obligation.ticket_id
    applying = {
        (o.ticket_id, o.regime_id)
        for o in reporting.OBLIGATIONS
        if o.assessment["status"] == "applies"
    }
    references = [s.authority_reference for s in reporting.SUBMISSIONS]
    assert len(references) == len(set(references))
    for submission in reporting.SUBMISSIONS:
        assert (submission.ticket_id, submission.regime_id) in applying
        assert submission.submitted_at <= DEMO_DAY
    ids = [r["id"] for r in ROWS["report_submissions"]]
    assert len(ids) == len(set(ids))
    _assert_the_feed_notes_are_those_of_the_data()


RANK = {Classification.INTERNAL: 1, Classification.CONFIDENTIAL: 2, Classification.CID: 3}
BUSINESS = frozenset(Role) - {Role.PLATFORM_ADMIN, Role.EMPLOYEE}


def _approvers(ticket_id: str) -> set[str]:
    return {
        str(person)
        for row in ROWS["approvals"]
        if row["subject_id"] == ticket_id
        for person in (row["approver_id"], row["assigned_to"])
        if person is not None
    }


DATA_OWNERS = {
    p.request_ticket_id: p.business_owner_id for p in graph.PROVENANCE if p.request_ticket_id
}
WATCHERS: dict[str, set[str]] = defaultdict(set)
for _watch in ROWS["ticket_watchers"]:
    WATCHERS[str(_watch["ticket_id"])].add(str(_watch["user_id"]))


def _readable(login: str, ticket_id: str) -> bool:
    """``vibesoar_policy`` reading rules, simplified for the seeded data (no grants). An
    auditor reads everything (global read, CID masked)."""
    realm = next(u for u in REALM_USERS if u["username"] == login)
    roles = set(USERS[login].roles)
    row = TICKETS[ticket_id]
    if Role.AUDITOR in roles:
        return True
    clearance = Classification(realm["attributes"]["clearance"][0])
    if not roles & BUSINESS:
        clearance = Classification.INTERNAL
    classification = row["classification"]
    assert isinstance(classification, Classification)
    if RANK[classification] > RANK[clearance]:
        return False
    raised = login in {row["requester_id"], row["created_by"], row["requested_for_id"]}
    named = raised or login in _approvers(ticket_id)
    if not roles & BUSINESS:
        return named
    groups = {g.strip("/") for g in realm["groups"]}
    works = row["assignment_group_id"] in groups or row["assignee_id"] == login
    owner = DATA_OWNERS.get(ticket_id) == login
    waiting = Role.APPROVER in roles and row["state"] == "waiting_for_approval"
    return named or works or owner or waiting


def _involved(login: str, ticket_id: str) -> bool:
    row = TICKETS[ticket_id]
    return (
        login
        in {row["requester_id"], row["created_by"], row["requested_for_id"], row["assignee_id"]}
        or login in WATCHERS[ticket_id]
        or login in _approvers(ticket_id)
        or DATA_OWNERS.get(ticket_id) == login
    )


def test_every_demo_user_has_items_in_involved() -> None:
    """Platform admins read no business data at all (NFR-04), so they have no list. Nor have
    HR and Legal (AN-026, ADR 0029 IR3): a case role reads no other ticket type, and no list
    carries an insider case (AN-023), so they reach a case by its link only."""
    for realm_user in REALM_USERS:
        login = realm_user["username"]
        if "platform_admin" in realm_user["realmRoles"]:
            assert not set(USERS[login].roles) & BUSINESS
            continue
        if set(USERS[login].roles) <= CASE_ROLES:
            assert all(
                TICKETS[t]["type"] is TicketType.INSIDER_CASE
                for t in TICKETS
                if _involved(login, t)
            ), login
            continue
        items = [t for t in TICKETS if _involved(login, t) and _readable(login, t)]
        assert len(items) >= 2, login
        if "employee" in realm_user["realmRoles"]:
            assert any(not _closed(TICKETS[t]) for t in items), login


def test_employees_have_their_own_requests_and_the_managers_steps() -> None:
    """Daniel Roth decides the SoD request; Jana Meier's request waits for both steps, Tim
    Meyer's for the owner R. Huber."""
    raised = {
        login: [t for t, r in TICKETS.items() if r["requester_id"] == login]
        for login in ("jmeier", "tmeyer", "droth", "nammann")
    }
    assert all(raised[login] for login in ("jmeier", "droth", "nammann"))
    assert any(r["requested_for_id"] == "tmeyer" for r in TICKETS.values())
    assert any(TICKETS[t]["type"] is TicketType.SECURITY_REPORT for t in raised["jmeier"])
    pending = [
        r
        for r in ROWS["approvals"]
        if r["decision"] is None and r["subject_type"] is ApprovalSubjectType.TICKET
    ]
    droth = [r for r in pending if r["assigned_to"] == "droth"]
    sod_request = "ACC-REQ-48258"
    assert [r["subject_id"] for r in droth] == [sod_request]
    assert "Segregation of duties" in str(TICKETS[sod_request]["description_md"])
    assert {r["assigned_to"] for r in pending} == {"droth", "sbrunner", "rhuber"}
    for row in pending:
        assert row["requested_by"] != row["assigned_to"]
        assert TICKETS[str(row["subject_id"])]["state"] == "waiting_for_approval"
    assert USERS["droth"].manager == "ulehmann"


def test_portal_items_look_as_the_portal_creates_them() -> None:
    portal = [t for t in tickets.TICKETS if t.portal]
    assert {t.type for t in portal} == {
        TicketType.SECURITY_REPORT,
        TicketType.ACCESS_REQUEST,
        TicketType.FIREWALL_REQUEST,
    }
    for ticket in portal:
        assert ticket.classification is Classification.INTERNAL
        assert ticket.requester == ticket.created_by
        assert Role.EMPLOYEE in USERS[str(ticket.requester)].roles
        entries = [r for r in ROWS["activity_entries"] if r["ticket_id"] == ticket.id]
        assert entries[0]["visibility"] == "requester"
    reports = [t for t in portal if t.type is TicketType.SECURITY_REPORT]
    assert {TICKETS[t.id]["state"] for t in reports} == {"new", "triage", "converted", "closed"}
    for report in reports:
        state = TICKETS[report.id]["state"]
        assert (report.report_outcome is None) == (state in {"new", "triage"})
        assert (state == "converted") == (report.parent is not None)
        if report.parent is not None:
            assert TICKETS[report.parent]["type"] is TicketType.INCIDENT


def test_vulnerability_slas_follow_the_inventory() -> None:
    kev, dev = SEED["SEC-VUL-48260"], SEED["SEC-VUL-48261"]
    assert kev.due_at == kev.created_at + timedelta(days=7)
    assert dev.due_at == dev.created_at + timedelta(days=90)
    assert kev.service_ids == dev.service_ids == (inventory.E_BANKING,)
    assert inventory.BY_ID[inventory.E_BANKING].criticality == "tier0"


def test_findings_and_exceptions_have_their_details() -> None:
    findings = {d.ticket_id: d for d in remediation.FINDING_DETAILS}
    assert set(findings) == {t for t in TICKETS if t.startswith("SEC-FND")}
    assert {d.source for d in findings.values()} >= {"internal_audit", "regulator", "pentest"}
    regulator = [d for d in findings.values() if d.source == "regulator"]
    assert [d.authority for d in regulator] == ["FINMA"]
    assert "asset inventory incomplete" in str(TICKETS[regulator[0].ticket_id]["title"]).lower()
    for details in findings.values():
        assert TICKETS[details.ticket_id]["due_at"] == details.due_at
        assert details.remediation_owner_id in USERS

    exceptions = {d.ticket_id: d for d in remediation.EXCEPTION_DETAILS}
    assert set(exceptions) == {t for t in TICKETS if t.startswith("SEC-EXC")}
    for exc in exceptions.values():
        ticket = SEED[exc.ticket_id]
        assert exc.requested_at == ticket.created_at
        assert TICKETS[exc.ticket_id]["due_at"] == exc.expires_at
        assert set(exc.covered_ticket_ids) <= TICKETS.keys()
        approvals = [r for r in ROWS["approvals"] if r["subject_id"] == exc.ticket_id]
        approved = [r["decided_at"] for r in approvals if r["decision"] == "approve"]
        if TICKETS[exc.ticket_id]["state"] in {"approved", "active", "expired", "revoked"}:
            last = exc.approved_at
            assert last is not None, exc.ticket_id
            assert last in approved, exc.ticket_id
            assert all(isinstance(a, datetime) and a <= last for a in approved)
        else:
            assert exc.approved_at is None
    legacy = exceptions["SEC-EXC-46512"]
    assert TICKETS["SEC-EXC-46512"]["state"] == "active"
    assert (legacy.expires_at.year, legacy.expires_at.month) == (2027, 3)
    assert "PAY-ZH-T-LEG01" in str(TICKETS["SEC-EXC-46512"]["title"])
    expiring = [
        d
        for d in exceptions.values()
        if TICKETS[d.ticket_id]["state"] == "active"
        and timedelta(days=19) <= d.expires_at - DEMO_DAY <= timedelta(days=21)
    ]
    assert len(expiring) == 1


def test_advisories_match_the_inventory() -> None:
    hosts = {h.entity_id: h for h in inventory.HOSTS}
    for check in intel.APPLICABILITY:
        assert TICKETS[check.ticket_id]["type"] is TicketType.THREAT_ADVISORY
        assert set(check.matched_service_ids) <= inventory.BY_ID.keys()
        for host_id in check.matched_host_ids:
            assert hosts[host_id].service_id in check.matched_service_ids
    children = {str(r["id"]): r for r in TICKETS.values() if r["parent_id"] == "SEC-ADV-48251"}
    assert {r["type"] for r in children.values()} == {
        TicketType.THREAT_HUNT,
        TicketType.VULNERABILITY,
    }


def test_inventory_matches_the_cmdb_ids() -> None:
    assert len(inventory.SERVICES) == 17
    assert len(ROWS["service_instances"]) == 48
    instances = {str(r["id"]) for r in ROWS["service_instances"]}
    assert {"AT-1043", "AT-1108", "AT-1302", "AT-1303"} <= instances
    for entity in inventory.HOST_ENTITIES:
        assert entity.attributes["serviceInstanceId"] in instances
    owners = {s.owner for s in inventory.SERVICES}
    assert owners <= USERS.keys()
    legacy = next(h for h in inventory.HOSTS if h.name == "PAY-ZH-T-LEG01")
    assert (legacy.instance_id, legacy.os) == ("AT-1303", "Windows Server 2012 R2 Standard")
    for row in ROWS["ticket_services"]:
        assert row["service_id"] in inventory.BY_ID


def test_entity_ids_are_unique() -> None:
    ids = [e.id for e in ENTITIES]
    assert len(ids) == len(set(ids))
    aliases = [str(r["alias"]) for r in ROWS["entity_aliases"]]
    assert len(aliases) == len(set(aliases))


def test_watchers_are_people() -> None:
    assert ROWS["ticket_watchers"]
    for row in ROWS["ticket_watchers"]:
        assert row["user_id"] in USERS
        assert row["user_id"] != SYSTEM_ACTOR


def test_signals_follow_their_cases() -> None:
    """The history stories' people and hosts are planted by the reset, not seeded (LV-020;
    AN-026: SEC-INC-48198's DLP signal names its subject and the device)."""
    for signal in operations.SIGNALS:
        SignalContract.model_validate(
            {
                "id": "00000000-0000-4000-8000-000000000000",
                "sourceId": signal.source_id,
                "externalId": signal.external_id,
                "kind": signal.kind,
                "severity": signal.severity,
                "title": signal.title,
                "observedAt": signal.observed_at,
                "receivedAt": signal.received_at,
                "entityRefs": list(signal.entity_refs),
                "ticketId": signal.ticket_id,
                "disposition": signal.disposition,
                "classification": signal.classification,
            }
        )
        assert signal.external_id.startswith("seed-")
        assert set(signal.entity_refs) <= {e.id for e in ENTITIES} | cases.STORY_ENTITY_REFS
        if signal.ticket_id is not None:
            ticket_class = TICKETS[signal.ticket_id]["classification"]
            assert isinstance(ticket_class, Classification)
            assert RANK[signal.classification] <= RANK[ticket_class], signal.external_id
    linked = {
        s.ticket_id for s in operations.SIGNALS if s.disposition is SignalDisposition.CORRELATED
    }
    assert len(linked) >= 10


def test_automations_phishing_triage_on_and_auto_isolation_waiting() -> None:
    rules = {a.id: a for a in operations.AUTOMATIONS}
    for row in ROWS["automation_rules"]:
        AutomationContract.model_validate(
            {
                "id": row["id"],
                "name": row["name"],
                "description": row["description"],
                "trigger": row["trigger"],
                "conditions": row["conditions"],
                "playbookId": row["playbook_id"],
                "enabled": row["enabled"],
                "requiresApproval": row["requires_approval"],
                "maxRiskClass": row["max_risk_class"],
                "enableRequestedBy": row["enable_requested_by"],
                "enableRequestedAt": row["enable_requested_at"],
                "enabledBy": row["enabled_by"],
                "enabledAt": row["enabled_at"],
                "updatedAt": row["updated_at"],
            }
        )
    triage = rules["phishing-triage"]
    assert triage.enabled_by is not None
    assert triage.requested_by not in {None, triage.enabled_by}
    isolation = rules["auto-isolate-critical-edr"]
    assert isolation.enabled_by is None
    assert isolation.requested_by == "pfrei"
    for rule in rules.values():
        for person in (rule.requested_by, rule.enabled_by):
            assert person is None or Role.SOC_LEAD in USERS[person].roles


def test_automations_bind_every_required_playbook_input() -> None:
    """Without bindings a switched-on rule skips every firing with ``inputs_missing``.
    The required inputs of the playbooks (``vibesoar_worker`` library): phishing-purge
    ``sender`` and ``messageIds``; credential-stealer-response ``deviceId``, ``userId``
    and ``c2Ip``; ioc-block ``ipAddresses`` (``domain`` optional)."""
    expected = {
        "phishing-triage": {"sender": "domain", "messageIds": "mail"},
        "auto-isolate-critical-edr": {"deviceId": "device", "userId": "user", "c2Ip": "ip"},
        "ioc-block-confirmed-c2": {"ipAddresses": "ip", "domain": "domain"},
    }
    rows = {row["id"]: row for row in ROWS["automation_rules"]}
    assert {rule_id: row["input_bindings"] for rule_id, row in rows.items()} == expected
    kinds = {kind.value for kind in EntityKind}
    for rule_id, bindings in expected.items():
        assert set(bindings.values()) <= kinds, rule_id


def test_shift_handovers_for_the_last_five_days() -> None:
    days = {h.shift_start.date() for h in operations.HANDOVERS}
    assert len(days) == 5
    assert max(days) == (DEMO_DAY - timedelta(days=1)).date()
    assert {h.team for h in operations.HANDOVERS} == {"soc-l1", "soc-l2"}
    for row in ROWS["shift_handovers"]:
        HandoverContract.model_validate(
            {
                "id": str(row["id"]),
                "team": row["team_id"],
                "shiftStart": row["shift_start"],
                "shiftEnd": row["shift_end"],
                "author": row["author_id"],
                "notesMd": row["notes_md"],
                "openItems": row["open_items"],
                "acknowledgedBy": row["acknowledged_by"],
                "acknowledgedAt": row["acknowledged_at"],
                "createdAt": row["created_at"],
            }
        )
    for handover in operations.HANDOVERS:
        assert handover.author in {g.id: g for g in org.GROUPS}[handover.team].members
        assert all(item.ticket_id in TICKETS for item in handover.items)
        if handover.acknowledged_at is not None:
            assert handover.acknowledged_at >= handover.shift_end
    assert any(h.acknowledged_by is None for h in operations.HANDOVERS)


def test_seeded_inventory_is_fresh_and_tickets_are_closed_in_time(
    demo_db: SeededDatabase,
) -> None:
    with Session(demo_db.engine) as session:
        synced = session.scalar(select(func.min(Service.synced_at)))
        assert synced is not None
        assert demo_db.seeded_from <= synced <= demo_db.seeded_until, "inventory panels say ok"
        assert session.scalar(select(func.count()).select_from(ServiceInstance)) == 48
        closed = dict(session.execute(select(TicketRow.id, TicketRow.closed_at)).all())
        assert closed["SEC-INC-48180"] == at(2026, 10, 26, 9, 10)
        assert closed["SEC-INC-48198"] is None
        live_work_item = "SEC-INC-48213"
        assert live_work_item not in closed
        assert session.scalar(select(func.count()).select_from(TicketWatcher)) == len(
            HISTORY_ROWS["ticket_watchers"]
        )
