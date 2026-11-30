"""AN-026 (ADR 0029 IR9): the insider demo's people, cases and the changed SEC-INC-48198.

The data checks run on the seed's definitions (``rows.build``); the database checks on the
demo database of ``conftest.py`` (seeded twice through ``vs-db seed demo``).
"""

import json
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import text

from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalSubjectType,
    Classification,
    Priority,
    Role,
    TicketType,
)
from vibesoar_contracts.tickets import INSIDER_CASE_TITLE
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db.seed.demo import cases, insider, operations, org, tickets
from vibesoar_db.seed.demo.model import DEMO_DAY, Decision
from vibesoar_db.seed.demo.rows import build
from vibesoar_policy.config.insider.compiler import compile_baseline

from .conftest import SeededDatabase

ROWS = {table.model.__tablename__: table.rows for table in build()}
TICKETS = {str(r["id"]): r for r in ROWS["tickets"]}
CASE_IDS = {c.ticket.id for c in insider.CASES}
REALM = Path(__file__).parents[4] / "infra" / "keycloak" / "import" / "vibesoar-realm.json"
HR_LEGAL = {"hbaer": ("hr-er", Role.HR_CASE_OFFICER), "ylang": ("legal", Role.LEGAL_COUNSEL)}
HR_LEGAL["mkessler"] = ("legal", Role.LEGAL_COUNSEL)
UEBA_CASE_TITLES = ("UEBA risk: ", "UEBA alert risk (")
"""``vibesoar_api.insider_cases.service.UEBA_CASE_TITLES`` (IRG1: an incident
``openUserRiskCase`` opened); the API is not imported here (its import order is AN-023's)."""


def moment(value: object) -> datetime:
    assert isinstance(value, datetime), value
    return value


def _folded(value: str) -> str:
    return " ".join(value.casefold().split())


def aliases_in(value: object) -> list[str]:
    """Every alias of SEC-INC-48198's subject in ``value``, case-insensitively and with any
    white space between words, as AN-022's property test reads them."""
    folded = _folded(value) if isinstance(value, str) else _folded(json.dumps(value, default=str))
    return [a for a in insider.SUBJECT_ALIASES if _folded(a) in folded]


def _realm_users() -> dict[str, dict[str, object]]:
    realm = json.loads(REALM.read_text(encoding="utf-8"))
    return {str(u["username"]): u for u in realm["users"]}


def test_hr_and_legal_are_in_the_realm_and_the_seed_with_one_case_role() -> None:
    users = _realm_users()
    seeded = {u.id: u for u in org.USERS}
    teams = {g.id: g for g in org.GROUPS}
    for login, (team, role) in HR_LEGAL.items():
        assert users[login]["realmRoles"] == [role.value], login
        assert users[login]["groups"] == [f"/{team}"], login
        assert users[login]["attributes"] == {"clearance": ["confidential"]}, login
        assert seeded[login].roles == (role,), login
        assert login in teams[team].members
        assert [g.id for g in org.GROUPS if login in g.members] == [team], login
    assert teams["hr-er"].members == ("hbaer",)
    assert set(teams["legal"].members) == {"ylang", "mkessler"}
    assert {seeded[p].display_name for p in HR_LEGAL} == {"H. Baer", "Y. Lang", "M. Kessler"}


def test_hr_and_legal_are_in_no_soc_team_and_own_no_work_item() -> None:
    soc = {g.id for g in org.GROUPS} - {"hr-er", "legal"}
    for group in org.GROUPS:
        if group.id in soc:
            assert not set(group.members) & set(HR_LEGAL), group.id
    for team in ("hr-er", "legal"):
        assert not [t for t in TICKETS.values() if t["assignment_group_id"] == team], team
    users = _realm_users()
    for login, user in users.items():
        if login not in HR_LEGAL:
            roles = user["realmRoles"]
            assert isinstance(roles, list)
            assert not {"hr_case_officer", "legal_counsel"} & set(roles), login


def test_pfrei_investigates_in_insider_risk_and_stays_in_soc_l2() -> None:
    teams = {g.id: g for g in org.GROUPS}
    assert "pfrei" in teams["insider-risk"].members
    assert "pfrei" in teams["soc-l2"].members
    pfrei = {u.id: u for u in org.USERS}["pfrei"]
    assert Role.ANALYST_L2 in pfrei.roles


def test_a_cid_case_is_opened_and_worked_by_a_cid_cleared_member_of_the_team() -> None:
    """AN-047 (ADR 0029 IR1 and IR3 amendment): the API refuses a ``cid`` case to an opener
    without ``cid`` clearance, so the seed never shows one. SEC-ITP-48199 is E. Sutter's:
    she opened it, works it, asked for its reveal and recorded its outcome; P. Frei
    (``confidential``) follows it as a watcher."""
    realm = json.loads(REALM.read_text(encoding="utf-8"))
    clearance = {
        str(u["username"]): u.get("attributes", {}).get("clearance", ["internal"])
        for u in realm["users"]
    }
    for case in insider.CASES:
        if case.ticket.classification is not Classification.CID:
            continue
        workers = {
            case.opened_by,
            case.outcome_recorded_by,
            *(r.requested_by for r in case.reveals),
        }
        workers |= {e.actor for e in case.ticket.events if not isinstance(e, Decision)}
        for login in workers - {None}:
            assert clearance[str(login)] == ["cid"], (case.ticket.id, login)
    dlp = TICKETS[insider.DLP_CASE]
    assert (dlp["created_by"], dlp["requester_id"], dlp["assignee_id"]) == ("esutter",) * 3
    record = {r["ticket_id"]: r for r in ROWS["insider_cases"]}[insider.DLP_CASE]
    assert (record["opened_by"], record["outcome_recorded_by"]) == ("esutter", "esutter")
    watchers = {
        str(w["user_id"]) for w in ROWS["ticket_watchers"] if w["ticket_id"] == insider.DLP_CASE
    }
    assert watchers == {"pfrei"}
    assert clearance["pfrei"] == ["confidential"]


def test_every_state_of_the_insider_workflow_is_seeded_once_per_case() -> None:
    states = {cid: TICKETS[cid]["state"] for cid in CASE_IDS}
    assert states == {
        insider.HR_CASE: "closed",
        insider.DLP_CASE: "referred",
        insider.WHISTLEBLOWING_CASE: "open",
        insider.LEGAL_CASE: "investigating",
    }
    assert set(states.values()) == set(workflow_for(TicketType.INSIDER_CASE).states)


def test_the_cases_look_as_opened_by_the_api() -> None:
    """The priority is ``insider_cases.service.CASE_PRIORITY``; a case is linked to its
    trigger, never its child (IR1)."""
    for case_id in CASE_IDS:
        row = TICKETS[case_id]
        assert row["type"] is TicketType.INSIDER_CASE
        assert row["title"] == INSIDER_CASE_TITLE
        assert row["assignment_group_id"] == insider.OWNING_TEAM
        assert row["priority"] is Priority.MEDIUM
        assert row["sla_policy_id"] is None
        assert row["parent_id"] is None
        assert row["classification"] in {Classification.CONFIDENTIAL, Classification.CID}
    assert TICKETS[insider.DLP_CASE]["classification"] is Classification.CID
    assert not [r for r in ROWS["ticket_sla_clocks"] if r["ticket_id"] in CASE_IDS]
    records = {r["ticket_id"]: r for r in ROWS["insider_cases"]}
    assert set(records) == CASE_IDS
    assert records[insider.DLP_CASE]["trigger_kind"] == "dlp_incident"
    assert records[insider.DLP_CASE]["trigger_ticket_id"] == "SEC-INC-48198"
    assert records[insider.DLP_CASE]["outcome_kind"] == "referred_hr"
    assert records[insider.HR_CASE]["trigger_kind"] == "hr_referral"
    assert records[insider.HR_CASE]["opened_by"] == "hbaer"
    assert records[insider.HR_CASE]["trigger_ticket_id"] is None
    assert records[insider.LEGAL_CASE]["opened_by"] == "ylang"
    for record in records.values():
        assert record["legal_entity_id"] == insider.CH
        assert record["config_sha256"] == insider.INSIDER_V1_SHA256
        assert moment(record["review_at"]) == moment(record["opened_at"]) + timedelta(days=30)


def test_the_config_sha256_is_the_shipped_insider_version_1() -> None:
    compiled = compile_baseline()
    assert compiled.sha256() == insider.INSIDER_V1_SHA256
    assert compiled.guardrails.review.period_days == insider.REVIEW_DAYS
    assert compiled.guardrails.reveal.default_days == insider.REVEAL_DAYS
    assert compiled.guardrails.retention.no_finding_days == 30
    assert insider.CH in compiled.legal_entity_ids


def test_the_reveal_is_four_eyes_hr_then_legal_for_e_sutter_only_14_days() -> None:
    [reveal] = ROWS["insider_reveals"]
    assert reveal["case_id"] == insider.DLP_CASE
    assert reveal["requested_by"] == "esutter"
    assert reveal["readers"] == []
    assert reveal["duration_days"] == 14
    assert reveal["status"] == "approved"
    steps = sorted(
        (r for r in ROWS["approvals"] if r["subject_type"] is ApprovalSubjectType.INSIDER_REVEAL),
        key=lambda r: int(str(r["step"])),
    )
    assert [(s["step"], s["approver_id"]) for s in steps] == [(1, "hbaer"), (2, "ylang")]
    assert all(s["decision"] is ApprovalDecision.APPROVE for s in steps)
    assert all(s["subject_id"] == str(reveal["id"]) for s in steps)
    assert all(s["requested_by"] == "esutter" for s in steps)
    assert reveal["approved_at"] == steps[1]["decided_at"]
    assert moment(reveal["expires_at"]) == moment(steps[1]["decided_at"]) + timedelta(days=14)


def test_the_hr_referral_case_is_closed_31_days_before_the_demo_day() -> None:
    row = TICKETS[insider.HR_CASE]
    assert row["closed_at"] == DEMO_DAY - timedelta(days=31)
    record = {r["ticket_id"]: r for r in ROWS["insider_cases"]}[insider.HR_CASE]
    assert record["outcome_kind"] == "no_finding"
    assert record["outcome_recorded_at"] == row["closed_at"]
    due = compile_baseline().guardrails.retention.no_finding_days
    assert moment(row["closed_at"]) + timedelta(days=due) < DEMO_DAY


def test_every_time_is_fixed_before_the_demo_day() -> None:
    for case in insider.CASES:
        assert all(e.at <= DEMO_DAY for e in case.ticket.events), case.ticket.id
        assert case.opened_at <= DEMO_DAY
    assert insider.HOLD_ORDERED_AT < DEMO_DAY
    assert all(confirmed < DEMO_DAY for *_, confirmed in insider.HOLD_TASKS)


def test_the_ueba_only_incident_is_never_a_trigger() -> None:
    row = TICKETS[insider.UEBA_INCIDENT]
    assert row["type"] is TicketType.INCIDENT
    assert str(row["title"]).startswith(UEBA_CASE_TITLES)
    assert row["assignment_group_id"] == "soc-l2"
    assert not aliases_in(row)


def test_the_cases_are_in_the_catalogue_below_the_live_start() -> None:
    catalogue = {t.id for t in tickets.TICKETS}
    assert {*CASE_IDS, insider.UEBA_INCIDENT} <= catalogue
    assert {*CASE_IDS, insider.UEBA_INCIDENT} <= set(TICKETS)
    numbers = [t.number for t in tickets.TICKETS]
    assert len(numbers) == len(set(numbers))


def _texts_of(ticket_id: str) -> list[object]:
    found: list[object] = [TICKETS[ticket_id]["title"], TICKETS[ticket_id]["description_md"]]
    found += [r["text_md"] for r in ROWS["activity_entries"] if r["ticket_id"] == ticket_id]
    return found


def test_no_case_text_names_the_subject() -> None:
    for case_id in CASE_IDS:
        for value in _texts_of(case_id):
            assert not aliases_in(value), (case_id, aliases_in(value))
    for row in (*ROWS["insider_cases"], *ROWS["insider_reveals"]):
        assert not aliases_in({k: v for k, v in row.items() if isinstance(v, str)}), row
    for row in ROWS["approvals"]:
        if row["subject_type"] is ApprovalSubjectType.INSIDER_REVEAL:
            assert not aliases_in(row["note"])
    hold = [insider.HOLD_REASON, *(what for _, what, _, _ in insider.HOLD_TASKS)]
    hold += [ref for *_, ref, _ in insider.HOLD_TASKS] + [insider.hold_note("LH-1")]
    assert not aliases_in(hold)


def test_sec_inc_48198_loses_the_employees_name_in_its_description_and_comments() -> None:
    """IR9: the description, every comment and the hold comment carry no alias; the DLP
    alert's entity references remain for the incident's readers."""
    assert not aliases_in(TICKETS["SEC-INC-48198"]["description_md"])
    assert TICKETS["SEC-INC-48198"]["cid_fields"] == ["descriptionMd"]
    for row in ROWS["activity_entries"]:
        if row["ticket_id"] == "SEC-INC-48198":
            assert not aliases_in(row["text_md"]), row["text_md"]
    comments = [
        str(r["text_md"]) for r in ROWS["activity_entries"] if r["ticket_id"] == "SEC-INC-48198"
    ]
    [hold] = [c for c in comments if "LH-2026-019" in c]
    assert "hold record" in hold
    refs = {r["entity_ref"] for r in ROWS["activity_entries"] if r["ticket_id"] == "SEC-INC-48198"}
    assert {insider.SUBJECT, insider.SUBJECT_DEVICE} <= refs


def test_the_dlp_signal_of_sec_inc_48198_names_its_subject() -> None:
    [dlp] = [s for s in operations.SIGNALS if s.ticket_id == "SEC-INC-48198"]
    assert (dlp.source_id, dlp.external_id) == insider.DLP_SIGNAL
    assert dlp.entity_refs == (cases.DEPARTING_RM_USER, cases.DEPARTING_RM_LAPTOP)
    assert cases.DEPARTING_RM_USER == insider.SUBJECT


def _as_owner(demo_db: SeededDatabase, sql: str, **params: object) -> list[tuple[object, ...]]:
    with demo_db.engine.connect() as connection:
        return [tuple(r) for r in connection.execute(text(sql), params)]


def test_every_case_has_one_subject_link_and_a_pseudonym(demo_db: SeededDatabase) -> None:
    for case in insider.CASES:
        found = _as_owner(
            demo_db,
            "SELECT pseudonym_id, pseudonym_label FROM insider_subject_pseudonym(:c)",
            c=case.ticket.id,
        )
        assert len(found) == 1, case.ticket.id
        pseudonym, label = found[0]
        assert str(pseudonym).startswith("psn-")
        assert str(label).startswith("Subject ")
    [(matched,)] = _as_owner(
        demo_db,
        "SELECT in_entities FROM insider_subject_match(:c, ARRAY[:s])",
        c=insider.DLP_CASE,
        s=insider.SUBJECT,
    )
    assert matched is True


def test_the_legal_hold_holds_the_case_and_its_trigger(demo_db: SeededDatabase) -> None:
    """The fixture seeds twice; the hold is ordered once."""
    holds = _as_owner(
        demo_db,
        "SELECT id, status, ordered_by FROM legal_holds WHERE legal_reference = :r",
        r=insider.LEGAL_REFERENCE,
    )
    assert len(holds) == 1
    hold_id, status, ordered_by = holds[0]
    assert (status, ordered_by) == ("active", "ylang")
    objects = _as_owner(
        demo_db,
        "SELECT object_kind, object_id FROM legal_hold_objects WHERE hold_id = :h",
        h=hold_id,
    )
    kinds = sorted(str(k) for k, _ in objects)
    assert kinds == ["signal", "ticket", "ticket"]
    assert {str(o) for k, o in objects if k == "ticket"} == {insider.DLP_CASE, "SEC-INC-48198"}
    for ticket_id in (insider.DLP_CASE, "SEC-INC-48198"):
        [(active,)] = _as_owner(demo_db, "SELECT legal_hold_active('ticket', :t)", t=ticket_id)
        assert active is True
    tasks = _as_owner(
        demo_db,
        "SELECT object_ref, confirmed_by, product_reference FROM legal_hold_tasks "
        "WHERE hold_id = :h ORDER BY created_at",
        h=hold_id,
    )
    assert [t[0] for t in tasks] == [what for _, what, _, _ in insider.HOLD_TASKS]
    assert all(t[1] == "ylang" and t[2] for t in tasks)
    notes = _as_owner(
        demo_db,
        "SELECT ticket_id FROM activity_entries WHERE text_md = :n",
        n=insider.hold_note(str(hold_id)),
    )
    assert sorted(str(n) for (n,) in notes) == sorted([insider.DLP_CASE, "SEC-INC-48198"])


def test_a_second_seed_changes_nothing_of_the_insider_demo(demo_db: SeededDatabase) -> None:
    for table in (
        "insider_cases",
        "insider_reveals",
        "legal_holds",
        "legal_hold_objects",
        "legal_hold_tasks",
    ):
        assert demo_db.first[table] == demo_db.second[table], table
        assert demo_db.first[table], table


def test_the_seed_extends_no_review_date() -> None:
    """AN-103: every seeded case keeps the review date it was opened with (``periodDays``
    of version 1); the play extends the cases a story works through the product, never the
    seed (no seeded chain of Legal approvals)."""
    found = insider.rows({c.ticket.id for c in insider.CASES})
    for row in found.cases:
        opened = row["opened_at"]
        assert isinstance(opened, datetime)
        assert row["review_at"] == opened + timedelta(days=insider.REVIEW_DAYS), row["ticket_id"]
    assert {a["subject_type"] for a in found.approvals} == {ApprovalSubjectType.INSIDER_REVEAL}
