"""The impact report and the simulation (CF-022, ADR 0017 section 3), pure.

Two changes of the baseline are checked person by person:

- **GP-009 removed**: every person eligible for ``analyst_l1``, ``analyst_l2``,
  ``incident_responder`` or ``soc_lead`` loses ``ticket.read`` with scope ``global`` on
  the three firewall types (back to their ``provenance`` scope), and nobody gains;
- **demo version 2** (C14, ``needToKnow.hr.grantedToTeams: [insider-risk]``): ``pfrei``
  gains ``need-to-know:hr``, and nobody loses.

The directory below is fictional (the demo people's ids, roles and IdP groups).
"""

from datetime import UTC, datetime

import pytest
from config_helpers import GP_009, changed

from vibesoar_contracts.config import (
    AccessImpact,
    AccessScope,
    ApprovalStepKind,
    ConfigDomainId,
    ImpactArea,
    ImpactDiffLine,
    ImpactDirection,
    PermissionRef,
    ReadCountChange,
)
from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_baseline, compile_rbac
from vibesoar_policy.config.gate import ImpactFacts
from vibesoar_policy.config.impact import (
    MAX_LINES,
    MAX_PEOPLE,
    TICKET_ACTIONS,
    ImpactTooLargeError,
    Person,
    ReadClass,
    ReadsByPerson,
    ReadTally,
    SetReads,
    SimulationSide,
    capped_diff,
    compute,
    gainers,
    losers,
    probe,
    read_changes,
    reads_alike,
    role_sets,
    simulate,
    structural_diff,
    without_read_counts,
)
from vibesoar_policy.model import Action, Resource, ResourceKind

SINGLE_POLICY_SOURCE = True
"""The documents are compiled here, so one run is enough."""

NOW = datetime(2026, 11, 10, 9, 0, tzinfo=UTC)
FIREWALL = (
    TicketType.FIREWALL_CHANGE,
    TicketType.FIREWALL_REQUEST,
    TicketType.RULE_RECERTIFICATION,
)
SOC = frozenset({Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD})
E = Role.EMPLOYEE

DIRECTORY = (
    Person("avogel", frozenset({Role.ANALYST_L1}), frozenset({"soc-l1"})),
    Person(
        "rkeller",
        frozenset({E, Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER}),
        frozenset({"soc-l2"}),
        Classification.CONFIDENTIAL,
    ),
    Person(
        "pfrei",
        frozenset({Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD}),
        frozenset({"soc-l2", "soc-leads", "insider-risk"}),
        Classification.CONFIDENTIAL,
    ),
    Person("msteiner", frozenset({Role.APPROVER, Role.AUDITOR}), frozenset({"network-security"})),
    Person("sbrunner", frozenset({Role.APPROVER}), frozenset({"ciso-office"})),
    Person("auditor1", frozenset({Role.AUDITOR}), frozenset()),
    Person("admin1", frozenset({Role.PLATFORM_ADMIN}), frozenset()),
    Person("droth", frozenset({E}), frozenset()),
)

BASE = compile_baseline()
WITHOUT_GP_009 = compile_rbac(changed("roles", GP_009, ""))
DEMO_V2 = compile_rbac(
    changed("attributes", "grantedToTeams: []", "grantedToTeams: [insider-risk]")
)


def _report(
    after: CompiledRbac, reads: dict[str, dict[frozenset[Role], SetReads]] | None = None
) -> AccessImpact:
    return compute(
        impact_id="00000000-0000-4000-8000-000000000022",
        domain=ConfigDomainId.RBAC,
        version=2,
        against_version=1,
        before=BASE,
        after=after,
        people=DIRECTORY,
        directory_synced_at=NOW,
        now=NOW,
        reads=reads,
    )


def _ref(ticket_type: TicketType, scope: AccessScope) -> PermissionRef:
    return PermissionRef(action=Action.TICKET_READ.value, ticket_type=ticket_type, scope=scope)


def test_gp_009_removed_every_soc_person_loses_the_firewall_reads_and_nobody_gains() -> None:
    """The impact report of removing GP-009."""
    report = _report(WITHOUT_GP_009)
    soc_people = {p.user_id for p in DIRECTORY if p.eligible & SOC}
    assert soc_people == {"avogel", "rkeller", "pfrei"}
    assert losers(report) == soc_people
    assert gainers(report) == frozenset()
    assert (report.totals.people_gaining, report.totals.people_losing) == (0, 3)
    assert report.narrower
    assert not report.wider
    lost = {_ref(t, AccessScope.GLOBAL) for t in FIREWALL}
    for person in DIRECTORY:
        for roles in role_sets(BASE, person.eligible):
            listed = [p for p in report.people if p.user_id == person.user_id]
            entry = next((p for p in listed if frozenset(p.role_set) == roles), None)
            if roles & SOC:
                assert entry is not None, (person.user_id, roles)
                assert set(entry.lost) == lost
                assert entry.gained == []
            else:
                assert entry is None, (person.user_id, roles)


def test_gp_009_removed_goes_back_to_the_provenance_scope() -> None:
    lines = [d for d in structural_diff(BASE, WITHOUT_GP_009) if d.area is ImpactArea.TYPE_READ]
    assert {(d.role, d.ticket_type) for d in lines} == {(r, t) for r in SOC for t in FIREWALL}
    assert {(d.before, d.after, d.direction) for d in lines} == {
        ("global", None, ImpactDirection.NARROWER)
    }
    for role in SOC:
        assert WITHOUT_GP_009.policy.rules[role][Action.TICKET_READ].value == "provenance"


def test_demo_v2_pfrei_gains_hr_need_to_know_and_nobody_loses() -> None:
    """Demo version 2 (C14): the report lists every role set of pfrei that holds a role of
    the need-to-know ceiling."""
    report = _report(DEMO_V2)
    assert gainers(report) == {"pfrei"}
    assert losers(report) == frozenset()
    assert report.wider
    assert not report.narrower
    hr = PermissionRef(need_to_know="hr")
    assert all(p.gained == [hr] and p.lost == [] for p in report.people)
    assert {frozenset(p.role_set) for p in report.people} == set(
        role_sets(DEMO_V2, DIRECTORY[2].eligible)
    )
    [line] = structural_diff(BASE, DEMO_V2)
    assert (line.path, line.after, line.direction) == (
        "attributes.needToKnow.hr.grantedToTeams",
        "insider-risk",
        ImpactDirection.WIDER,
    )


def test_an_unchanged_version_lists_nobody() -> None:
    report = _report(BASE)
    assert report.diff == []
    assert report.people == []
    assert not report.wider
    assert not report.narrower


def _tally(**counts: int) -> ReadTally:
    return {(TicketType.FIREWALL_REQUEST, ReadClass(k)): v for k, v in counts.items()}


def test_read_changes_by_type_and_classification() -> None:
    before = _tally(internal=4, confidential=2, cid_masked=1, cid_revealed=1)
    after = _tally(internal=1, confidential=2, cid_masked=2)
    assert read_changes(before, after) == [
        ReadCountChange(
            ticket_type=TicketType.FIREWALL_REQUEST,
            classification=Classification.INTERNAL,
            before=4,
            after=1,
        )
    ]
    assert read_changes(None, None) == []


def test_read_counts_enter_the_report_its_hash_and_the_gainers() -> None:
    """droth reads more with no permission change (for example through the portal)."""
    avogel = frozenset({Role.ANALYST_L1})
    reads = {
        "avogel": {avogel: SetReads(_tally(internal=7), _tally(internal=2))},
        "droth": {frozenset({E}): SetReads(_tally(internal=1), _tally(internal=3))},
    }
    report = _report(WITHOUT_GP_009, reads)
    entry = next(p for p in report.people if p.user_id == "avogel")
    assert entry.read_changes == [
        ReadCountChange(
            ticket_type=TicketType.FIREWALL_REQUEST,
            classification=Classification.INTERNAL,
            before=7,
            after=2,
        )
    ]
    assert report.totals.largest_read_change == 5
    assert "droth" in gainers(report)
    assert report.totals.people_gaining == 0
    assert report.report_sha256 != _report(WITHOUT_GP_009).report_sha256
    assert _report(WITHOUT_GP_009).totals.largest_read_change is None

    admin_view = without_read_counts(report)
    assert admin_view.report_sha256 == report.report_sha256
    assert admin_view.totals.largest_read_change is None
    assert all(p.read_changes is None for p in admin_view.people)
    assert "droth" not in {p.user_id for p in admin_view.people}
    AccessImpact.model_validate(admin_view.model_dump(mode="json", by_alias=True))


def test_reads_alike_follows_the_read_rows_only() -> None:
    l1 = frozenset({Role.ANALYST_L1})
    assert reads_alike(BASE.policy, DEMO_V2.policy, l1)
    assert not reads_alike(BASE.policy, WITHOUT_GP_009.policy, l1)
    assert reads_alike(BASE.policy, WITHOUT_GP_009.policy, frozenset({Role.APPROVER}))


FW_REQUEST = Resource(
    kind=ResourceKind.TICKET,
    id="FW-REQ-90001",
    ticket_id="FW-REQ-90001",
    ticket_type=TicketType.FIREWALL_REQUEST,
    state="waiting_for_approval",
    classification=Classification.INTERNAL,
    assignment_group_id="network-security",
    requester_id="droth",
    creator_id="droth",
)


def _side(
    version: int, compiled: CompiledRbac, sets: tuple[frozenset[Role], ...]
) -> SimulationSide:
    return SimulationSide(version, compiled, sets, {s: _tally(internal=version) for s in sets})


def test_simulation_shows_prod_and_the_candidate_side_by_side() -> None:
    avogel = DIRECTORY[0]
    prod = _side(1, BASE, role_sets(BASE, avogel.eligible))
    other = _side(2, WITHOUT_GP_009, role_sets(WITHOUT_GP_009, avogel.eligible))
    result = simulate(user_id="avogel", eligible=avogel.eligible, prod=prod, other=other)
    assert result.role_sets == [[Role.ANALYST_L1]]
    by_type = {t.ticket_type: t for t in result.types}
    assert set(by_type) == set(TicketType)
    fw = by_type[TicketType.FIREWALL_REQUEST]
    read = Action.TICKET_READ.value
    assert {g.scope for g in fw.prod.actions if g.action == read} == {AccessScope.GLOBAL}
    assert {g.scope for g in fw.other.actions if g.action == read} == {AccessScope.PROVENANCE}
    assert fw.differs
    assert (fw.prod.readable.internal, fw.other.readable.internal) == (1, 2)
    assert by_type[TicketType.ACCESS_REQUEST].prod.actions
    assert result.counts_only is False


def test_simulation_lists_the_approval_steps_a_person_could_fill() -> None:
    msteiner = DIRECTORY[3]
    sets = (frozenset({Role.APPROVER}),)
    result = simulate(
        user_id="msteiner",
        eligible=msteiner.eligible,
        prod=_side(1, BASE, sets),
        other=_side(1, BASE, sets),
    )
    fw = next(t for t in result.types if t.ticket_type is TicketType.FIREWALL_REQUEST)
    kinds = {s.kind for s in fw.prod.approval_steps}
    assert ApprovalStepKind.REQUEST in kinds
    assert ApprovalStepKind.ACTION_RUN in kinds
    assert all(s.ticket_type in (None, TicketType.FIREWALL_REQUEST) for s in fw.prod.approval_steps)
    assert result.conflicts
    assert result.conflicts[0].role in (Role.APPROVER, Role.AUDITOR)
    assert Role.APPROVER in result.step_up_roles


def test_the_probe_decides_every_ticket_action_under_both_versions() -> None:
    avogel = DIRECTORY[0]
    sets = role_sets(BASE, avogel.eligible)
    found = probe(
        ticket_id=FW_REQUEST.id,
        resource=FW_REQUEST,
        user_id="avogel",
        group_ids=avogel.group_ids,
        clearance=Classification.CONFIDENTIAL,
        prod=_side(1, BASE, sets),
        other=_side(2, WITHOUT_GP_009, sets),
    )
    assert [d.action for d in found.decisions] == [a.value for a in TICKET_ACTIONS]
    read = next(d for d in found.decisions if d.action == Action.TICKET_READ.value)
    assert (read.prod_allowed, read.other_allowed) == (True, False)
    assert read.other_reason == "out_of_scope"
    comment = next(d for d in found.decisions if d.action == Action.TICKET_COMMENT.value)
    assert not comment.prod_allowed
    assert not comment.other_allowed

    counted = simulate(
        user_id="avogel",
        eligible=avogel.eligible,
        prod=_side(1, BASE, sets),
        other=_side(2, WITHOUT_GP_009, sets),
        ticket_probe=found,
        counts_only=True,
    )
    assert counted.ticket_probe is None
    assert counted.counts_only


def _many(after: CompiledRbac, people: tuple[Person, ...], reads: ReadsByPerson) -> AccessImpact:
    """An impact report for the limits and directions of the security review CF-T1."""
    return compute(
        impact_id="00000000-0000-4000-8000-000000000023",
        domain=ConfigDomainId.RBAC,
        version=2,
        against_version=1,
        before=BASE,
        after=after,
        people=people,
        directory_synced_at=NOW,
        now=NOW,
        reads=reads,
    )


def test_a_gainer_is_never_cut_from_a_large_report() -> None:
    """More than ``MAX_PEOPLE`` rows: the losers are cut, never the gainer who sorts last
    (G5: a cut gainer could approve or promote their own gain)."""
    losers_ = tuple(
        Person(f"analyst{n:05d}", frozenset({Role.ANALYST_L1}), frozenset({"soc-l1"}))
        for n in range(MAX_PEOPLE + 1)
    )
    late = Person("zz-late-gainer", frozenset({E}), frozenset())
    reads: ReadsByPerson = {
        late.user_id: {frozenset({E}): SetReads(_tally(internal=1), _tally(internal=3))}
    }
    report = _many(WITHOUT_GP_009, (*losers_, late), reads)
    assert len(report.people) == MAX_PEOPLE
    assert "zz-late-gainer" in gainers(report)
    assert report.people[-1].user_id == "zz-late-gainer", "kept in user order"
    assert report.narrower
    AccessImpact.model_validate(report.model_dump(mode="json", by_alias=True))


def test_a_report_whose_gainers_do_not_fit_is_refused() -> None:
    """Fail closed: no report is better than a report without every gainer."""
    people = tuple(
        Person(f"reader{n:05d}", frozenset({E}), frozenset()) for n in range(MAX_PEOPLE + 1)
    )
    more = {frozenset({E}): SetReads(_tally(internal=1), _tally(internal=2))}
    reads: ReadsByPerson = {p.user_id: more for p in people}
    with pytest.raises(ImpactTooLargeError):
        _many(BASE, people, reads)


def test_the_direction_comes_from_the_full_diff() -> None:
    """A cut diff keeps a widening line that only the full diff had beyond the cut."""

    def line(n: int, direction: ImpactDirection) -> ImpactDiffLine:
        return ImpactDiffLine(
            area=ImpactArea.APPROVAL,
            path=f"approvals.x{n}",
            before="a",
            after="b",
            direction=direction,
        )

    lines = [line(n, ImpactDirection.NARROWER) for n in range(MAX_LINES + 10)]
    lines.append(line(MAX_LINES + 10, ImpactDirection.WIDER))
    cut = capped_diff(lines)
    assert len(cut) == MAX_LINES
    assert any(d.direction is ImpactDirection.WIDER for d in cut)
    assert any(d.direction is ImpactDirection.NARROWER for d in cut)
    assert cut == sorted(cut, key=lambda d: int(d.path.removeprefix("approvals.x")))
    assert capped_diff(lines[:10]) == lines[:10]


def test_swapping_approver_roles_while_adding_a_step_is_both() -> None:
    """``high: [responder_or_approver]`` to two ``analyst_l2`` steps: more steps, lower
    approvers. Not a narrowing: it needs the owner approval and is no emergency."""
    swapped = compile_rbac(
        changed(
            "approvals",
            "high: [{ roles: responder_or_approver }]",
            "high: [{ roles: [analyst_l2] }, { roles: [analyst_l2] }]",
        )
    )
    [line] = structural_diff(BASE, swapped)
    assert (line.path, line.direction) == ("approvals.actionRuns.high", ImpactDirection.BOTH)
    report = _report(swapped)
    assert report.wider
    facts = ImpactFacts(
        sha256=report.report_sha256,
        against_version=1,
        directory_synced_at=NOW,
        gainers=gainers(report),
        losers=losers(report),
        wider=report.wider,
        narrower=report.narrower,
    )
    assert not facts.only_narrows


def test_only_adding_an_approval_step_narrows_and_only_removing_one_widens() -> None:
    added = compile_rbac(
        changed(
            "approvals",
            "high: [{ roles: responder_or_approver }]",
            "high: [{ roles: responder_or_approver }, { roles: approver }]",
        )
    )
    [line] = structural_diff(BASE, added)
    assert line.direction is ImpactDirection.NARROWER
    [back] = structural_diff(added, BASE)
    assert back.direction is ImpactDirection.WIDER
