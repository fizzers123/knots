"""CF-011: the guardrails G1 to G17, one function each, called by the compiler.

The baseline passes every one. For each guardrail there is a document (or, for what no
document can express, a stored compiled value) that breaks it and is refused with its
schema path, its reason and the guardrail, for example
``roles.platform_admin.actions.ticket.read``, ``approvals.actionRuns.critical``,
``attributes.teams.knots-canary``, ``roles.auditor.actions.ticket.comment`` and a
``config.*`` key.
"""

import json

import pytest
from config_helpers import changed, refusals_of, triples

from vibesoar_policy.config.compiler import compile_baseline, load_compiled
from vibesoar_policy.config.guardrails import GUARDRAILS, check_compiled
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail

G = Guardrail
ADMIN_ACTIONS = "      platform.read: global\n"
AUDITOR_ACTIONS = "      audit.read: global\n"

BREAKING: list[tuple[Guardrail, str, str, str, str, str]] = [
    (
        G.G1,
        "approvals",
        "  joiner: [{ roles: approver }]",
        "  joiner: [{ roles: [] }]",
        "approvals.requests.joiner[0]",
        "empty_role_set",
    ),
    (
        G.G1,
        "roles",
        "      ticket.update: work\n",
        "      ticket.update: wider\n",
        "roles.analyst_l1.actions.ticket.update",
        "unknown_value",
    ),
    (
        G.G2,
        "attributes",
        "  claim: clearance",
        "  claim: acr",
        "attributes.clearance.claim",
        "reserved_claim",
    ),
    (
        G.G3,
        "roles",
        "      cid.reveal: work\n",
        "      cid.reveal: global\n",
        "roles.analyst_l1.actions.cid.reveal",
        "reveal_scope_too_wide",
    ),
    (
        G.G3,
        "roles",
        AUDITOR_ACTIONS,
        AUDITOR_ACTIONS + "      cid.reveal: involved\n",
        "roles.auditor.actions.cid.reveal",
        "reveal_without_business_role",
    ),
    (
        G.G4,
        "approvals",
        "  critical: [{ roles: responder_or_approver }, { roles: approver }]",
        "  critical: [{ roles: responder_or_approver }]",
        "approvals.actionRuns.critical",
        "below_floor",
    ),
    (
        G.G4,
        "approvals",
        "  critical: [{ roles: responder_or_approver }, { roles: approver }]",
        "  critical: [{ roles: approver }, { roles: responder_or_approver }]",
        "approvals.actionRuns.critical[1]",
        "last_step_not_approver",
    ),
    (
        G.G4,
        "approvals",
        "  medium: [{ roles: senior }]",
        "  medium: []",
        "approvals.actionRuns.medium",
        "below_floor",
    ),
    (
        G.G4,
        "approvals",
        "  leaver: [] # only removes access\n",
        "",
        "approvals.requests.leaver",
        "missing_key",
    ),
    (
        G.G4,
        "approvals",
        "  joiner: [{ roles: approver }]",
        "  joiner: []",
        "approvals.requests.joiner",
        "below_floor",
    ),
    (
        G.G4,
        "approvals",
        "  mover:",
        "  incident: [{ roles: approver }]\n  mover:",
        "approvals.requests.incident",
        "not_approvable_type",
    ),
    (
        G.G4,
        "approvals",
        "  service_request: [{ roles: approver }]",
        "  service_request: [{ roles: approver, scope: assigned }]",
        "approvals.requests.service_request[0]",
        "assigned_outside_routed",
    ),
    (
        G.G4,
        "approvals",
        "    - { roles: [employee, approver], scope: assigned } # service owner",
        "    - { roles: [employee, approver] }",
        "approvals.routed.access_request[1]",
        "routed_step_not_assigned",
    ),
    (
        G.G4,
        "approvals",
        "routed: # when",
        "routed:\n  joiner: [{ roles: approver, scope: assigned }]\n#",
        "approvals.routed.joiner",
        "not_routable_type",
    ),
    (
        G.G4,
        "approvals",
        "reclassifyDowngrade: [{ roles: approver, scope: data_owner }]",
        "reclassifyDowngrade: [{ roles: approver }]",
        "approvals.reclassifyDowngrade",
        "data_owner_step_missing",
    ),
    (
        G.G4,
        "approvals",
        "accessSession: [{ roles: approver }]",
        "accessSession: []",
        "approvals.accessSession",
        "below_floor",
    ),
    (
        G.G5,
        "approvals",
        "accessSession:",
        "platformRequirement: []\naccessSession:",
        "approvals.platformRequirement",
        "unknown_key",
    ),
    (
        G.G6,
        "roles",
        ADMIN_ACTIONS,
        ADMIN_ACTIONS + "      ticket.read: global\n",
        "roles.platform_admin.actions.ticket.read",
        "business_data_for_admin",
    ),
    (
        G.G6,
        "roles",
        ADMIN_ACTIONS,
        ADMIN_ACTIONS + "      inventory.read: global\n",
        "roles.platform_admin.actions.inventory.read",
        "business_data_for_admin",
    ),
    (
        G.G6,
        "roles",
        "    kind: admin",
        "    kind: admin\n    maxActionRisk: low",
        "roles.platform_admin.maxActionRisk",
        "not_for_kind",
    ),
    (
        G.G6,
        "approvals",
        "  joiner: [{ roles: approver }]",
        "  joiner: [{ roles: [platform_admin] }]",
        "approvals.requests.joiner[0].roles",
        "not_an_approving_role",
    ),
    (
        G.G6,
        "roles",
        "    kind: admin",
        "    kind: business",
        "roles.platform_admin.kind",
        "kind_mismatch",
    ),
    (
        G.G7,
        "roles",
        AUDITOR_ACTIONS,
        AUDITOR_ACTIONS + "      ticket.comment: global\n",
        "roles.auditor.actions.ticket.comment",
        "mutating_for_auditor",
    ),
    (
        G.G7,
        "approvals",
        "  joiner: [{ roles: approver }]",
        "  joiner: [{ roles: [auditor] }]",
        "approvals.requests.joiner[0].roles",
        "not_an_approving_role",
    ),
    (
        G.G7,
        "attributes",
        "    roles: [analyst_l1,",
        "    roles: [auditor, analyst_l1,",
        "attributes.needToKnow.hr.roles",
        "need_to_know_ceiling",
    ),
    (
        G.G8,
        "attributes",
        "  soc-l1:",
        "  knots-canary: { name: Canary, capability: detection, idpGroups: [canary] }\n  soc-l1:",
        "attributes.teams.knots-canary",
        "system_team",
    ),
    (
        G.G8,
        "attributes",
        "idpGroups: [soc-l1] }",
        "idpGroups: [soc-l1, knots-canary] }",
        "attributes.teams.soc-l1.idpGroups",
        "system_team",
    ),
    (
        G.G9,
        "roles",
        "      ticket.read: named\n",
        "      ticket.read: global\n",
        "roles.employee.actions.ticket.read",
        "outside_portal_ceiling",
    ),
    (
        G.G9,
        "roles",
        "      ticket.comment: raised\n",
        "      ticket.comment: raised\n      signal.read: global\n",
        "roles.employee.actions.signal.read",
        "outside_portal_ceiling",
    ),
    (
        G.G9,
        "roles",
        "    portalTypes: [security_report,",
        "    portalTypes: [incident, security_report,",
        "roles.employee.portalTypes",
        "portal_type_not_implemented",
    ),
    (
        G.G9,
        "roles",
        "    kind: auditor # read",
        "    kind: auditor\n    portalTypes: [security_report] #",
        "roles.auditor.portalTypes",
        "portal_types_outside_portal",
    ),
    (
        G.G9,
        "roles",
        "      ticket.create: global\n      ticket.comment: approval\n",
        "      ticket.create: global\n      ticket.comment: raised\n",
        "roles.approver.actions.ticket.comment",
        "scope_not_for_action",
    ),
    (
        G.G10,
        "roles",
        "roles:\n",
        "audit: { enabled: false }\nroles:\n",
        "roles.audit",
        "unknown_key",
    ),
    (
        G.G11,
        "roles",
        "      ticket.watch: approval\n",
        "      ticket.watch: global\n",
        "roles.approver.actions.ticket.watch",
        "watch_wider_than_read",
    ),
    (
        G.G11,
        "roles",
        "      ticket.read: named\n",
        "      ticket.read: raised\n",
        "roles.employee.actions.ticket.watch",
        "watch_wider_than_read",
    ),
    (
        G.G12,
        "activation",
        "stepUp: [approver, incident_responder, soc_lead, auditor, platform_admin]",
        "stepUp: [approver, incident_responder, soc_lead, platform_admin]",
        "activation.stepUp",
        "step_up_floor",
    ),
    (
        G.G12,
        "activation",
        "  platform_admin: 4h",
        "  platform_admin: 8h",
        "activation.maxDuration.platform_admin",
        "duration_above_ceiling",
    ),
    (
        G.G12,
        "activation",
        "  auditor: 8h",
        "  auditor: 5m",
        "activation.maxDuration.auditor",
        "duration_below_minimum",
    ),
    (G.G12, "activation", "  soc_lead: 8h\n", "", "activation.maxDuration", "role_missing"),
    (G.G12, "activation", "  - platform_admin\n", "", "activation.defaultOrder", "role_missing"),
    (
        G.G12,
        "activation",
        "standingRolesMaxUnconfirmed: 30d",
        "standingRolesMaxUnconfirmed: 90d",
        "activation.standingRolesMaxUnconfirmed",
        "duration_above_ceiling",
    ),
    (
        G.G12,
        "activation",
        "[workstation_admin, edr_live_response]",
        "[workstation_admin, edr_live_response, domain_admin]",
        "activation.jit.autoApprovePamRoles",
        "pam_role_not_auto_approvable",
    ),
    (
        G.G12,
        "activation",
        "autoApprovePriorities: [high, critical]",
        "autoApprovePriorities: [medium, high, critical]",
        "activation.jit.autoApprovePriorities",
        "priority_not_auto_approvable",
    ),
    (
        G.G12,
        "activation",
        "extraConflicts: []",
        "extraConflicts: [{ role: approver, excludes: [soc_lead] }]",
        "activation.extraConflicts",
        "extra_conflicts_unsupported",
    ),
    (
        G.G13,
        "attributes",
        "    grantedToTeams: []",
        "    grantedToTeams: [finance]",
        "attributes.needToKnow.hr.grantedToTeams",
        "unknown_team",
    ),
    (
        G.G13,
        "attributes",
        "    roles: [analyst_l1,",
        "    roles: [employee, analyst_l1,",
        "attributes.needToKnow.hr.roles",
        "need_to_know_ceiling",
    ),
    (
        G.G14,
        "roles",
        "      ticket.update: work\n",
        "      ticket.update: linked\n",
        "roles.analyst_l1.actions.ticket.update",
        "scope_not_for_action",
    ),
    (
        G.G14,
        "roles",
        "      ticket.create: global\n      ticket.comment: approval\n",
        "      ticket.create: provenance\n      ticket.comment: approval\n",
        "roles.approver.actions.ticket.create",
        "scope_not_for_action",
    ),
    (
        G.G14,
        "roles",
        "      firewall_request: global # GP-009",
        "      firewall_request: linked # GP-009",
        "roles.analyst_l1.readByTicketType.firewall_request",
        "scope_not_for_action",
    ),
    (
        G.G14,
        "roles",
        "    kind: admin",
        "    kind: admin\n    readByTicketType: { incident: global }",
        "roles.platform_admin.readByTicketType",
        "read_by_type_without_read",
    ),
    (
        G.G15,
        "activation",
        "jit:\n",
        "sessionIdleMinutes: 60\njit:\n",
        "activation.sessionIdleMinutes",
        "unknown_key",
    ),
    (
        G.G17,
        "roles",
        ADMIN_ACTIONS,
        ADMIN_ACTIONS + "      config.promote: global\n",
        "roles.platform_admin.actions.config.promote",
        "pipeline_rights_in_code",
    ),
    (
        G.G17,
        "roles",
        AUDITOR_ACTIONS,
        AUDITOR_ACTIONS + "      config.evidence_read: global\n",
        "roles.auditor.actions.config.evidence_read",
        "pipeline_rights_in_code",
    ),
]


def test_there_is_one_function_per_guardrail_in_order() -> None:
    assert list(GUARDRAILS) == list(Guardrail)
    assert len({id(check) for check in GUARDRAILS.values()}) == len(Guardrail)


def test_the_baseline_passes_every_guardrail() -> None:
    assert check_compiled(compile_baseline()) == ()
    for check in GUARDRAILS.values():
        assert check(compile_baseline()) == []


@pytest.mark.parametrize(
    ("guardrail", "document", "old", "new", "path", "reason"),
    BREAKING,
    ids=[f"{b[0].value}-{b[4]}-{b[5]}" for b in BREAKING],
)
def test_a_document_that_breaks_a_guardrail_is_refused_with_its_path(
    guardrail: Guardrail, document: str, old: str, new: str, path: str, reason: str
) -> None:
    found = triples(refusals_of(changed(document, old, new)))
    assert (path, reason, guardrail) in found


def test_a_watch_without_read_is_refused() -> None:
    """G11 on a compiled value: a role that watches but cannot read."""
    value = json.loads(compile_baseline().to_json())
    del value["policy"]["rules"]["approver"]["ticket.read"]
    with pytest.raises(ConfigRefusedError) as refused:
        load_compiled(json.dumps(value))
    assert ("roles.approver.actions.ticket.watch", "watch_without_read", G.G11) in triples(
        refused.value.refusals
    )


@pytest.mark.parametrize(
    ("field", "value", "path", "guardrail"),
    [
        ("platformRequirement", [], "compiled.platformRequirement", G.G5),
        ("openIncidentStates", ["new"], "compiled.openIncidentStates", G.G12),
        ("conflictMatrix", [], "compiled.conflictMatrix", G.G6),
        ("conflictMatrix", [], "compiled.conflictMatrix", G.G7),
        ("rolesWithNeedToKnow", ["analyst_l1"], "attributes.needToKnow", G.G13),
    ],
)
def test_a_stored_value_that_changes_what_code_fixes_is_refused(
    field: str, value: list[str], path: str, guardrail: Guardrail
) -> None:
    stored = json.loads(compile_baseline().to_json())
    stored["policy"][field] = value
    with pytest.raises(ConfigRefusedError) as refused:
        load_compiled(json.dumps(stored))
    found = {(r.path, r.guardrail) for r in refused.value.refusals}
    assert (path, guardrail) in found
    assert all(r.reason.value == "fixed_in_code" for r in refused.value.refusals)


def test_g16_an_unverifiable_stored_value_is_refused() -> None:
    with pytest.raises(ConfigRefusedError) as refused:
        load_compiled("{")
    assert triples(refused.value.refusals) == {("compiled", "not_round_trip", G.G16)}


def test_g10_and_g15_have_nothing_a_compiled_value_could_change() -> None:
    assert GUARDRAILS[G.G10](compile_baseline()) == []
    assert GUARDRAILS[G.G15](compile_baseline()) == []


def test_every_refusal_is_a_valid_contract_failure() -> None:
    files = changed("roles", ADMIN_ACTIONS, ADMIN_ACTIONS + "      ticket.read: global\n")
    for refusal in refusals_of(files):
        failure = refusal.to_failure()
        assert failure.path == refusal.path
        assert failure.guardrail == "G6"


def test_every_guardrail_has_a_breaking_case() -> None:
    assert {case[0] for case in BREAKING} | {G.G16} == set(Guardrail)
