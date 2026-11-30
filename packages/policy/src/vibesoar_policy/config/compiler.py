"""The compiler: ``rbac`` documents → ``PolicySet`` and attributes (CF-011, ADR 0017).

:func:`compile_rbac` reads the four documents of a version (``roles``, ``approvals``,
``activation``, ``attributes``), in this order of checks:

1. at most 256 KiB in all (before anything is parsed);
2. the safe YAML reader (no anchors, aliases, tags, directives, duplicate keys);
3. no ``config.*`` key anywhere (G17: the pipeline's own rights are code);
4. the strict schema, every error with its path (G1);
5. the structure: schema version, each role's kind as code fixes it, ``extends`` within
   one kind and without cycles, role sets that exist, portal types only on the portal
   role, no extra conflicts yet, no value listed twice;
6. the compiled value, then every guardrail G1 to G17 on it.

It returns a :class:`~vibesoar_policy.config.compiled.CompiledRbac`, or raises
:class:`~vibesoar_policy.config.refusals.ConfigRefusedError` with **every** refusal found
at the step that failed. :func:`load_compiled` is the loader's side: a stored compiled
value, validated and checked against every guardrail again (G16).

The shipped baseline (``baseline/rbac/*.yaml``) is today's rules without a change:
``compile_baseline().policy`` equals the golden snapshot
``packages/policy/tests/golden/policy-2026-11.json`` byte for byte.
"""

import re
from collections.abc import Mapping, Sequence
from datetime import timedelta
from functools import cache
from importlib import resources

from vibesoar_contracts.config import MAX_DOCUMENT_BYTES
from vibesoar_contracts.enums import RiskClass, Role, TicketType
from vibesoar_policy.config.compiled import (
    CompiledRbac,
    CompiledSnapshot,
    NeedToKnowTopic,
    RbacAttributes,
    Team,
)
from vibesoar_policy.config.guardrails import check_compiled
from vibesoar_policy.config.refusals import (
    ConfigRefusedError,
    Guardrail,
    Refusal,
    RefusalReason,
    path_of,
)
from vibesoar_policy.config.schema import (
    ActivationDocument,
    ApprovalsDocument,
    AttributesDocument,
    BreachStepsDocument,
    DocumentModel,
    InsiderStepsDocument,
    RoleDocument,
    RolesDocument,
    StepDocument,
    validate,
)
from vibesoar_policy.config.vocabulary import (
    DOCUMENTS,
    LATE_ROLES,
    OPEN_INCIDENT_STATES_IN_CODE,
    PIPELINE_ACTION_PREFIX,
    PLATFORM_STEPS,
    ROLE_KINDS,
    SCHEMA_VERSION,
    RoleKind,
    base_conflicts,
)
from vibesoar_policy.config.yaml_safe import Plain, read_yaml
from vibesoar_policy.model import Action
from vibesoar_policy.policy_set import (
    ApprovalRequirement,
    ApprovalStep,
    ApproverScope,
    BreachStep,
    InsiderStep,
    PolicySet,
    Scope,
)

R = RefusalReason
BASELINE_PACKAGE = "vibesoar_policy.config"
BASELINE_FOLDER = ("baseline", "rbac")
_DOCUMENT_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_KIND_GUARDRAIL = {
    RoleKind.ADMIN: Guardrail.G6,
    RoleKind.AUDITOR: Guardrail.G7,
    RoleKind.PORTAL: Guardrail.G9,
}
_UNITS = {"m": timedelta(minutes=1), "h": timedelta(hours=1), "d": timedelta(days=1)}


def size_refusals(files: Mapping[str, bytes]) -> list[Refusal]:
    """At most 256 KiB in a domain (CF-T3), named at the file that crosses it."""
    total = 0
    for name in sorted(files):
        total += len(files[name])
        if total > MAX_DOCUMENT_BYTES:
            return [Refusal(_safe_name(name), R.TOO_LARGE)]
    return []


def _safe_name(name: str) -> str:
    return name if _DOCUMENT_NAME.match(name) else "rbac"


def pipeline_key_refusals(document: str, data: Plain) -> tuple[Plain, list[Refusal]]:
    """Every ``config.*`` key, refused with G17 and dropped, so the schema does not report
    it a second time."""
    found: list[Refusal] = []

    def walk(value: Plain, parts: list[str | int]) -> Plain:
        if isinstance(value, dict):
            kept: dict[str, Plain] = {}
            for key, item in value.items():
                if key.startswith(PIPELINE_ACTION_PREFIX):
                    found.append(
                        Refusal(
                            path_of(document, [*parts, key]),
                            R.PIPELINE_RIGHTS_IN_CODE,
                            Guardrail.G17,
                        )
                    )
                    continue
                kept[key] = walk(item, [*parts, key])
            return kept
        if isinstance(value, list):
            return [walk(item, [*parts, number]) for number, item in enumerate(value)]
        return value

    return walk(data, []), found


def parse_duration(text: str) -> timedelta:
    """``8h``, ``30d``, ``15m`` (the schema checked the pattern)."""
    return int(text[:-1]) * _UNITS[text[-1]]


def _unique(path: str, values: Sequence[str]) -> list[Refusal]:
    if len(set(values)) != len(values):
        return [Refusal(path, R.DUPLICATE_VALUE, Guardrail.G1)]
    return []


def _parse[M: DocumentModel](
    model: type[M], document: str, raw: bytes, refusals: list[Refusal]
) -> M | None:
    """The document as ``model``, or ``None`` with its refusals appended.

    The reader caps the nesting (MAX_DEPTH); should a value still be too deep to walk, it
    is a schema failure of the document, never an error of the caller.
    """
    try:
        data = read_yaml(document, raw)
    except ConfigRefusedError as error:
        refusals.extend(error.refusals)
        return None
    try:
        data, pipeline = pipeline_key_refusals(document, data)
        parsed = validate(model, document, data)
    except RecursionError:
        refusals.append(Refusal(document, R.TOO_LARGE))
        return None
    refusals.extend(pipeline)
    if isinstance(parsed, list):
        refusals.extend(parsed)
        return None
    return parsed


class _Documents:
    """The four parsed documents, checked for their structure."""

    def __init__(self, files: Mapping[str, bytes]) -> None:
        refusals = size_refusals(files)
        if refusals:
            raise ConfigRefusedError(refusals)
        refusals += [
            Refusal(_safe_name(name), R.UNKNOWN_DOCUMENT) for name in files if name not in DOCUMENTS
        ]
        refusals += [Refusal(name, R.MISSING_DOCUMENT) for name in DOCUMENTS if name not in files]
        if refusals:
            raise ConfigRefusedError(refusals)
        self.roles = _parse(RolesDocument, "roles", files["roles"], refusals)
        self.approvals = _parse(ApprovalsDocument, "approvals", files["approvals"], refusals)
        self.activation = _parse(ActivationDocument, "activation", files["activation"], refusals)
        self.attributes = _parse(AttributesDocument, "attributes", files["attributes"], refusals)
        if refusals:
            raise ConfigRefusedError(refusals)

    def checked(
        self,
    ) -> tuple[RolesDocument, ApprovalsDocument, ActivationDocument, AttributesDocument]:
        roles, approvals, activation, attributes = (
            self.roles,
            self.approvals,
            self.activation,
            self.attributes,
        )
        if roles is None or approvals is None or activation is None or attributes is None:
            msg = "parsed documents are checked only after every document parsed"
            raise RuntimeError(msg)
        found: list[Refusal] = []
        for name, version in (
            ("roles", roles.schema_version),
            ("approvals", approvals.schema_version),
            ("activation", activation.schema_version),
            ("attributes", attributes.schema_version),
        ):
            if version != SCHEMA_VERSION:
                found.append(Refusal(f"{name}.schemaVersion", R.SCHEMA_VERSION, Guardrail.G1))
        found += _role_structure(roles)
        found += _late_role_structure(roles, activation)
        found += _approval_structure(approvals)
        found += _activation_structure(activation)
        found += _attribute_structure(attributes)
        if found:
            raise ConfigRefusedError(found)
        return roles, approvals, activation, attributes


def _kind_guardrail(role: Role, claimed: RoleKind) -> Guardrail:
    fixed = ROLE_KINDS[role]
    return _KIND_GUARDRAIL.get(fixed) or _KIND_GUARDRAIL.get(claimed) or Guardrail.G1


def _role_structure(document: RolesDocument) -> list[Refusal]:
    found: list[Refusal] = []
    roles = document.roles
    for role, spec in roles.items():
        base = f"roles.{role.value}"
        if spec.kind is not ROLE_KINDS[role]:
            found.append(Refusal(f"{base}.kind", R.KIND_MISMATCH, _kind_guardrail(role, spec.kind)))
        if spec.portal_types is not None:
            if ROLE_KINDS[role] is not RoleKind.PORTAL:
                found.append(
                    Refusal(f"{base}.portalTypes", R.PORTAL_TYPES_OUTSIDE_PORTAL, Guardrail.G9)
                )
            found += _unique(f"{base}.portalTypes", spec.portal_types)
        parent = spec.extends
        if parent is None:
            continue
        if parent not in roles:
            found.append(Refusal(f"{base}.extends", R.UNKNOWN_VALUE, Guardrail.G1))
        elif ROLE_KINDS[parent] is not ROLE_KINDS[role]:
            found.append(
                Refusal(
                    f"{base}.extends",
                    R.EXTENDS_OTHER_KIND,
                    _kind_guardrail(role, ROLE_KINDS[parent]),
                )
            )
    found += [
        Refusal(f"roles.{role.value}.extends", R.EXTENDS_CYCLE, Guardrail.G1)
        for role in _cyclic(roles)
    ]
    return found


def _cyclic(roles: Mapping[Role, RoleDocument]) -> list[Role]:
    """The roles whose ``extends`` chain returns to themselves."""
    cyclic: list[Role] = []
    for start in roles:
        seen: set[Role] = set()
        current: Role | None = start
        while current is not None and current in roles and current not in seen:
            seen.add(current)
            current = roles[current].extends
        if current is start:
            cyclic.append(start)
    return cyclic


def _step_refusals(
    path: str, step: StepDocument, role_sets: Mapping[str, list[Role]]
) -> list[Refusal]:
    if (step.scope is ApproverScope.GROUP) != (step.group is not None):
        return [Refusal(f"{path}.group", R.GROUP_WITHOUT_GROUP_SCOPE, Guardrail.G4)]
    if isinstance(step.roles, str):
        if step.roles not in role_sets:
            return [Refusal(f"{path}.roles", R.UNKNOWN_ROLE_SET, Guardrail.G4)]
        return []
    return _unique(f"{path}.roles", step.roles)


def _all_steps(document: ApprovalsDocument) -> list[tuple[str, StepDocument]]:
    steps: list[tuple[str, StepDocument]] = []
    for risk, items in _by_risk(document).items():
        steps += [(f"approvals.actionRuns.{risk.value}[{n}]", s) for n, s in enumerate(items)]
    runs = document.action_runs
    steps.append(("approvals.actionRuns.blastRadiusStep", runs.blast_radius_step))
    for table, name in ((document.requests, "requests"), (document.routed, "routed")):
        for ticket_type, items in table.items():
            steps += [
                (f"approvals.{name}.{ticket_type.value}[{n}]", s) for n, s in enumerate(items)
            ]
    steps += [(f"approvals.accessSession[{n}]", s) for n, s in enumerate(document.access_session)]
    steps += [
        (f"approvals.reclassifyDowngrade[{n}]", s)
        for n, s in enumerate(document.reclassify_downgrade)
    ]
    for controller, breach in document.breaches.items():
        for kind, items in _breach_steps(breach).items():
            path = f"approvals.breaches.{controller}.{kind.value}"
            steps += [(f"{path}[{n}]", s) for n, s in enumerate(items)]
    if document.insider is not None:
        for step, items in _insider_steps(document.insider).items():
            path = f"approvals.insider.{step.value}"
            steps += [(f"{path}[{n}]", s) for n, s in enumerate(items)]
    if document.legal_holds is not None:
        steps += [
            (f"approvals.legalHolds.release[{n}]", s)
            for n, s in enumerate(document.legal_holds.release)
        ]
    return steps


def _insider_steps(document: InsiderStepsDocument) -> dict[InsiderStep, list[StepDocument]]:
    steps = {
        InsiderStep.REVEAL: document.reveal,
        InsiderStep.COLLECTION: document.collection,
        InsiderStep.EXTENSION: document.extension,
    }
    if document.start is not None:
        steps[InsiderStep.START] = document.start
    return steps


def _breach_steps(document: BreachStepsDocument) -> dict[BreachStep, list[StepDocument]]:
    return {
        BreachStep.ASSESSMENT: document.assessment,
        BreachStep.DRAFT: document.draft,
        BreachStep.NOTICE: document.notice,
    }


def _by_risk(document: ApprovalsDocument) -> dict[RiskClass, list[StepDocument]]:
    runs = document.action_runs
    return {
        RiskClass.LOW: runs.low,
        RiskClass.MEDIUM: runs.medium,
        RiskClass.HIGH: runs.high,
        RiskClass.CRITICAL: runs.critical,
    }


def _approval_structure(document: ApprovalsDocument) -> list[Refusal]:
    found: list[Refusal] = []
    for name, roles in document.role_sets.items():
        found += _unique(f"approvals.roleSets.{name}", roles)
    for path, step in _all_steps(document):
        found += _step_refusals(path, step, document.role_sets)
    found += _unique("approvals.groupBoundApprovers", document.group_bound_approvers)
    return found


def _late_role_structure(roles: RolesDocument, activation: ActivationDocument) -> list[Refusal]:
    """A late role (``LATE_ROLES``) is configured in every document or in none: its row,
    its place in ``defaultOrder`` and its duration (AN-020)."""
    found: list[Refusal] = []
    for role in sorted(LATE_ROLES):
        places = (
            role in roles.roles,
            role in activation.default_order,
            role in activation.max_duration,
        )
        if len(set(places)) > 1:
            found.append(Refusal(f"roles.{role.value}", R.LATE_ROLE_INCOMPLETE, Guardrail.G12))
    return found


def _activation_structure(document: ActivationDocument) -> list[Refusal]:
    """The structure refusals of ``activation.yaml``.

    A configured conflict needs a rule of its own in the contracts (``RoleConflictRule``);
    until then only the base conflicts of code apply, so ``extraConflicts`` is refused.
    """
    found: list[Refusal] = []
    if document.extra_conflicts:
        found.append(
            Refusal("activation.extraConflicts", R.EXTRA_CONFLICTS_UNSUPPORTED, Guardrail.G12)
        )
    found += _unique("activation.defaultOrder", document.default_order)
    found += _unique("activation.stepUp", document.step_up)
    found += _unique("activation.jit.autoApprovePamRoles", document.jit.auto_approve_pam_roles)
    found += _unique("activation.jit.autoApprovePriorities", document.jit.auto_approve_priorities)
    return found


def _attribute_structure(document: AttributesDocument) -> list[Refusal]:
    found: list[Refusal] = []
    for team_id, team in document.teams.items():
        found += _unique(f"attributes.teams.{team_id}.idpGroups", team.idp_groups)
    for topic, holder in document.need_to_know.items():
        found += _unique(f"attributes.needToKnow.{topic}.roles", holder.roles)
        found += _unique(f"attributes.needToKnow.{topic}.grantedToTeams", holder.granted_to_teams)
    return found


type TypeTable = dict[Role, dict[TicketType, Scope]]


def _resolved(
    roles: Mapping[Role, RoleDocument],
) -> tuple[dict[Role, dict[Action, Scope]], TypeTable, TypeTable, TypeTable]:
    """Each role's actions, per-type reads, per-type work and per-type reveals with what it
    ``extends``, its own last."""
    actions: dict[Role, dict[Action, Scope]] = {}
    reads: TypeTable = {}
    work: TypeTable = {}
    reveals: TypeTable = {}

    def resolve(role: Role) -> None:
        if role in actions:
            return
        spec = roles[role]
        inherited_actions: dict[Action, Scope] = {}
        inherited_reads: dict[TicketType, Scope] = {}
        inherited_work: dict[TicketType, Scope] = {}
        inherited_reveals: dict[TicketType, Scope] = {}
        if spec.extends is not None:
            resolve(spec.extends)
            inherited_actions = actions[spec.extends]
            inherited_reads = reads[spec.extends]
            inherited_work = work[spec.extends]
            inherited_reveals = reveals[spec.extends]
        actions[role] = {**inherited_actions, **spec.actions}
        reads[role] = {**inherited_reads, **spec.read_by_ticket_type}
        work[role] = {**inherited_work, **spec.work_by_ticket_type}
        reveals[role] = {**inherited_reveals, **spec.reveal_by_ticket_type}

    for role in roles:
        resolve(role)
    return actions, reads, work, reveals


def _requirement(
    steps: list[StepDocument], role_sets: Mapping[str, list[Role]]
) -> ApprovalRequirement:
    return ApprovalRequirement(steps=tuple(_step(step, role_sets) for step in steps))


def _step(step: StepDocument, role_sets: Mapping[str, list[Role]]) -> ApprovalStep:
    roles = role_sets[step.roles] if isinstance(step.roles, str) else step.roles
    return ApprovalStep(frozenset(roles), step.scope, step.group)


def _build(
    roles_doc: RolesDocument,
    approvals: ApprovalsDocument,
    activation: ActivationDocument,
    attributes: AttributesDocument,
) -> CompiledRbac:
    roles = roles_doc.roles
    actions, reads, work, reveals = _resolved(roles)
    sets = approvals.role_sets
    runs = approvals.action_runs
    portal_types = [t for spec in roles.values() for t in spec.portal_types or []]
    policy = PolicySet(
        rules={role: actions.get(role, {}) for role in Role},
        type_read_rules={role: row for role, row in reads.items() if row},
        role_max_risk={
            role: spec.max_action_risk
            for role, spec in roles.items()
            if spec.max_action_risk is not None
        },
        portal_types=frozenset(portal_types),
        action_requirements={
            risk: _requirement(steps, sets) for risk, steps in _by_risk(approvals).items()
        },
        blast_radius_step=_step(runs.blast_radius_step, sets),
        request_requirements={
            t: _requirement(steps, sets) for t, steps in approvals.requests.items()
        },
        routed_requirements={t: _requirement(steps, sets) for t, steps in approvals.routed.items()},
        access_session_requirement=_requirement(approvals.access_session, sets),
        reclassify_downgrade_requirement=_requirement(approvals.reclassify_downgrade, sets),
        platform_requirement=PLATFORM_STEPS,
        role_order=tuple(activation.default_order),
        step_up_roles=frozenset(activation.step_up),
        max_duration={role: parse_duration(text) for role, text in activation.max_duration.items()},
        conflict_matrix=base_conflicts(frozenset(activation.default_order)),
        standing_roles_max_unconfirmed=parse_duration(activation.standing_roles_max_unconfirmed),
        open_incident_states=OPEN_INCIDENT_STATES_IN_CODE,
        auto_approve_priorities=frozenset(activation.jit.auto_approve_priorities),
        auto_approve_roles=frozenset(activation.jit.auto_approve_pam_roles),
        roles_with_need_to_know=frozenset(
            r for holder in attributes.need_to_know.values() for r in holder.roles
        ),
        work_type_rules={role: row for role, row in work.items() if row},
        reveal_type_rules={role: row for role, row in reveals.items() if row},
        group_bound_approvers=frozenset(approvals.group_bound_approvers),
        breach_requirements={
            controller: {
                kind: _requirement(steps, sets) for kind, steps in _breach_steps(breach).items()
            }
            for controller, breach in approvals.breaches.items()
        },
        insider_requirements={}
        if approvals.insider is None
        else {
            kind: _requirement(steps, sets)
            for kind, steps in _insider_steps(approvals.insider).items()
        },
        legal_hold_release_requirement=None
        if approvals.legal_holds is None
        else _requirement(approvals.legal_holds.release, sets),
    )
    return CompiledRbac(
        policy=policy,
        attributes=RbacAttributes(
            teams={
                team_id: Team(team.name, team.capability, frozenset(team.idp_groups))
                for team_id, team in attributes.teams.items()
            },
            clearance_claim=attributes.clearance.claim,
            need_to_know={
                topic: NeedToKnowTopic(frozenset(holder.roles), frozenset(holder.granted_to_teams))
                for topic, holder in attributes.need_to_know.items()
            },
        ),
    )


def compile_rbac(files: Mapping[str, bytes]) -> CompiledRbac:
    """Compile the documents of one ``rbac`` version (``{"roles": <bytes of roles.yaml>,
    ...}``). Raises :class:`ConfigRefusedError` with every refusal of the failing step."""
    roles, approvals, activation, attributes = _Documents(files).checked()
    compiled = _build(roles, approvals, activation, attributes)
    refusals = check_compiled(compiled)
    if refusals:
        raise ConfigRefusedError(refusals)
    return compiled


def load_compiled(text: str | bytes) -> CompiledRbac:
    """A stored compiled value (``config_versions.compiled``), validated and checked by
    every guardrail again: anything that does not pass is refused (G16, fail closed)."""
    try:
        compiled = CompiledRbac.from_snapshot(CompiledSnapshot.model_validate_json(text))
    except ValueError:
        raise ConfigRefusedError([Refusal("compiled", R.NOT_ROUND_TRIP, Guardrail.G16)]) from None
    refusals = check_compiled(compiled)
    if refusals:
        raise ConfigRefusedError(refusals)
    return compiled


def baseline_documents() -> dict[str, bytes]:
    """The shipped baseline documents, ``baseline/rbac/<name>.yaml`` of this package."""
    folder = resources.files(BASELINE_PACKAGE).joinpath(*BASELINE_FOLDER)
    return {name: folder.joinpath(f"{name}.yaml").read_bytes() for name in DOCUMENTS}


@cache
def compile_baseline() -> CompiledRbac:
    """The shipped baseline, compiled once per process. Its ``policy`` is ``BASELINE``."""
    return compile_rbac(baseline_documents())
