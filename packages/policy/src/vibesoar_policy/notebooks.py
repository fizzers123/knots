"""The rules of notebooks and capabilities (ADR 0021 section 6,
docs/history/notebooks/NOTEBOOKS_BACKLOG.md section 5).

Pure functions over plain values, like :mod:`vibesoar_policy.content_tests` and
:mod:`vibesoar_policy.connectors`: no database, no clock unless passed in.

- :func:`notebook_promotion_allowed`: the whole promotion gate of a notebook version,
  every check of ``GATE_CHECKS[kind]`` in order. It **composes** the gates a notebook's
  kind had before (never a weaker copy of them):

  - the flow gate :func:`vibesoar_policy.content_tests.promotion_allowed` for every kind:
    the notebook's own test at 100 %, its TEST run with the confirmed hashes, the four eyes
    over the author, every contributor and the deployer, authors who are platform admins;
    for the flow kinds (Silver, Gold, Decide, Enrich) also the flow scenarios and the record
    or decision shadow;
  - the connector gate :func:`vibesoar_policy.connectors.connector_promotion_allowed` for
    the kinds that declare requests (Bronze intake, Bronze requests, Act): schema, kinds,
    guardrails, replay, read purity, connector scenarios, shadows, dependencies, the owner
    approval, the four eyes and the justification;
  - where a kind has both, a check passes only when both pass: the four eyes report the
    connector gate's refusal first, then the flow gate's;
  - a KNOTS release (``release``, NB-025: a request-declaring version proposed by the
    release, author ``knots``) has no personal author to be the first pair of eyes: its
    deployer to TEST is, and must be a platform admin; the promoter is another platform
    admin, neither the deployer, a contributor nor the author (the connector gate's four
    eyes, CN-030). Every personal commit keeps the flow gate's rule unchanged.

  The notebook makes the inherited checks stricter, never looser: a Bronze intake
  notebook's read shadow is required whenever PROD runs a version (code can change what
  is read even when the declared requests stay); an Act notebook's plan shadow is checked
  for every change, and a PROD run it could not be planned on refuses (NB-050c, fail
  closed); owner approval is required where :func:`owner_approval_required`
  says so, or where the connector's own flag or diff does. New checks: ``request_conflict``
  (schema), ``output_undeclared`` and ``cursor_ahead`` (TEST run), the Bronze requests
  shadow, the Gold equivalence (``equivalence_missing``) and the justification of the flow
  kinds. Finally the subject needs ``notebook.promote`` as well as the inherited rules.
- :func:`owner_approval_required`: every change of an Act notebook, a changed request
  effect, and every request-declaring notebook of a source with named statements. A
  version that changes its capability's owner team needs it too (ADR 0024 O5).
- The owner team (ADR 0024): :class:`OwnerTeamFacts` give the owner in force of the
  notebook's capability, the team the version declares and the known teams. Where owner
  approval is required, :func:`owner_team_refusal` fails closed first
  (``owner_team_missing``, ``owner_team_unknown``), then the connector rules run with the
  owner in force as the team, never the one the version declares.
- :func:`capability_switch_allowed`: ``legacy`` at once by any platform admin; ``gold``
  by a second platform admin (not who requested the run) naming a passing equivalence run
  of exactly the PROD Gold version, finished within 24 hours (ND11).
- :func:`source_stop_allowed`, :func:`source_resume_allowed`: K18, composed from
  :func:`vibesoar_policy.connectors.stop_allowed` and ``resume_allowed``.
- :func:`notebook_owner_approval_allowed`, :func:`notebook_mark_degraded_allowed`,
  :func:`notebook_rollback_allowed`: the other life cycle steps, composed the same way.
- The read shadow waiver (AN-048, ADR 0018 K7 amendment of 2026-11-20):
  :func:`shadow_waiver_eligibility`, :func:`shadow_waiver_request_allowed` and
  :func:`shadow_waiver_decision_allowed`. Only a Bronze intake or requests version in TEST
  whose endpoint pair (:func:`endpoint_pair`: the instance URL and the API root) differs
  from PROD's; requested with ``notebook.deploy`` and a reason, decided by a holder of the
  promotion's four eyes (exactly :func:`notebook_promotion_allowed`'s ``four_eyes`` check)
  who is not the requester (NFR-05). In the gate an approved waiver that still binds (the
  version row, its deployment, the PROD version and the endpoint pair) passes the shadow
  check with the waiver as evidence; one that no longer binds refuses
  ``shadow_waiver_stale``; the promoter is never the waiver's requester
  (``own_waiver_request``). No other check is ever waived.

- The content lint (AN-071): the ``lint`` check of every kind is
  :func:`vibesoar_policy.lint.lint_outcome` over the notebook's findings, with
  :func:`lint_excluded` as who never approves a lint waiver. The inner flow and connector
  gates' own ``lint`` checks are not read: the notebook's is the one that counts.

Every function asks :func:`vibesoar_policy.engine.can` for the ``notebook.*`` or
``capability.*`` rule first, so nothing here is ever wider than the table.
"""

import hashlib
import json
from collections.abc import Set
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Final

from vibesoar_contracts.config import justification_valid
from vibesoar_contracts.connector_content import (
    ConnectorGateCheck,
    ConnectorPromote,
    ConnectorRefusal,
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorVersionStatus,
)
from vibesoar_contracts.content_tests import PromotionCheckName
from vibesoar_contracts.enums import Capability, Role
from vibesoar_contracts.notebooks import (
    AUDIT_CAPABILITY_SWITCHED,
    AUDIT_EQUIVALENCE_REQUESTED,
    AUDIT_NOTEBOOK_DEGRADED,
    AUDIT_NOTEBOOK_DEPLOYED_TO_TEST,
    AUDIT_NOTEBOOK_EVIDENCE_READ,
    AUDIT_NOTEBOOK_OWNER_APPROVED,
    AUDIT_NOTEBOOK_PROMOTED_TO_PROD,
    AUDIT_NOTEBOOK_ROLLED_BACK,
    AUDIT_NOTEBOOK_SHADOW_WAIVER_DECIDED,
    AUDIT_NOTEBOOK_SHADOW_WAIVER_REQUESTED,
    AUDIT_NOTEBOOK_VERSIONS_SYNCED,
    AUDIT_SOURCE_RESUMED,
    AUDIT_SOURCE_STOPPED,
    DEFAULT_SHADOW_REQUIRED,
    GATE_CHECKS,
    REQUEST_KINDS,
    SHADOW_KINDS,
    SHADOW_WAIVER_KINDS,
    SWITCH_EQUIVALENCE_HOURS,
    CapabilitySwitch,
    CapabilitySwitchMode,
    EquivalenceRunStatus,
    NotebookGateCheck,
    NotebookGateCheckName,
    NotebookGateRefusal,
    NotebookKind,
    NotebookPromote,
    NotebookPromotionGate,
    NotebookRefusal,
    ShadowWaiverDecision,
    ShadowWaiverDecisionKind,
    ShadowWaiverEndpoints,
    ShadowWaiverRef,
    ShadowWaiverRequest,
    ShadowWaiverStatus,
    waiver_text_valid,
)
from vibesoar_policy.connectors import (
    ConnectorRollbackFacts,
    ConnectorStopFacts,
    ConnectorVersionFacts,
    ScriptHashFacts,
    connector_promotion_allowed,
    connector_rollback_allowed,
    owner_approval_allowed,
    resume_allowed,
    stop_allowed,
)
from vibesoar_policy.content_tests import GateCheck, promotion_allowed
from vibesoar_policy.engine import can
from vibesoar_policy.lint import LintFacts, lint_outcome
from vibesoar_policy.model import (
    Action,
    Context,
    FlowVersionFacts,
    Resource,
    ResourceKind,
    Subject,
)

A = Action
N = NotebookGateCheckName
G = NotebookGateRefusal
R = NotebookRefusal
K = NotebookKind

NOTEBOOK_ACTIONS: Final = frozenset(
    {
        A.NOTEBOOK_READ,
        A.NOTEBOOK_SYNC,
        A.NOTEBOOK_DEPLOY,
        A.NOTEBOOK_PROMOTE,
        A.NOTEBOOK_ROLLBACK,
        A.NOTEBOOK_MARK_DEGRADED,
        A.NOTEBOOK_APPROVE_OWNER,
        A.NOTEBOOK_EVIDENCE_READ,
        A.NOTEBOOK_SOURCE_STOP,
    }
)
"""Every ``notebook.*`` action."""
CAPABILITY_ACTIONS: Final = frozenset(
    {
        A.CAPABILITY_READ,
        A.CAPABILITY_CONNECTION_READ,
        A.CAPABILITY_EQUIVALENCE_RUN,
        A.CAPABILITY_SWITCH,
    }
)
"""Every ``capability.*`` action."""
READ_ACTIONS: Final = frozenset(
    {A.NOTEBOOK_READ, A.NOTEBOOK_EVIDENCE_READ, A.CAPABILITY_READ, A.CAPABILITY_CONNECTION_READ}
)
MUTATING_ACTIONS: Final = (NOTEBOOK_ACTIONS | CAPABILITY_ACTIONS) - READ_ACTIONS
"""The actions that change something; ``auditor`` holds none of them (G7)."""

NOTEBOOK_ROUTE_ACTIONS: Final[dict[str, Action]] = {
    "listCapabilities": A.CAPABILITY_READ,
    "getCapability": A.CAPABILITY_READ,
    "resolveLegacyNotebook": A.CAPABILITY_READ,
    "listGoldEquivalenceRuns": A.CAPABILITY_READ,
    "getSourceConnection": A.CAPABILITY_CONNECTION_READ,
    "startGoldEquivalenceRun": A.CAPABILITY_EQUIVALENCE_RUN,
    "switchCapability": A.CAPABILITY_SWITCH,
    "syncNotebooks": A.NOTEBOOK_SYNC,
    "getNotebook": A.NOTEBOOK_READ,
    "getNotebookVersion": A.NOTEBOOK_READ,
    "getNotebookPromotionGate": A.NOTEBOOK_READ,
    "getNotebookKernel": A.NOTEBOOK_READ,
    "deployNotebookVersionToTest": A.NOTEBOOK_DEPLOY,
    "approveNotebookVersionOwner": A.NOTEBOOK_APPROVE_OWNER,
    "promoteNotebookVersionToProd": A.NOTEBOOK_PROMOTE,
    "markNotebookVersionDegraded": A.NOTEBOOK_MARK_DEGRADED,
    "rollbackNotebook": A.NOTEBOOK_ROLLBACK,
    "getNotebookEvidence": A.NOTEBOOK_EVIDENCE_READ,
    "stopSource": A.NOTEBOOK_SOURCE_STOP,
    "resumeSource": A.NOTEBOOK_SOURCE_STOP,
    "listNotebookShadowWaivers": A.NOTEBOOK_READ,
    "requestNotebookShadowWaiver": A.NOTEBOOK_DEPLOY,
    "decideNotebookShadowWaiver": A.NOTEBOOK_PROMOTE,
}
"""The policy action each notebook and capability route checks (NB-015, NB-017). The
promotion is checked as ``notebook.promote`` plus :func:`notebook_promotion_allowed`, the
resume as ``notebook.source_stop`` plus :func:`source_resume_allowed`, the switch as
``capability.switch`` plus :func:`capability_switch_allowed`. The capability page's
sections are shown only to a caller who could read the page they replace (NB-017)."""

AUDITED: Final[dict[str, str]] = {
    "syncNotebooks": AUDIT_NOTEBOOK_VERSIONS_SYNCED,
    "deployNotebookVersionToTest": AUDIT_NOTEBOOK_DEPLOYED_TO_TEST,
    "approveNotebookVersionOwner": AUDIT_NOTEBOOK_OWNER_APPROVED,
    "promoteNotebookVersionToProd": AUDIT_NOTEBOOK_PROMOTED_TO_PROD,
    "markNotebookVersionDegraded": AUDIT_NOTEBOOK_DEGRADED,
    "rollbackNotebook": AUDIT_NOTEBOOK_ROLLED_BACK,
    "getNotebookEvidence": AUDIT_NOTEBOOK_EVIDENCE_READ,
    "stopSource": AUDIT_SOURCE_STOPPED,
    "resumeSource": AUDIT_SOURCE_RESUMED,
    "startGoldEquivalenceRun": AUDIT_EQUIVALENCE_REQUESTED,
    "switchCapability": AUDIT_CAPABILITY_SWITCHED,
    "requestNotebookShadowWaiver": AUDIT_NOTEBOOK_SHADOW_WAIVER_REQUESTED,
    "decideNotebookShadowWaiver": AUDIT_NOTEBOOK_SHADOW_WAIVER_DECIDED,
}
"""The audit event of every mutating route and of the evidence read (one audit record
each, BD-001)."""

OWNER_APPROVAL_KINDS: Final = frozenset(
    k for k, checks in GATE_CHECKS.items() if N.OWNER_APPROVAL in checks
)
"""The kinds whose gate has the owner approval: the kinds that declare requests."""
FLOW_SHADOW_KINDS: Final = frozenset({K.SILVER, K.GOLD, K.DECIDE, K.ENRICH})
"""The kinds whose scenarios and shadow are the flow gate's (record or decision shadow)."""


@dataclass(frozen=True)
class NotebookDiffSummary:
    """What a version changes against PROD, from NB-011's structural diff. Names only."""

    requests_changed: frozenset[str] = frozenset()
    """Declared requests added, removed or changed (a ``$filter``, a path, a paging)."""
    effects_changed: frozenset[str] = frozenset()
    """Declared requests whose effect changed (``read`` and ``write``)."""
    inputs_changed: bool = False
    outputs_changed: bool = False
    schedule_changed: bool = False
    code_changed: bool = False
    """A code cell changed (Act notebooks: the code hash bound into the owner approval)."""
    named_statements: bool = False
    """The source holds named statements (ADR 0018 K5; today ``databricks-lakehouse``)."""


def owner_approval_required(kind: NotebookKind, diff: NotebookDiffSummary) -> bool:
    """ADR 0021 section 6 and ADR 0018 K5: every change of an Act notebook; for a kind that
    declares requests, a changed request effect or a source with named statements. A
    read-only change of a Bronze notebook (a narrower ``$filter``, a new read) needs the
    second admin only. The flow kinds declare no requests and have no owner approval."""
    if kind is K.ACT:
        return True
    if kind not in OWNER_APPROVAL_KINDS:
        return False
    return bool(diff.effects_changed) or diff.named_statements


@dataclass(frozen=True)
class OwnerTeamFacts:
    """Who owns the notebook's capability (ADR 0024). Group ids only."""

    in_force: str | None
    """The owner in force: ``ownerGroupId`` at the capability's newest gated activation
    (O3), the configured owner group for a file written before NB-093 (M1). ``None``:
    it cannot be read."""
    declared: str | None
    """``ownerGroupId`` of ``capability.yaml`` at the version's commit; ``None``: none."""
    known: frozenset[str]
    """The assignment groups of the capability and the configured owner group (O2)."""

    @property
    def changed(self) -> bool:
        """The version declares another owner than the one in force (O5)."""
        return self.declared is not None and self.declared != self.in_force


def owner_team_refusal(owner: OwnerTeamFacts | None) -> NotebookGateRefusal | None:
    """ADR 0024 O4, in order: no owner in force, an unknown owner in force, no declared
    owner, an unknown declared owner. Never a fallback to any approver."""
    if owner is None or owner.in_force is None:
        return G.OWNER_TEAM_MISSING
    if owner.in_force not in owner.known:
        return G.OWNER_TEAM_UNKNOWN
    if owner.declared is None:
        return G.OWNER_TEAM_MISSING
    if owner.declared not in owner.known:
        return G.OWNER_TEAM_UNKNOWN
    return None


@dataclass(frozen=True)
class RequestShadowRunFacts:
    """One request shadow of a Bronze requests notebook: a sample of PROD's queries answered
    by the candidate, compared by item id, never returned (new in ADR 0021)."""

    run_id: str
    status: ConnectorShadowStatus
    candidate_version: int
    prod_version: int
    calls: int = 0
    missing: int = 0
    """Items PROD's answer cited that the candidate's did not."""


@dataclass(frozen=True)
class EquivalenceRunFacts:
    """One row of ``gold_equivalence_runs`` (finished runs only; a running one is in the
    job queue and counts nowhere)."""

    run_id: str
    capability: Capability
    gold_version: int
    status: EquivalenceRunStatus
    requested_by: str
    ended_at: datetime | None = None


@dataclass(frozen=True)
class EndpointPair:
    """Where PROD reads and where the candidate would read (AN-048): each the canonical form
    of an instance endpoint and an API root. Compared by their SHA-256; the values never
    leave the facts."""

    prod: str
    candidate: str
    api_root_changed: bool
    instance_changed: bool

    @property
    def prod_sha256(self) -> str:
        return hashlib.sha256(self.prod.encode()).hexdigest()

    @property
    def candidate_sha256(self) -> str:
        return hashlib.sha256(self.candidate.encode()).hexdigest()

    @property
    def changed(self) -> bool:
        return self.prod_sha256 != self.candidate_sha256

    def to_contract(self) -> ShadowWaiverEndpoints:
        return ShadowWaiverEndpoints(
            prod_sha256=self.prod_sha256,
            candidate_sha256=self.candidate_sha256,
            api_root_changed=self.api_root_changed,
            instance_changed=self.instance_changed,
        )


def _endpoint(instance: str, api_root: str | None) -> str:
    return json.dumps({"apiRoot": api_root, "instance": instance}, sort_keys=True)


def endpoint_pair(
    *,
    prod_instance: str,
    candidate_instance: str,
    prod_api_root: str | None,
    candidate_api_root: str | None,
) -> EndpointPair:
    """The pair a waiver compares. ``*_instance``: the instance endpoint (its ``https`` URL,
    or ``deployment:<name>`` for a deployment endpoint such as the mock world);
    ``*_api_root``: the compiled block's base path the notebook's reads start at."""
    return EndpointPair(
        prod=_endpoint(prod_instance, prod_api_root),
        candidate=_endpoint(candidate_instance, candidate_api_root),
        api_root_changed=prod_api_root != candidate_api_root,
        instance_changed=prod_instance != candidate_instance,
    )


@dataclass(frozen=True)
class ShadowWaiverFacts:
    """One row of ``notebook_shadow_waivers`` (migration 0061)."""

    waiver_id: str
    status: ShadowWaiverStatus
    version_row_id: str
    deployed_at: datetime
    prod_version_id: str
    prod_endpoint_sha256: str
    candidate_endpoint_sha256: str
    requested_by: str
    decided_by: str | None = None
    decided_at: datetime | None = None


@dataclass(frozen=True)
class NotebookVersionFacts:
    """What the gate needs to know about one notebook version.

    ``flow`` is the version as a flow version, for every kind: its test report, status
    (``validated`` is a flow's ``tested``), commit and hashes, author, contributors,
    deployer and TEST run, and for the flow kinds its scenarios and record or decision
    shadows (``content_tests``). ``connector`` is the compiled definition (the source's
    manifest plus this notebook's declared requests, ND1) as a connector version, for the
    kinds that declare requests only, with ``content_sha256`` the notebook's hash.
    """

    notebook_id: str
    kind: NotebookKind
    version: int
    commit_sha: str
    notebook_sha256: str
    test_sha256: str
    flow: FlowVersionFacts
    connector: ConnectorVersionFacts | None = None
    requests_sha256: str | None = None
    justification: str | None = None
    """Given at deploy-test (BD-001), mandatory from TEST on."""
    diff: NotebookDiffSummary = field(default_factory=NotebookDiffSummary)
    owner_approval_flag: bool | None = None
    """``owner_approval_required`` as stored at validation."""
    action_id: str | None = None
    """Act notebooks: the action kind it implements (its plan shadow)."""
    decision_outcomes: frozenset[str] | None = None
    """Decide notebooks: the outcomes its scenarios expect (``content_tests.scenario_check``)."""
    request_shadow_runs: tuple[RequestShadowRunFacts, ...] = ()
    shadow_required: int = DEFAULT_SHADOW_REQUIRED
    """Reviewed calls a Bronze requests notebook's shadow needs."""
    equivalence_runs: tuple[EquivalenceRunFacts, ...] = ()
    request_conflicts: frozenset[str] = frozenset()
    """Request names another notebook of the source declares differently (ND1)."""
    undeclared_outputs: frozenset[str] = frozenset()
    """Datasets a TEST run or a shadow of this version emitted outside its declaration."""
    cursor_ahead: bool = False
    """A TEST run or shadow tick of this version proposed a cursor beyond what it sealed."""
    release: bool = False
    """A KNOTS release (NB-025): origin ``upgrade``, authored by ``knots``, and every other
    contributor a platform admin. Only a kind that declares requests reads it."""
    deployer_is_platform_admin: bool = False
    """Who deployed the version to TEST holds ``platform_admin`` (a standing role)."""
    owner_team: OwnerTeamFacts | None = None
    """ADR 0024: the kinds with an owner approval need it wherever owner approval is
    required; ``None`` fails closed (``owner_team_missing``)."""
    version_row_id: str | None = None
    """The ``connector_versions`` row (AN-048: a waiver binds to it)."""
    deployed_at: datetime | None = None
    """Its deployment to TEST (a waiver binds to it)."""
    prod_version_id: str | None = None
    """The row the version is compared with (``comparison_row``), ``None`` before PROD."""
    endpoints: EndpointPair | None = None
    """``None`` when the pair cannot be read: no waiver applies (fail closed)."""
    shadow_waivers: tuple[ShadowWaiverFacts, ...] = ()
    lint: LintFacts | None = None
    """The content lint of the notebook (AN-071); ``None`` refuses the ``lint`` check."""

    @property
    def capability(self) -> str:
        return self.notebook_id.split("/", 1)[0]

    @property
    def needs_owner_approval(self) -> bool:
        """The strictest of the stored flag, the notebook's rule and the connector's."""
        inherited = self.connector is not None and self.connector.needs_owner_approval
        changed = self.owner_team is not None and self.owner_team.changed
        return (
            bool(self.owner_approval_flag)
            or owner_approval_required(self.kind, self.diff)
            or (self.kind in OWNER_APPROVAL_KINDS and (inherited or changed))
        )

    @property
    def owner_refusal(self) -> NotebookGateRefusal | None:
        """:func:`owner_team_refusal` where owner approval is required, else ``None``."""
        if self.kind not in OWNER_APPROVAL_KINDS or not self.needs_owner_approval:
            return None
        return owner_team_refusal(self.owner_team)

    def resource(self) -> Resource:
        return Resource(kind=ResourceKind.NOTEBOOK_VERSION, id=f"{self.notebook_id}:{self.version}")


def _consistent(facts: NotebookVersionFacts) -> bool:
    """The facts describe one version: deny by default when they do not."""
    flow = facts.flow
    if (flow.commit_sha, flow.notebook_sha256, flow.test_sha256) != (
        facts.commit_sha,
        facts.notebook_sha256,
        facts.test_sha256,
    ):
        return False
    declares = facts.kind in REQUEST_KINDS
    connector = facts.connector
    if declares != (connector is not None) or declares != (facts.requests_sha256 is not None):
        return False
    if connector is None:
        return True
    return (
        connector.commit_sha == facts.commit_sha
        and connector.content_sha256 == facts.notebook_sha256
        and connector.author_id == flow.author_id
        and connector.deployed_by == flow.deployed_by
    )


@dataclass(frozen=True)
class NotebookGateResult:
    kind: NotebookKind
    checks: tuple[NotebookGateCheck, ...]
    owner_approval_required: bool
    shadow_required: int

    @property
    def allowed(self) -> bool:
        return all(c.passed for c in self.checks)

    @property
    def refusal(self) -> NotebookGateRefusal | None:
        """The first refusal in check order."""
        return next((c.refusal for c in self.checks if c.refusal is not None), None)

    @property
    def refusals(self) -> frozenset[NotebookGateRefusal]:
        return frozenset(c.refusal for c in self.checks if c.refusal is not None)

    def check(self, name: NotebookGateCheckName) -> NotebookGateCheck:
        return next(c for c in self.checks if c.name is name)

    def to_contract(self, facts: NotebookVersionFacts, now: datetime) -> NotebookPromotionGate:
        return NotebookPromotionGate(
            notebook_id=facts.notebook_id,
            kind=facts.kind,
            version=facts.version,
            commit_sha=facts.commit_sha,
            notebook_sha256=facts.notebook_sha256,
            requests_sha256=facts.requests_sha256,
            allowed=self.allowed,
            checks=list(self.checks),
            owner_approval_required=self.owner_approval_required,
            shadow_kind=SHADOW_KINDS[self.kind],
            shadow_required=self.shadow_required,
            evaluated_at=now,
        )


def _ok(name: NotebookGateCheckName, **evidence: object) -> NotebookGateCheck:
    return NotebookGateCheck.model_validate({"name": name, "passed": True, **evidence})


def _no(
    name: NotebookGateCheckName, refusal: NotebookGateRefusal, **evidence: object
) -> NotebookGateCheck:
    return NotebookGateCheck.model_validate(
        {"name": name, "passed": False, "refusal": refusal, **evidence}
    )


def _from_flow(name: NotebookGateCheckName, check: GateCheck) -> NotebookGateCheck:
    """A check of the flow gate as a notebook check, with its evidence."""
    evidence: dict[str, object] = {}
    if name is N.SCENARIOS:
        evidence = {
            "scenario_ids_failed": list(check.scenario_ids_failed),
            "scenario_ids_missing": list(check.scenario_ids_missing),
        }
    elif name is N.SHADOW:
        evidence = {
            "shadow_run_ids": list(check.shadow_run_ids),
            "shadow_reviewed": check.shadow_batches,
            "shadow_required": check.shadow_batches_required,
        }
    if check.refusal is None:
        return _ok(name, waived=check.waived, **evidence)
    return _no(name, G(check.refusal.value), **evidence)


def _from_connector(name: NotebookGateCheckName, check: ConnectorGateCheck) -> NotebookGateCheck:
    """A check of the connector gate as a notebook check, with its evidence."""
    evidence: dict[str, object] = {
        "test_run_ids": check.test_run_ids,
        "failed_test_ids": check.failed_test_ids,
        "request_names": check.request_names,
        "scenario_run_ids": check.scenario_run_ids,
        "scenario_ids_failed": check.scenario_ids_failed,
        "scenario_ids_missing": check.scenario_ids_missing,
        "shadow_run_ids": check.shadow_run_ids,
        "shadow_reviewed": check.shadow_polls,
        "shadow_required": check.shadow_polls_required,
        "shadow_missing": check.shadow_missing,
        "dependencies": check.dependencies,
        "approval_id": check.approval_id,
        "justification": check.justification,
    }
    present = {k: v for k, v in evidence.items() if v is not None and v != []}
    if check.refusal is None:
        return _ok(name, waived=check.waived, **present)
    return _no(name, G(check.refusal.value), **present)


def _first_refusal(*checks: NotebookGateCheck) -> NotebookGateCheck:
    """Both must pass: the first failing check, else the first."""
    return next((c for c in checks if not c.passed), checks[0])


def _flow_context(facts: NotebookVersionFacts, confirmed: NotebookPromote | None) -> Context:
    """The flow gate's context. The preview (``confirmed=None``) confirms the version's
    own hashes and counts every completed shadow run."""
    if confirmed is None:
        return Context(
            confirmed_commit_sha=facts.commit_sha,
            confirmed_notebook_sha256=facts.notebook_sha256,
            confirmed_test_sha256=facts.test_sha256,
        )
    return Context(
        confirmed_commit_sha=confirmed.commit_sha,
        confirmed_notebook_sha256=confirmed.notebook_sha256,
        confirmed_test_sha256=confirmed.test_sha256,
        reviewed_shadow_run_ids=frozenset(confirmed.reviewed_shadow_run_ids),
    )


def _connector_facts(
    facts: NotebookVersionFacts, connector: ConnectorVersionFacts
) -> ConnectorVersionFacts:
    """The compiled definition as the connector gate checks it, made stricter for the
    notebook, never looser: the notebook's justification, the strictest owner approval
    flag, and the notebook kind's shadow (ADR 0021 section 6):

    - Bronze intake: code decides what is fetched, so the read shadow whenever PROD runs a
      version;
    - Act: the plan shadow, for every change (ND9);
    - requests: polls nothing, so its shadow is the request shadow of the notebook gate.

    The owner is the one in force (ADR 0024 O3); ``""`` matches no group when it is
    missing, and ``owner_team_refusal`` answers first."""
    diff = connector.diff
    if facts.kind is K.BRONZE_INTAKE:
        diff = replace(diff, reads_changed=True)
    elif facts.kind is K.ACT:
        diff = replace(
            diff,
            declarative_actions_changed=diff.declarative_actions_changed
            | frozenset({facts.action_id or facts.notebook_id}),
        )
    else:
        diff = replace(diff, reads_changed=False, declarative_actions_changed=frozenset())
    owner = facts.owner_team
    return replace(
        connector,
        justification=facts.justification,
        owner_approval_flag=facts.needs_owner_approval,
        diff=diff,
        owner_group=(owner.in_force if owner is not None else None) or "",
    )


def _connector_confirmation(
    connector: ConnectorVersionFacts, confirmed: NotebookPromote | None
) -> ConnectorPromote | None:
    """The promoter's confirmation as the connector gate reads it. The declared requests'
    hash is confirmed by the notebook's own schema check (:func:`_schema`).

    Notebooks replace action scripts: no script hash is confirmed, so a definition that
    still names one is never confirmed by a notebook promotion (the connector gate answers
    ``hash_mismatch``)."""
    if confirmed is None or connector.compiled_sha256 is None:
        return None
    return ConnectorPromote(
        commit_sha=confirmed.commit_sha,
        content_sha256=confirmed.notebook_sha256,
        compiled_sha256=connector.compiled_sha256,
        script_hashes=[],
        reviewed_shadow_run_ids=confirmed.reviewed_shadow_run_ids,
        missing_confirmed=confirmed.missing_confirmed,
        justification=confirmed.justification,
        restore_previous=confirmed.restore_previous,
        note=confirmed.note or "notebook promotion",
    )


def _schema(
    facts: NotebookVersionFacts, inherited: NotebookGateCheck, confirmed: NotebookPromote | None
) -> NotebookGateCheck:
    if facts.request_conflicts:
        return _no(N.SCHEMA, G.REQUEST_CONFLICT, request_names=sorted(facts.request_conflicts))
    if not inherited.passed:
        return inherited
    if confirmed is not None and confirmed.requests_sha256 != facts.requests_sha256:
        return _no(N.SCHEMA, G.HASH_MISMATCH)
    return inherited


def _test_run(facts: NotebookVersionFacts, inherited: NotebookGateCheck) -> NotebookGateCheck:
    if not inherited.passed:
        return inherited
    if facts.undeclared_outputs:
        return _no(N.TEST_RUN, G.OUTPUT_UNDECLARED)
    if facts.cursor_ahead:
        return _no(N.TEST_RUN, G.CURSOR_AHEAD)
    return inherited


def _request_shadow(
    facts: NotebookVersionFacts, prod: int | None, confirmed: NotebookPromote | None
) -> NotebookGateCheck:
    """A Bronze requests notebook: at least ``shadow_required`` reviewed calls against the
    PROD version, and any ``missing`` item confirmed. Waived for a first promotion."""
    required = facts.shadow_required
    if prod is None:
        return _ok(N.SHADOW, waived=True, shadow_required=required)
    reviewed = None if confirmed is None else frozenset(confirmed.reviewed_shadow_run_ids)
    done = [
        r
        for r in facts.request_shadow_runs
        if r.prod_version == prod
        and r.candidate_version == facts.version
        and r.status is ConnectorShadowStatus.COMPLETED
    ]
    counted = [r for r in done if reviewed is None or r.run_id in reviewed]
    calls = sum(r.calls for r in counted)
    missing = sum(r.missing for r in counted)
    evidence: dict[str, object] = {
        "shadow_run_ids": sorted(r.run_id for r in counted),
        "shadow_reviewed": calls,
        "shadow_required": required,
        "shadow_missing": missing,
    }
    if calls < required:
        ran = sum(r.calls for r in done)
        refusal = G.SHADOW_NOT_REVIEWED if ran >= required else G.SHADOW_INSUFFICIENT
        return _no(N.SHADOW, refusal, **evidence)
    if missing and (confirmed is None or not confirmed.missing_confirmed):
        return _no(N.SHADOW, G.SHADOW_MISSING_UNCONFIRMED, **evidence)
    return _ok(N.SHADOW, **evidence)


def _plan_shadow_ran(
    connector: ConnectorVersionFacts, inherited: NotebookGateCheck
) -> NotebookGateCheck:
    """An Act notebook's plan shadow, fail closed (NB-050c): a PROD run the candidate
    could not be planned on (a render error: it stopped, or the worker could not run it at
    all) refuses with ``shadow_insufficient``, whether or not the promoter reviewed that
    window. Only a deploy of another version (new shadow rows) clears it."""
    if not inherited.passed or inherited.waived:
        return inherited
    failed = sorted(
        r.run_id
        for r in connector.shadow_runs
        if r.kind is ConnectorShadowKind.PLAN
        and r.status is not ConnectorShadowStatus.ABORTED
        and r.prod_version == connector.prod_version
        and r.plan_render_errors > 0
    )
    if not failed:
        return inherited
    return _no(
        N.SHADOW,
        G.SHADOW_INSUFFICIENT,
        shadow_run_ids=failed,
        shadow_reviewed=inherited.shadow_reviewed,
        shadow_required=inherited.shadow_required,
    )


def _equivalence(
    facts: NotebookVersionFacts, confirmed: NotebookPromote | None
) -> NotebookGateCheck:
    """Gold: a passing equivalence run of exactly this version of its capability, and for
    the promotion the run the promoter names."""
    passing = [
        (r.ended_at, r.run_id)
        for r in facts.equivalence_runs
        if r.capability.value == facts.capability
        and r.gold_version == facts.version
        and r.status is EquivalenceRunStatus.PASSED
        and r.ended_at is not None
        and (confirmed is None or r.run_id == confirmed.equivalence_run_id)
    ]
    if not passing:
        return _no(N.EQUIVALENCE, G.EQUIVALENCE_MISSING)
    return _ok(N.EQUIVALENCE, equivalence_run_id=max(passing)[1])


def _justification(
    facts: NotebookVersionFacts, confirmed: NotebookPromote | None
) -> NotebookGateCheck:
    """BD-001 for the flow kinds too: deployed with a valid justification, and the
    promoter gives one."""
    given = facts.justification
    if given is None or not justification_valid(given):
        return _no(N.JUSTIFICATION, G.JUSTIFICATION_MISSING)
    if confirmed is not None and not justification_valid(confirmed.justification):
        return _no(N.JUSTIFICATION, G.JUSTIFICATION_MISSING, justification=given)
    return _ok(N.JUSTIFICATION, justification=given)


def _release_four_eyes(subject: Subject, facts: NotebookVersionFacts) -> NotebookGateCheck:
    """The flow gate's four eyes for a KNOTS release: the deployer, a platform admin, is
    the first pair of eyes in place of the author: ``author_not_admin`` when the version
    was never deployed or its deployer is not a platform admin (NB-025)."""
    flow = facts.flow
    if subject.user_id == flow.author_id or subject.user_id in flow.contributor_ids:
        return _no(N.FOUR_EYES, G.OWN_COMMIT)
    if flow.deployed_by is not None and subject.user_id == flow.deployed_by:
        return _no(N.FOUR_EYES, G.OWN_DEPLOYMENT)
    if flow.deployed_by is None or not facts.deployer_is_platform_admin:
        return _no(N.FOUR_EYES, G.AUTHOR_NOT_ADMIN)
    return _ok(N.FOUR_EYES)


def lint_excluded(facts: NotebookVersionFacts) -> frozenset[str]:
    """Who never approves a lint waiver of the version: the author, every contributor (of
    the flow and of the connector chain) and the deployer."""
    flow = facts.flow
    people = {flow.author_id, *flow.contributor_ids}
    if flow.deployed_by is not None:
        people.add(flow.deployed_by)
    if facts.connector is not None:
        people |= {facts.connector.author_id, *facts.connector.contributor_ids}
        if facts.connector.deployed_by is not None:
            people.add(facts.connector.deployed_by)
    return frozenset(people)


def _lint(subject: Subject, facts: NotebookVersionFacts) -> NotebookGateCheck:
    """AN-071: the one gate rule of :mod:`vibesoar_policy.lint` over the notebook's lint."""
    outcome = lint_outcome(facts.lint, excluded=lint_excluded(facts), subject_id=subject.user_id)
    if outcome.refusal is None:
        return _ok(N.LINT, lint=outcome.evidence())
    return _no(N.LINT, G(outcome.refusal.value), lint=outcome.evidence())


def _rule(subject: Subject, facts: NotebookVersionFacts) -> NotebookGateCheck | None:
    if not can(subject, A.NOTEBOOK_PROMOTE, facts.resource()):
        return _no(N.FOUR_EYES, G.NO_RULE)
    return None


def _refused_everywhere(facts: NotebookVersionFacts) -> NotebookGateResult:
    checks = tuple(_no(name, G.WRONG_RESOURCE) for name in GATE_CHECKS[facts.kind])
    return NotebookGateResult(facts.kind, checks, facts.needs_owner_approval, facts.shadow_required)


def notebook_promotion_allowed(
    subject: Subject,
    facts: NotebookVersionFacts,
    confirmed: NotebookPromote | None = None,
) -> NotebookGateResult:
    """The promotion gate of a notebook version (``docs/history/notebooks/NOTEBOOKS_BACKLOG.md``
    section 5), the checks of ``GATE_CHECKS[facts.kind]`` in order with their evidence. Deny
    by default: facts that do not describe one version fail every check (``wrong_resource``).

    For the preview (``getNotebookPromotionGate``) pass ``confirmed=None``: the version's
    own hashes count, every completed shadow run counts as reviewed, ``missing`` shadow
    items show as unconfirmed. For the promotion pass the ``NotebookPromote`` body.
    A flow kind without connector facts is excluded by ``_consistent`` already."""
    if not _consistent(facts):
        return _refused_everywhere(facts)
    kind = facts.kind
    resource = Resource(
        kind=ResourceKind.FLOW_VERSION,
        id=f"{facts.notebook_id}:{facts.version}",
        flow_version=facts.flow,
    )
    flow_result = promotion_allowed(
        subject,
        resource,
        _flow_context(facts, confirmed),
        decision_outcomes=facts.decision_outcomes,
    )
    flow = {c.name: c for c in flow_result.checks}
    flow_four_eyes = _from_flow(N.FOUR_EYES, flow[PromotionCheckName.FOUR_EYES])
    found: dict[NotebookGateCheckName, NotebookGateCheck] = {
        N.UNIT_TEST: _from_flow(N.UNIT_TEST, flow[PromotionCheckName.UNIT_TEST]),
        N.TEST_RUN: _test_run(facts, _from_flow(N.TEST_RUN, flow[PromotionCheckName.TEST_RUN])),
    }
    shadow_required = facts.shadow_required
    if kind in FLOW_SHADOW_KINDS:
        found[N.SCENARIOS] = _from_flow(N.SCENARIOS, flow[PromotionCheckName.SCENARIOS])
        found[N.SHADOW] = _from_flow(N.SHADOW, flow[PromotionCheckName.SHADOW])
        found[N.FOUR_EYES] = flow_four_eyes
        found[N.JUSTIFICATION] = _justification(facts, confirmed)
        shadow_required = flow_result.required_shadow_batches
        if kind is K.GOLD:
            found[N.EQUIVALENCE] = _equivalence(facts, confirmed)
    else:
        connector = facts.connector
        if connector is None:
            return _refused_everywhere(facts)
        strict = _connector_facts(facts, connector)
        inherited = connector_promotion_allowed(
            subject, strict, _connector_confirmation(strict, confirmed)
        )
        c = {
            NotebookGateCheckName(ch.name.value): _from_connector(
                NotebookGateCheckName(ch.name.value), ch
            )
            for ch in inherited.checks
        }
        found[N.SCHEMA] = _schema(facts, c[N.SCHEMA], confirmed)
        for name in (N.KINDS, N.GUARDRAILS, N.REPLAY, N.READ_PURITY, N.SCENARIOS, N.DEPENDENCIES):
            found[name] = c[name]
        owner_refusal = facts.owner_refusal
        found[N.OWNER_APPROVAL] = (
            c[N.OWNER_APPROVAL] if owner_refusal is None else _no(N.OWNER_APPROVAL, owner_refusal)
        )
        found[N.JUSTIFICATION] = c[N.JUSTIFICATION]
        own = _release_four_eyes(subject, facts) if facts.release else flow_four_eyes
        found[N.FOUR_EYES] = _first_refusal(c[N.FOUR_EYES], own)
        if kind is K.BRONZE_REQUESTS:
            found[N.SHADOW] = _request_shadow(facts, connector.prod_version, confirmed)
        else:
            found[N.SHADOW] = c[N.SHADOW]
            if kind is K.ACT:
                found[N.SHADOW] = _plan_shadow_ran(connector, found[N.SHADOW])
            shadow_required = strict.shadow_min_polls
    found[N.LINT] = _lint(subject, facts)
    waiver: ShadowWaiverFacts | None = None
    if kind in SHADOW_WAIVER_KINDS:
        found[N.SHADOW], waiver = _waived_shadow(facts, found[N.SHADOW])
    rule = _rule(subject, facts)
    if rule is not None and found[N.FOUR_EYES].passed:
        found[N.FOUR_EYES] = rule
    if waiver is not None and found[N.FOUR_EYES].passed and subject.user_id == waiver.requested_by:
        found[N.FOUR_EYES] = _no(N.FOUR_EYES, G.OWN_WAIVER_REQUEST)
    checks = tuple(found[name] for name in GATE_CHECKS[kind])
    return NotebookGateResult(kind, checks, facts.needs_owner_approval, shadow_required)


@dataclass(frozen=True)
class NotebookDecision:
    refusal: NotebookRefusal | None = None

    @property
    def allowed(self) -> bool:
        return self.refusal is None

    def __bool__(self) -> bool:
        return self.allowed


ALLOWED: Final = NotebookDecision()


def _refusal(refusal: ConnectorRefusal | None) -> NotebookDecision:
    """A connector refusal as the notebook route answers it (the same code)."""
    return ALLOWED if refusal is None else NotebookDecision(NotebookRefusal(refusal.value))


def _denied(
    subject: Subject, action: Action, kind: ResourceKind, resource_id: str = ""
) -> NotebookDecision | None:
    if not can(subject, action, Resource(kind=kind, id=resource_id)):
        return NotebookDecision(R.NO_RULE)
    return None


def notebook_owner_approval_allowed(
    subject: Subject,
    facts: NotebookVersionFacts,
    *,
    notebook_sha256: str,
    requests_sha256: str | None,
    script_hashes: Set[ScriptHashFacts] = frozenset(),
) -> NotebookDecision:
    """``approveNotebookVersionOwner``: ``notebook.approve_owner``, then the owner team
    (ADR 0024 O4, fail closed), then the connector rules (an ``approver`` of the owner in
    force who is neither the author, a contributor nor the deployer, for a version in
    TEST that needs it), bound to the hashes the approver saw. Only a kind that declares
    requests has an owner approval."""
    denied = _denied(subject, A.NOTEBOOK_APPROVE_OWNER, ResourceKind.NOTEBOOK_VERSION)
    if denied is not None:
        return denied
    connector = facts.connector
    if not _consistent(facts) or connector is None or connector.compiled_sha256 is None:
        return NotebookDecision(R.WRONG_RESOURCE)
    if not facts.needs_owner_approval:
        return NotebookDecision(R.OWNER_APPROVAL_NOT_REQUIRED)
    owner_refusal = facts.owner_refusal
    if owner_refusal is not None:
        return NotebookDecision(R(owner_refusal.value))
    if requests_sha256 != facts.requests_sha256:
        return NotebookDecision(R.HASH_MISMATCH)
    decision = owner_approval_allowed(
        subject,
        _connector_facts(facts, connector),
        content_sha256=notebook_sha256,
        compiled_sha256=connector.compiled_sha256,
        script_hashes=script_hashes,
    )
    return _refusal(decision.refusal)


def notebook_mark_degraded_allowed(subject: Subject, prod: bool) -> NotebookDecision:
    """``markNotebookVersionDegraded``: a platform admin or SOC lead, on the PROD version."""
    denied = _denied(subject, A.NOTEBOOK_MARK_DEGRADED, ResourceKind.NOTEBOOK_VERSION)
    if denied is not None:
        return denied
    return ALLOWED if prod else NotebookDecision(R.NOT_IN_PROD)


def notebook_rollback_allowed(
    subject: Subject, facts: ConnectorRollbackFacts, *, from_version: int, to_version: int
) -> NotebookDecision:
    """``rollbackNotebook``: ``notebook.rollback``, then the connector rule for every kind
    (stricter than the flow rule): from a degraded PROD version to exactly the immediately
    previous PROD version, if it passes today's checks and the promotion did not block the
    restore. Anything else is a new commit through the whole gate."""
    denied = _denied(subject, A.NOTEBOOK_ROLLBACK, ResourceKind.NOTEBOOK)
    if denied is not None:
        return denied
    decision = connector_rollback_allowed(
        subject, facts, from_version=from_version, to_version=to_version
    )
    return _refusal(decision.refusal)


@dataclass(frozen=True)
class SourceStopFacts:
    """The open emergency stop of a source, if any (``connector_activations``)."""

    source_id: str
    stop_activation_id: str | None = None
    stopped_by: str | None = None

    def connector(self) -> ConnectorStopFacts:
        return ConnectorStopFacts(self.stop_activation_id, self.stopped_by)


def source_stop_allowed(
    subject: Subject, facts: SourceStopFacts, *, justification: str
) -> NotebookDecision:
    """``stopSource`` (K18): anyone of ``platform_admin`` or ``soc_lead`` (``notebook.source_stop``
    and the connector's emergency stop rule), at once, with a justification. It stops the
    source's intake, requests and Act kernels."""
    denied = _denied(subject, A.NOTEBOOK_SOURCE_STOP, ResourceKind.NOTEBOOK_SOURCE, facts.source_id)
    if denied is not None:
        return denied
    if not justification_valid(justification):
        return NotebookDecision(R.JUSTIFICATION_MISSING)
    return _refusal(stop_allowed(subject, facts.connector()).refusal)


def source_resume_allowed(
    subject: Subject, facts: SourceStopFacts, *, stop_activation_id: str, justification: str
) -> NotebookDecision:
    """``resumeSource`` (K18): another person than the one who stopped it, for exactly the
    open stop, with a justification. The database repeats the rule."""
    denied = _denied(subject, A.NOTEBOOK_SOURCE_STOP, ResourceKind.NOTEBOOK_SOURCE, facts.source_id)
    if denied is not None:
        return denied
    if not justification_valid(justification):
        return NotebookDecision(R.JUSTIFICATION_MISSING)
    decision = resume_allowed(subject, facts.connector(), stop_activation_id=stop_activation_id)
    return _refusal(decision.refusal)


@dataclass(frozen=True)
class CapabilitySwitchFacts:
    """A capability's switch now (the latest ``capability_switches`` row, ``legacy`` if
    none), its PROD Gold version and its finished equivalence runs."""

    capability: Capability
    mode: CapabilitySwitchMode = CapabilitySwitchMode.LEGACY
    prod_gold_version: int | None = None
    equivalence_runs: tuple[EquivalenceRunFacts, ...] = ()
    has_contract: bool = True
    """``vibesoar_contracts.capability_data.CAPABILITY_CONTRACTS`` names it."""


def capability_switch_allowed(
    subject: Subject, facts: CapabilitySwitchFacts, body: CapabilitySwitch, *, now: datetime
) -> NotebookDecision:
    """``switchCapability`` (ND11). To ``legacy``: at once, by any platform admin (the
    rollback). To ``gold``: a platform admin other than the one who requested the run,
    naming a passing equivalence run of exactly the PROD Gold version of this capability,
    finished within 24 hours. The database repeats the rule (``capability_switches``)."""
    denied = _denied(subject, A.CAPABILITY_SWITCH, ResourceKind.CAPABILITY, facts.capability.value)
    if denied is not None:
        return denied
    if Role.PLATFORM_ADMIN not in subject.roles:
        return NotebookDecision(R.NO_RULE)
    if facts.capability is Capability.ORCHESTRATION or not facts.has_contract:
        return NotebookDecision(R.NO_CONTRACT)
    if not justification_valid(body.justification):
        return NotebookDecision(R.JUSTIFICATION_MISSING)
    if body.mode is facts.mode:
        return NotebookDecision(R.ALREADY_IN_MODE)
    if body.mode is CapabilitySwitchMode.LEGACY:
        return ALLOWED
    prod = facts.prod_gold_version
    if prod is None or body.gold_version != prod:
        return NotebookDecision(R.VERSION_MISMATCH)
    run = next(
        (
            r
            for r in facts.equivalence_runs
            if r.run_id == body.equivalence_run_id and r.capability is facts.capability
        ),
        None,
    )
    if run is None or run.ended_at is None:
        return NotebookDecision(R.EQUIVALENCE_MISSING)
    if run.status is not EquivalenceRunStatus.PASSED:
        return NotebookDecision(R.EQUIVALENCE_FAILED)
    if run.gold_version != prod or run.ended_at < now - timedelta(hours=SWITCH_EQUIVALENCE_HOURS):
        return NotebookDecision(R.EQUIVALENCE_STALE)
    if run.requested_by == subject.user_id:
        return NotebookDecision(R.SAME_PERSON)
    return ALLOWED


def equivalence_run_allowed(
    subject: Subject, capability: Capability, *, justification: str
) -> NotebookDecision:
    """``startGoldEquivalenceRun``: ``capability.equivalence_run`` with a justification;
    ``orchestration`` has no Gold."""
    denied = _denied(
        subject, A.CAPABILITY_EQUIVALENCE_RUN, ResourceKind.CAPABILITY, capability.value
    )
    if denied is not None:
        return denied
    if capability is Capability.ORCHESTRATION:
        return NotebookDecision(R.NO_CONTRACT)
    if not justification_valid(justification):
        return NotebookDecision(R.JUSTIFICATION_MISSING)
    return ALLOWED


WAIVABLE: Final = frozenset(
    {G.SHADOW_INSUFFICIENT, G.SHADOW_NOT_REVIEWED, G.SHADOW_MISSING_UNCONFIRMED}
)
"""The shadow refusals a read shadow waiver replaces (AN-048, ADR 0018 K7 amendment of
2026-11-20): a shadow that could not fill or not be reviewed. Any other refusal of the
check stays."""


def _personally_clear(facts: NotebookVersionFacts, person: str) -> bool:
    """``person`` is not the author, a contributor or the deployer of the version."""
    flow = facts.flow
    return (
        person != flow.author_id
        and person not in flow.contributor_ids
        and person != flow.deployed_by
        and (facts.connector is None or person not in facts.connector.contributor_ids)
    )


def waiver_binds(facts: NotebookVersionFacts, waiver: ShadowWaiverFacts) -> bool:
    """The waiver is of exactly this version row, its deployment, the PROD version it is
    compared with and the endpoint pair as it is now, and the pair still differs."""
    pair = facts.endpoints
    return (
        facts.version_row_id is not None
        and waiver.version_row_id == facts.version_row_id
        and facts.deployed_at is not None
        and waiver.deployed_at == facts.deployed_at
        and facts.prod_version_id is not None
        and waiver.prod_version_id == facts.prod_version_id
        and pair is not None
        and pair.changed
        and (waiver.prod_endpoint_sha256, waiver.candidate_endpoint_sha256)
        == (pair.prod_sha256, pair.candidate_sha256)
    )


def _counts(facts: NotebookVersionFacts, waiver: ShadowWaiverFacts) -> bool:
    """An approved waiver that binds, decided by someone who is neither its requester nor
    the author, a contributor or the deployer (fail closed if the facts say otherwise)."""
    return (
        waiver.status is ShadowWaiverStatus.APPROVED
        and waiver.decided_by is not None
        and waiver.decided_at is not None
        and waiver.decided_by != waiver.requested_by
        and _personally_clear(facts, waiver.decided_by)
        and waiver_binds(facts, waiver)
    )


def _ref(waiver: ShadowWaiverFacts) -> ShadowWaiverRef | None:
    if waiver.decided_by is None or waiver.decided_at is None:
        return None
    return ShadowWaiverRef(
        id=waiver.waiver_id,
        requested_by=waiver.requested_by,
        approved_by=waiver.decided_by,
        approved_at=waiver.decided_at,
    )


def _waived_shadow(
    facts: NotebookVersionFacts, shadow: NotebookGateCheck
) -> tuple[NotebookGateCheck, ShadowWaiverFacts | None]:
    """The shadow check with the version's waiver: a shadow that passed on its own stays as
    it is; a waivable refusal passes on an approved waiver that still binds (the waiver is
    the evidence, never "passed" alone) and refuses ``shadow_waiver_stale`` on one that no
    longer binds."""
    if shadow.passed or shadow.refusal not in WAIVABLE:
        return shadow, None
    approved = sorted(
        (
            w
            for w in facts.shadow_waivers
            if w.status is ShadowWaiverStatus.APPROVED and w.decided_at is not None
        ),
        key=lambda w: (w.decided_at, w.waiver_id),
        reverse=True,
    )
    if not approved:
        return shadow, None
    evidence = shadow.model_dump(exclude={"name", "passed", "refusal", "waived", "waiver"})
    binding = next((w for w in approved if _counts(facts, w)), None)
    if binding is not None:
        return _ok(N.SHADOW, waiver=_ref(binding), **evidence), binding
    return _no(N.SHADOW, G.SHADOW_WAIVER_STALE, waiver=_ref(approved[0]), **evidence), None


def shadow_waiver_eligibility(facts: NotebookVersionFacts) -> NotebookRefusal | None:
    """Why the version's shadow cannot be waived, or ``None``: deny by default. Only a
    Bronze intake or requests version in TEST against a PROD version, whose endpoint pair
    differs from PROD's. A first promotion has no shadow to waive."""
    connector = facts.connector
    if not _consistent(facts) or facts.kind not in SHADOW_WAIVER_KINDS or connector is None:
        return R.WAIVER_NOT_APPLICABLE
    if connector.status is not ConnectorVersionStatus.IN_TEST or facts.deployed_at is None:
        return R.NOT_IN_TEST
    if connector.prod_version is None or facts.prod_version_id is None:
        return R.WAIVER_NOT_APPLICABLE
    pair = facts.endpoints
    if pair is None or not pair.changed:
        return R.ENDPOINT_UNCHANGED
    return None


def shadow_waiver_request_allowed(
    subject: Subject, facts: NotebookVersionFacts, body: ShadowWaiverRequest
) -> NotebookDecision:
    """``requestNotebookShadowWaiver``: ``notebook.deploy``, an eligible version, the PROD
    version and endpoint pair the requester saw, a reason, and no open or approved waiver
    of the same binding. Missing endpoints or connector facts are excluded by the
    eligibility already."""
    denied = _denied(subject, A.NOTEBOOK_DEPLOY, ResourceKind.NOTEBOOK_VERSION)
    if denied is not None:
        return denied
    if Role.PLATFORM_ADMIN not in subject.roles:
        return NotebookDecision(R.NO_RULE)
    refusal = shadow_waiver_eligibility(facts)
    if refusal is not None:
        return NotebookDecision(refusal)
    pair, connector = facts.endpoints, facts.connector
    if pair is None or connector is None:
        return NotebookDecision(R.WAIVER_NOT_APPLICABLE)
    if (body.prod_version, body.prod_endpoint_sha256, body.candidate_endpoint_sha256) != (
        connector.prod_version,
        pair.prod_sha256,
        pair.candidate_sha256,
    ):
        return NotebookDecision(R.WAIVER_STALE)
    if not waiver_text_valid(body.reason):
        return NotebookDecision(R.JUSTIFICATION_MISSING)
    if any(
        w.status in (ShadowWaiverStatus.REQUESTED, ShadowWaiverStatus.APPROVED)
        and waiver_binds(facts, w)
        for w in facts.shadow_waivers
    ):
        return NotebookDecision(R.WAIVER_EXISTS)
    return ALLOWED


def shadow_waiver_decision_allowed(
    subject: Subject,
    facts: NotebookVersionFacts,
    waiver: ShadowWaiverFacts,
    body: ShadowWaiverDecision,
) -> NotebookDecision:
    """``decideNotebookShadowWaiver``: an open waiver of this version that still binds,
    decided (approved or rejected alike) by someone who passes the promotion's four eyes
    (``notebook.promote``, a platform admin, not the author, a contributor or the deployer:
    exactly the gate's ``four_eyes`` check) and is not the requester (NFR-05), with a note."""
    denied = _denied(subject, A.NOTEBOOK_PROMOTE, ResourceKind.NOTEBOOK_VERSION)
    if denied is not None:
        return denied
    if waiver.version_row_id != facts.version_row_id:
        return NotebookDecision(R.WRONG_RESOURCE)
    if waiver.status is not ShadowWaiverStatus.REQUESTED:
        return NotebookDecision(R.WAIVER_DECIDED)
    if subject.user_id == waiver.requested_by:
        return NotebookDecision(R.OWN_WAIVER_REQUEST)
    four_eyes = notebook_promotion_allowed(subject, facts).check(N.FOUR_EYES)
    if four_eyes.refusal is not None:
        return NotebookDecision(_four_eyes_refusal(four_eyes.refusal))
    if body.decision is ShadowWaiverDecisionKind.REJECT:
        return (
            ALLOWED if waiver_text_valid(body.note) else NotebookDecision(R.JUSTIFICATION_MISSING)
        )
    refusal = shadow_waiver_eligibility(facts)
    if refusal is not None:
        return NotebookDecision(refusal)
    if not waiver_binds(facts, waiver):
        return NotebookDecision(R.WAIVER_STALE)
    if not waiver_text_valid(body.note):
        return NotebookDecision(R.JUSTIFICATION_MISSING)
    return ALLOWED


def _four_eyes_refusal(refusal: NotebookGateRefusal) -> NotebookRefusal:
    """The gate's four-eyes code as the waiver route answers it (the same value); an
    unknown one is ``no_rule`` (deny by default)."""
    try:
        return NotebookRefusal(refusal.value)
    except ValueError:
        return R.NO_RULE
