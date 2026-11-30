"""The promotion gate and the rollback of configuration versions (ADR 0017 section 5).

:func:`config_promotion_allowed` is the whole gate for promoting an ``rbac`` version from
TEST to PROD. It reports every check of ``ConfigGateCheckName`` in order, each with its
evidence and, when it fails, one refusal from the closed catalog ``ConfigGateRefusal``:

1. ``schema``: the version compiled and is in TEST, with the commit and compiled hash the
   promoter confirmed;
2. ``guardrails``: the guardrail suite passed on exactly this compiled hash;
3. ``access_suite``: every case of the bank's suite passed on this hash, none of the PROD
   suite was removed; changed expectations are listed (they need the owner approval);
4. ``shadow``: completed shadow evaluations against the current PROD version, among the
   ones the promoter reviewed, of at least 24 h **and** 1000 decisions (C6). Waived only
   for an emergency narrowing: only losses, a reason, a second admin;
5. ``impact_reviewed``: the promoter confirmed the hash of the latest impact report,
   computed after the last directory sync and, for ``lint``, over the content set PROD
   runs now (its digest, AN-074);
6. ``owner_approval``: not needed when nobody gains and no expectation changed (waived);
   otherwise an approval of this version and hash by an ``approver`` of the owner team
   who is not the author, a contributor or the deployer and gains nothing (C1);
7. ``four_eyes``: the promoter is a ``platform_admin`` other than the author, any
   contributor since PROD, the deployer and whoever gave a counted owner approval;
8. ``no_self_escalation``: the promoter gains nothing;
9. ``justification``: the version was deployed to TEST with a valid justification, and the
   promoter gives one too (C7: 20 to 2000 characters of plain text, BD-001). No work item
   is read: the bank's change management is outside KNOTS.

Who promotes, the owner team and these checks are code (G17), never content.
:func:`config_rollback_allowed` is the one-click rollback, and :func:`scope_change` the
containment table of the scopes for "wider" and "narrower".
"""

from collections.abc import Mapping, Set
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType

from vibesoar_contracts.config import (
    DEFAULT_SHADOW_MIN_DECISIONS,
    DEFAULT_SHADOW_MIN_HOURS,
    ConfigDomainId,
    ConfigGateCheck,
    ConfigGateCheckName,
    ConfigGateRefusal,
    ConfigPromotionGate,
    ConfigVersionStatus,
    ImpactDirection,
    RestorePrevious,
    ShadowEvaluationStatus,
    justification_valid,
)
from vibesoar_contracts.enums import Role
from vibesoar_policy.config.vocabulary import contains
from vibesoar_policy.model import Subject
from vibesoar_policy.policy_set import Scope

C = ConfigGateCheckName
G = ConfigGateRefusal

PROMOTER_ROLES = frozenset({Role.PLATFORM_ADMIN})
"""Who promotes and rolls back a configuration version (G17): code, not the document."""
OWNER_APPROVER_ROLES = frozenset({Role.APPROVER})
"""Who approves a wider change for the owner team (C1)."""
DOMAIN_OWNER_ROLES: Mapping[ConfigDomainId, frozenset[Role]] = MappingProxyType(
    {
        ConfigDomainId.DETECTION: frozenset({Role.SOC_LEAD}),
        ConfigDomainId.RESPONSE: frozenset({Role.SOC_LEAD}),
    }
)
"""A domain whose owner approves with another role than ``approver`` (G17, code): the SOC
leads own ``detection`` and ``response`` with the role ``soc_lead`` (ADR 0025 Q1, S6). The
owner **team** is a deployment setting of the API's pipeline (``owner_for``)."""


def owner_roles(domain: ConfigDomainId) -> frozenset[Role]:
    """The role an owner approval of ``domain`` needs."""
    return DOMAIN_OWNER_ROLES.get(domain, OWNER_APPROVER_ROLES)


def scope_change(before: Scope | None, after: Scope | None) -> ImpactDirection | None:
    """``wider`` or ``narrower`` for one grant, ``None`` when unchanged. ``None`` as a
    scope means no grant. A pair where neither contains the other counts as wider: it
    gives something new, so it needs the owner approval like any gain."""
    if before == after:
        return None
    if before is None:
        return ImpactDirection.WIDER
    if after is None:
        return ImpactDirection.NARROWER
    if contains(before, after):
        return ImpactDirection.NARROWER
    return ImpactDirection.WIDER


def combined(directions: Set[ImpactDirection]) -> ImpactDirection | None:
    """The direction of several changes together: ``both`` when they go both ways."""
    if (
        ImpactDirection.BOTH in directions
        or {
            ImpactDirection.WIDER,
            ImpactDirection.NARROWER,
        }
        <= directions
    ):
        return ImpactDirection.BOTH
    return next(iter(directions), None)


@dataclass(frozen=True)
class SuiteRunFacts:
    """The last run of both suites on a version (``access_test_runs``)."""

    compiled_sha256: str
    guardrails_passed: bool
    cases_failed: tuple[str, ...] = ()
    cases_removed: tuple[str, ...] = ()
    cases_changed: tuple[str, ...] = ()


@dataclass(frozen=True)
class ShadowFacts:
    """One shadow evaluation of the candidate (``config_shadow_evaluations``)."""

    evaluation_id: str
    candidate_version: int
    prod_version: int
    status: ShadowEvaluationStatus
    hours: float
    decisions: int


@dataclass(frozen=True)
class ImpactFacts:
    """The latest impact report of the version (``access_impacts``)."""

    sha256: str
    against_version: int
    directory_synced_at: datetime | None
    """The directory sync the report was computed after."""
    gainers: frozenset[str] = frozenset()
    losers: frozenset[str] = frozenset()
    wider: bool = False
    narrower: bool = False
    content_digest: str | None = None
    """``lint`` (AN-074): the digest of the PROD content set its shadow report read."""

    @property
    def only_narrows(self) -> bool:
        return not self.wider and not self.gainers and (self.narrower or bool(self.losers))


@dataclass(frozen=True)
class OwnerApprovalFacts:
    """An owner approval of the version (``approvals`` of subject ``config_version``)."""

    approval_id: str
    approver_id: str
    approver_roles: frozenset[Role]
    approver_in_owner_group: bool
    compiled_sha256: str
    impact_sha256: str
    approved: bool = True


@dataclass(frozen=True)
class ConfigVersionFacts:
    """What the gate knows about one version, from the database. Missing facts fail the
    checks that need them (deny by default)."""

    domain: ConfigDomainId
    version: int
    commit_sha: str
    compiled_sha256: str
    status: ConfigVersionStatus
    author_id: str
    contributor_ids: frozenset[str] = frozenset()
    """Authors of every commit that changed the domain since the PROD version."""
    deployed_by: str | None = None
    prod_version: int | None = None
    suite_run: SuiteRunFacts | None = None
    shadow: tuple[ShadowFacts, ...] = ()
    impact: ImpactFacts | None = None
    latest_directory_sync: datetime | None = None
    owner_approvals: tuple[OwnerApprovalFacts, ...] = ()
    justification: str | None = None
    """The justification given at deploy-test (``config_versions.justification``)."""
    shadow_min_hours: int = DEFAULT_SHADOW_MIN_HOURS
    shadow_min_decisions: int = DEFAULT_SHADOW_MIN_DECISIONS
    shadow_not_applicable: str | None = None
    """The domain has no shadow evaluation (``ConfigDomainSpec.shadow``, for example
    ``sla``: it decides no access), and why: the ``shadow`` check is waived."""
    owner_approves_every_change: str | None = None
    """The domain needs the owner approval for every change, not only a wider one
    (``ConfigDomainSpec.owner_approves_every_change``, for example ``compliance``: a
    shorter deadline is a different reading of the law, too), and why."""
    current_content_digest: str | None = None
    """``lint`` (AN-074): the digest of PROD's content set now, read again for the gate.
    Set, it must equal the report's ``content_digest``, else the report is stale: it
    counted findings in content PROD no longer runs."""


@dataclass(frozen=True)
class PromoteConfirmation:
    """What the promoter confirmed (``ConfigPromote``); ``None`` previews the gate."""

    commit_sha: str
    compiled_sha256: str
    impact_sha256: str
    reviewed_shadow_evaluation_ids: frozenset[str]
    justification: str
    emergency: bool = False


@dataclass(frozen=True)
class ConfigGateResult:
    checks: tuple[ConfigGateCheck, ...]
    emergency: bool = False
    facts: ConfigVersionFacts | None = field(default=None, compare=False)

    @property
    def allowed(self) -> bool:
        return all(check.passed for check in self.checks)

    @property
    def refusal(self) -> ConfigGateRefusal | None:
        """The first refusal in check order, else ``None``."""
        return next((c.refusal for c in self.checks if c.refusal is not None), None)

    def to_contract(self, now: datetime) -> ConfigPromotionGate:
        facts = self.facts
        if facts is None:
            msg = "a gate result without facts has no contract form"
            raise ValueError(msg)
        return ConfigPromotionGate(
            domain=facts.domain,
            version=facts.version,
            commit_sha=facts.commit_sha,
            compiled_sha256=facts.compiled_sha256,
            allowed=self.allowed,
            checks=list(self.checks),
            emergency=self.emergency,
            shadow_min_hours=facts.shadow_min_hours,
            shadow_min_decisions=facts.shadow_min_decisions,
            evaluated_at=now,
        )


def _check(
    name: ConfigGateCheckName, refusal: ConfigGateRefusal | None = None, /, **evidence: object
) -> ConfigGateCheck:
    return ConfigGateCheck.model_validate(
        {"name": name, "passed": refusal is None, "refusal": refusal, **evidence}
    )


def _schema(facts: ConfigVersionFacts, confirmed: PromoteConfirmation | None) -> ConfigGateCheck:
    if facts.status in (ConfigVersionStatus.DRAFT, ConfigVersionStatus.INVALID):
        return _check(C.SCHEMA, G.NOT_VALIDATED)
    if facts.status is not ConfigVersionStatus.IN_TEST:
        return _check(C.SCHEMA, G.NOT_IN_TEST)
    if confirmed is not None and (confirmed.commit_sha, confirmed.compiled_sha256) != (
        facts.commit_sha,
        facts.compiled_sha256,
    ):
        return _check(C.SCHEMA, G.HASH_MISMATCH)
    return _check(C.SCHEMA)


def _guardrails(facts: ConfigVersionFacts) -> ConfigGateCheck:
    run = facts.suite_run
    if run is None or run.compiled_sha256 != facts.compiled_sha256:
        return _check(C.GUARDRAILS, G.GUARDRAILS_MISSING)
    if not run.guardrails_passed:
        return _check(C.GUARDRAILS, G.GUARDRAILS_FAILED)
    return _check(C.GUARDRAILS)


def _access_suite(facts: ConfigVersionFacts) -> ConfigGateCheck:
    run = facts.suite_run
    if run is None or run.compiled_sha256 != facts.compiled_sha256:
        return _check(C.ACCESS_SUITE, G.ACCESS_SUITE_MISSING)
    evidence = {
        "case_ids_failed": list(run.cases_failed),
        "case_ids_removed": list(run.cases_removed),
        "case_ids_changed": list(run.cases_changed),
    }
    if run.cases_removed:
        return _check(C.ACCESS_SUITE, G.ACCESS_CASE_REMOVED, **evidence)
    if run.cases_failed:
        return _check(C.ACCESS_SUITE, G.ACCESS_SUITE_FAILED, **evidence)
    return _check(C.ACCESS_SUITE, **evidence)


def _emergency(confirmed: PromoteConfirmation | None) -> bool:
    return confirmed is not None and confirmed.emergency


def _shadow(facts: ConfigVersionFacts, confirmed: PromoteConfirmation | None) -> ConfigGateCheck:
    if _emergency(confirmed):
        impact = facts.impact
        if impact is None or not impact.only_narrows:
            return _check(C.SHADOW, G.NOT_AN_EMERGENCY)
        return _check(C.SHADOW, waived=True)
    if facts.shadow_not_applicable is not None:
        return _check(C.SHADOW, waived=True)
    completed = [
        s
        for s in facts.shadow
        if facts.prod_version is not None
        and s.candidate_version == facts.version
        and s.prod_version == facts.prod_version
        and s.status is ShadowEvaluationStatus.COMPLETED
    ]
    reviewed = None if confirmed is None else confirmed.reviewed_shadow_evaluation_ids
    counted = [s for s in completed if reviewed is None or s.evaluation_id in reviewed]
    hours = sum(s.hours for s in counted)
    decisions = sum(s.decisions for s in counted)
    evidence: dict[str, object] = {
        "shadow_evaluation_ids": sorted(s.evaluation_id for s in counted),
        "shadow_hours": hours,
        "shadow_decisions": decisions,
    }

    def enough(hours: float, decisions: int) -> bool:
        return hours >= facts.shadow_min_hours and decisions >= facts.shadow_min_decisions

    if enough(hours, decisions):
        return _check(C.SHADOW, **evidence)
    ran = enough(sum(s.hours for s in completed), sum(s.decisions for s in completed))
    return _check(C.SHADOW, G.SHADOW_NOT_REVIEWED if ran else G.SHADOW_INSUFFICIENT, **evidence)


def _impact_reviewed(
    facts: ConfigVersionFacts, confirmed: PromoteConfirmation | None
) -> ConfigGateCheck:
    impact = facts.impact
    if impact is None or impact.against_version != facts.prod_version:
        return _check(C.IMPACT_REVIEWED, G.IMPACT_MISSING)
    evidence = {"impact_sha256": impact.sha256}
    synced = facts.latest_directory_sync
    if synced is not None and (
        impact.directory_synced_at is None or impact.directory_synced_at < synced
    ):
        return _check(C.IMPACT_REVIEWED, G.IMPACT_STALE, **evidence)
    current = facts.current_content_digest
    if current is not None and impact.content_digest != current:
        return _check(C.IMPACT_REVIEWED, G.IMPACT_STALE, **evidence)
    if confirmed is not None and confirmed.impact_sha256 != impact.sha256:
        return _check(C.IMPACT_REVIEWED, G.IMPACT_NOT_REVIEWED, **evidence)
    return _check(C.IMPACT_REVIEWED, **evidence)


def owner_approval_needed(facts: ConfigVersionFacts) -> bool:
    """Any gain, any wider line, or a changed case expectation (CF-T4), or no report at
    all (fail closed). In a domain whose owner approves every change, also any narrower
    line."""
    impact = facts.impact
    changed = facts.suite_run is not None and bool(facts.suite_run.cases_changed)
    every = (
        facts.owner_approves_every_change is not None
        and impact is not None
        and (impact.narrower or bool(impact.losers))
    )
    return impact is None or impact.wider or bool(impact.gainers) or changed or every


def owner_approval_refusal(
    facts: ConfigVersionFacts, approval: OwnerApprovalFacts
) -> ConfigGateRefusal | None:
    """Why one owner approval does not count, or ``None``. Bound to this version's
    compiled hash and impact report (CF-T15).

    Checked when the approval counts, not only when it was given: whoever wrote,
    contributed to or deployed the version is never its owner approval.
    """
    impact = facts.impact
    if (
        not approval.approved
        or not approval.approver_in_owner_group
        or not approval.approver_roles & owner_roles(facts.domain)
        or approval.compiled_sha256 != facts.compiled_sha256
        or impact is None
        or approval.impact_sha256 != impact.sha256
    ):
        return G.OWNER_APPROVAL_MISSING
    if (
        approval.approver_id == facts.author_id
        or approval.approver_id in facts.contributor_ids
        or approval.approver_id == facts.deployed_by
    ):
        return G.OWNER_IS_AUTHOR
    if approval.approver_id in impact.gainers:
        return G.OWNER_IS_GAINER
    return None


def _owner_approval(facts: ConfigVersionFacts) -> ConfigGateCheck:
    if not owner_approval_needed(facts):
        return _check(C.OWNER_APPROVAL, waived=True)
    refusals: list[ConfigGateRefusal] = []
    for approval in facts.owner_approvals:
        refusal = owner_approval_refusal(facts, approval)
        if refusal is None:
            return _check(C.OWNER_APPROVAL, approval_id=approval.approval_id)
        refusals.append(refusal)
    order = (G.OWNER_IS_GAINER, G.OWNER_IS_AUTHOR, G.OWNER_APPROVAL_MISSING)
    worst = next((r for r in order if r in refusals), G.OWNER_APPROVAL_MISSING)
    return _check(C.OWNER_APPROVAL, worst)


def promotion_four_eyes(subject: Subject, facts: ConfigVersionFacts) -> ConfigGateRefusal | None:
    """Why ``subject`` may not be the second person, or ``None`` (C1, G5).

    One person eligible as owner approver and as platform admin who gave the owner
    approval has contributed: the promotion is a second person's.
    """
    if not subject.roles & PROMOTER_ROLES:
        return G.PROMOTER_NOT_ADMIN
    if subject.user_id == facts.author_id:
        return G.OWN_COMMIT
    if subject.user_id in facts.contributor_ids:
        return G.OWN_CONTRIBUTION
    if subject.user_id == facts.deployed_by:
        return G.OWN_DEPLOYMENT
    if any(
        approval.approver_id == subject.user_id and owner_approval_refusal(facts, approval) is None
        for approval in facts.owner_approvals
    ):
        return G.OWN_CONTRIBUTION
    return None


def _four_eyes(subject: Subject, facts: ConfigVersionFacts) -> ConfigGateCheck:
    return _check(C.FOUR_EYES, promotion_four_eyes(subject, facts))


def _no_self_escalation(subject: Subject, facts: ConfigVersionFacts) -> ConfigGateCheck:
    if facts.impact is None:
        return _check(C.NO_SELF_ESCALATION, G.IMPACT_MISSING)
    if subject.user_id in facts.impact.gainers:
        return _check(C.NO_SELF_ESCALATION, G.PROMOTER_IS_GAINER)
    return _check(C.NO_SELF_ESCALATION)


def _justification(
    facts: ConfigVersionFacts, confirmed: PromoteConfirmation | None
) -> ConfigGateCheck:
    if not justification_valid(facts.justification):
        return _check(C.JUSTIFICATION, G.JUSTIFICATION_MISSING)
    evidence = {"justification": facts.justification}
    if confirmed is not None and not justification_valid(confirmed.justification):
        return _check(C.JUSTIFICATION, G.JUSTIFICATION_MISSING, **evidence)
    return _check(C.JUSTIFICATION, **evidence)


def config_promotion_allowed(
    subject: Subject,
    facts: ConfigVersionFacts,
    confirmed: PromoteConfirmation | None = None,
) -> ConfigGateResult:
    """The promotion gate. Pass ``confirmed=None`` for the preview
    (``getConfigPromotionGate``): every completed shadow evaluation counts and no hash
    is compared; pass the ``ConfigPromote`` body for the promotion itself."""
    checks = (
        _schema(facts, confirmed),
        _guardrails(facts),
        _access_suite(facts),
        _shadow(facts, confirmed),
        _impact_reviewed(facts, confirmed),
        _owner_approval(facts),
        _four_eyes(subject, facts),
        _no_self_escalation(subject, facts),
        _justification(facts, confirmed),
    )
    return ConfigGateResult(checks, emergency=_emergency(confirmed), facts=facts)


class ConfigRollbackRefusal(StrEnum):
    """Why a one-click rollback is refused: a closed catalog. Anything else that returns
    to older content is a new commit through the whole life cycle."""

    NO_RULE = "no_rule"
    """Only a ``platform_admin`` rolls back (G17)."""
    NOT_DEGRADED = "not_degraded"
    NO_PREVIOUS_VERSION = "no_previous_version"
    NOT_PREVIOUS_VERSION = "not_previous_version"
    """The target is not the immediately previous PROD version."""
    VERSION_MISMATCH = "version_mismatch"
    """The rollback names another version than the one PROD runs (a stale view)."""
    RESTORE_BLOCKED = "restore_blocked"
    """The promotion that replaced the previous version recorded ``blocked``."""
    GUARDRAILS_FAILED = "guardrails_failed"
    """The previous version no longer passes today's guardrails."""
    PINNED_CASE_FAILED = "pinned_case_failed"
    """The previous version fails a case pinned in the current suite."""


@dataclass(frozen=True)
class RollbackFacts:
    """What :func:`config_rollback_allowed` needs about a domain."""

    prod_version: int | None
    prod_status: ConfigVersionStatus | None
    previous_prod_version: int | None
    """The version PROD ran before the current one (``config_activations``)."""
    restore_previous: RestorePrevious | None
    """What the promotion of the current PROD version recorded about the previous one."""
    previous_guardrails_passed: bool
    """Today's guardrails (``check_compiled`` and the sweep) on the previous version."""
    previous_pinned_failed: tuple[str, ...] = ()
    """Pinned cases of the current suite that the previous version fails."""


@dataclass(frozen=True)
class RollbackDecision:
    refusal: ConfigRollbackRefusal | None
    failed_case_ids: tuple[str, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.refusal is None

    def __bool__(self) -> bool:
        return self.allowed


def config_rollback_allowed(
    subject: Subject, facts: RollbackFacts, *, from_version: int, to_version: int
) -> RollbackDecision:
    """Any platform admin, without a second person, the author of the degraded version
    too, but only from a ``degraded`` version, only to the immediately previous PROD
    version, only if that version passes today's guardrails and pinned cases, and never
    past ``restorePrevious: blocked``. Audited as ``config.rolled_back``."""
    if not subject.roles & PROMOTER_ROLES:
        return RollbackDecision(ConfigRollbackRefusal.NO_RULE)
    if facts.prod_status is not ConfigVersionStatus.DEGRADED or facts.prod_version is None:
        return RollbackDecision(ConfigRollbackRefusal.NOT_DEGRADED)
    if from_version != facts.prod_version:
        return RollbackDecision(ConfigRollbackRefusal.VERSION_MISMATCH)
    if facts.previous_prod_version is None:
        return RollbackDecision(ConfigRollbackRefusal.NO_PREVIOUS_VERSION)
    if to_version != facts.previous_prod_version:
        return RollbackDecision(ConfigRollbackRefusal.NOT_PREVIOUS_VERSION)
    if facts.restore_previous is not RestorePrevious.ALLOWED:
        return RollbackDecision(ConfigRollbackRefusal.RESTORE_BLOCKED)
    if not facts.previous_guardrails_passed:
        return RollbackDecision(ConfigRollbackRefusal.GUARDRAILS_FAILED)
    if facts.previous_pinned_failed:
        return RollbackDecision(
            ConfigRollbackRefusal.PINNED_CASE_FAILED, tuple(facts.previous_pinned_failed)
        )
    return RollbackDecision(None)
