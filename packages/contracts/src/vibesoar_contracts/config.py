"""Configuration as versioned content, RBAC first (ADR 0017, CF-001).

A **domain** (``rbac`` first) is a folder of YAML documents in the content repository
(``config/<domain>/``, next to ``flows/``). Every commit that changes it becomes a
**version** (``ConfigVersion``): its commit, the SHA-256 of its files, the compiled value
as canonical JSON with its own SHA-256, and a status. The life cycle copies the one of
flows (ADR 0011, 0015): sync and validate, deploy to TEST with a justification, shadow
evaluation and the impact report, owner approval for any gain, four-eyes promotion, one
activation row as the switch, degraded and a bounded rollback, and an evidence bundle.

Reports carry ids, counts, schema paths, case ids and reason codes, **never record
values** (NFR-07): a refusal says ``roles.platform_admin.actions.ticket.read``, an impact
names user ids, role names and counts, a shadow evaluation keeps counts only. The rules of
the pipeline itself (who promotes, the owner team, the gate) are code (guardrail G17),
never content.
"""

import re
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import Classification, RiskClass, Role, TicketType
from vibesoar_contracts.flows import CommitSha
from vibesoar_contracts.ids import (
    ActionId,
    GroupId,
    Sha256Hex,
    TicketId,
    UserId,
    Uuid,
)
from vibesoar_contracts.roles import RoleConflict

MAX_NOTE = 2000
MIN_JUSTIFICATION = 20
MAX_JUSTIFICATION = 2000
JUSTIFICATION_PATTERN = r"^[^\x00-\x1f\x7f-\x9f]*$"
"""No control character (C0, DEL, C1): a justification is one paragraph of plain text.
Checked by a validator, not as a JSON Schema ``pattern``: the generated zod schemas would
carry control-character escapes, which the web app's lint refuses (``no-control-regex``)."""
MAX_FAILURES = 200
MAX_CASES = 1000
MAX_DOCUMENT_BYTES = 256 * 1024
"""At most 256 KiB per domain (ADR 0017 section 2, CF-T3)."""
DEFAULT_SHADOW_MIN_HOURS = 24
DEFAULT_SHADOW_MIN_DECISIONS = 1000
"""Shadow evaluation before promotion (C6): ``VIBESOAR_CONFIG_SHADOW_MIN_HOURS`` and
``VIBESOAR_CONFIG_SHADOW_MIN_DECISIONS``."""
DEFAULT_OWNER_GROUP = "ciso-office"
"""The owner team of RBAC changes in the demo (C1): ``VIBESOAR_CONFIG_OWNER_GROUP``."""
CODE_POLICY_VERSION = "code"
"""``policyVersion`` on audit records while the rules are the code tables (until CF-021)."""
POLICY_VERSION_KEY = "policyVersion"
"""The key of the RBAC version in force on every outbox event and audit record."""

AUDIT_VERSIONS_SYNCED = "config.versions_synced"
AUDIT_VALIDATED = "config.validated"
AUDIT_DEPLOYED_TO_TEST = "config.deployed_to_test"
AUDIT_ACCESS_TESTS_RUN = "config.access_tests_run"
AUDIT_IMPACT_COMPUTED = "config.impact_computed"
AUDIT_OWNER_APPROVED = "config.owner_approved"
AUDIT_PROMOTED_TO_PROD = "config.promoted_to_prod"
AUDIT_LOADED = "config.loaded"
AUDIT_LOAD_REFUSED = "config.load_refused"
AUDIT_DEGRADED = "config.degraded"
AUDIT_ROLLED_BACK = "config.rolled_back"
AUDIT_BASELINE_ACTIVATED = "config.baseline_activated"
AUDIT_UPGRADE_PROPOSED = "config.upgrade_proposed"
AUDIT_BREAK_GLASS = "config.break_glass"
AUDIT_CHANGE_PROPOSED = "config.change_proposed"
AUDIT_ACCESS_SIMULATED = "access.simulated"
AUDIT_GROUPS_SYNCED = "directory.groups_synced"
"""Audit event types of the configuration pipeline (``outbox.event_type``)."""

SchemaPath = Annotated[
    str,
    StringConstraints(
        max_length=300,
        pattern=r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+|\[[0-9]{1,4}\])*$",
    ),
]
"""Where a document breaks a rule, as a dotted path from the document name, for example
``roles.platform_admin.actions.ticket.read`` or ``approvals.actionRuns.critical[0]``. ASCII
only: a key with other characters (a Unicode look-alike) is reported at its parent."""

CaseId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$")]
"""One case of an access suite, for example ``l1-reads-any-fw-request``."""

SuiteId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
"""One file of an access suite, for example ``soc-firewall-read``."""

ReasonCode = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{1,63}$")]
"""A decision reason of ``vibesoar_policy`` (``Reason``), for example ``out_of_scope``."""

GuardrailId = Annotated[
    str, StringConstraints(pattern=r"^(G([1-9]|1[0-7])|[A-Z]{2,5}[1-9][0-9]?)$")
]
"""A guardrail in code: ``G1`` to ``G17`` (ADR 0017 section 3), or a later domain's, named
by its prefix (``SLA1`` to ``SLA6``, FT-040; ``CMP1`` to ``CMP5``, FT-050)."""

NeedToKnowTopic = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
"""A need-to-know topic of ``attributes.yaml``, for example ``hr``."""

ProcessInstance = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.:-]{0,127}$")]
"""One API or worker process, for example ``api:knots-api-1:7``."""

ContentPath = Annotated[
    str,
    StringConstraints(
        max_length=200,
        pattern=r"^config/[a-z][a-z0-9_-]{1,31}(/[a-z0-9][a-z0-9_-]{0,63})*\.yaml$",
    ),
]
"""A document of a domain in the content repository, for example
``config/rbac/roles.yaml`` or ``config/rbac/tests/soc-firewall-read.yaml``. No ``..``."""

DiffValue = Annotated[str, StringConstraints(max_length=200, pattern=r"^[A-Za-z0-9_.,:/\[\]+ -]*$")]
"""A compiled value in a structural diff: a scope, a duration, a list of roles or steps, a
step provider (``builtin+exabeam``, FT-022). Enums and numbers only, never a record value."""


def _unique(values: list[str], what: str) -> None:
    if len(set(values)) != len(values):
        msg = f"{what} must be unique"
        raise ValueError(msg)


def _together(a: object, b: object, what: str) -> None:
    if (a is None) != (b is None):
        msg = f"{what} are set together"
        raise ValueError(msg)


_JUSTIFICATION = re.compile(JUSTIFICATION_PATTERN)


def _plain_text(value: str) -> str:
    if _JUSTIFICATION.match(value) is None:
        msg = "a justification has no control characters (one paragraph of plain text)"
        raise ValueError(msg)
    return value


Justification = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=MIN_JUSTIFICATION,
        max_length=MAX_JUSTIFICATION,
    ),
    AfterValidator(_plain_text),
    Field(
        description="Why the step is taken (C7, BD-001): plain text, trimmed, 20 to 2000 "
        "characters, no control characters. The bank's change management is outside KNOTS; "
        "its reference belongs in this text. Never rendered as HTML, never logged."
    ),
]
"""The mandatory justification of a life-cycle step of versioned content: deploy to TEST
and promotion of configuration and connector versions, reprocessing and backend
activation (ADR 0017 C7, ADR 0018 K15, ADR 0019). It replaced the change work item."""


def justification_valid(value: str | None) -> bool:
    """``value`` is a valid :data:`Justification` as stored: already trimmed, 20 to 2000
    characters, no control character. The gates repeat the contract's rule with it."""
    return (
        value is not None
        and value == value.strip()
        and MIN_JUSTIFICATION <= len(value) <= MAX_JUSTIFICATION
        and _JUSTIFICATION.match(value) is not None
    )


class ConfigDomainId(StrEnum):
    """A domain of versioned configuration. RBAC first; the later domains (C8:
    ``detection``, ``sla``, ``compliance``, ``connectors``, ``platform``, ``response``)
    join one at a time, each with its schema, guardrails, suite and owner approval
    (``vibesoar_policy.config.domains``)."""

    RBAC = "rbac"
    SLA = "sla"
    """SLA policies and vulnerability remediation days (FT-040, CF-051)."""
    COMPLIANCE = "compliance"
    """Reporting regimes and control frameworks (FT-050, CF-052, NFR-13)."""
    CONNECTORS = "connectors"
    """Connector instances (where each product runs, secret references only) and the step
    providers per capability (FT-061, CF-053, ADR 0018 K9)."""
    DETECTION = "detection"
    """The guardrails of the SOC's suppressions and the standing suppressions of KN-013
    (FT-030, CF-050, ADR 0025)."""
    RESPONSE = "response"
    """The configured values of every playbook, within the bounds each playbook declares
    (FT-031, CF-055, ADR 0025 S6). Owner: ``soc-leads`` (approving role ``soc_lead``)."""
    PRIVACY = "privacy"
    """Personal-data breach handling (AN-012, ADR 0028 PD6): the controllers and their DPO
    teams, the vocabularies, the bank's risk method, the notice templates and the retention.
    Owner: ``VIBESOAR_CONFIG_OWNER_GROUP`` (``ciso-office``, approving role ``approver``;
    ADR 0028 Q6)."""
    INSIDER = "insider"
    """The guardrails of insider risk cases (AN-021, ADR 0029 IR8): the trigger kinds, the
    legal entities covered, the review, collection and retention periods, the reveal's
    duration and readers, and the DPIA and employee notice references. Owner:
    ``VIBESOAR_CONFIG_INSIDER_OWNER_GROUP`` (``dpo-ch``, approving role ``approver``;
    ADR 0029 Q4)."""
    LINT = "lint"
    """A bank's own lint rules for its content (AN-074, ``vibesoar_contracts.lint_rules``):
    ids ``BL-<n>``, a closed set of kinds, only adding to the KNOTS rules. Owner:
    ``VIBESOAR_CONFIG_OWNER_GROUP`` (``ciso-office``, approving role ``approver``), who
    approves every change."""


class ConfigVersionStatus(StrEnum):
    DRAFT = "draft"
    """Registered from a commit; validation has not finished."""
    INVALID = "invalid"
    """Schema, compile, guardrail suite or access suite failed (see its checks)."""
    VALIDATED = "validated"
    """Compiled, and both suites passed; not deployed."""
    IN_TEST = "in_test"
    """Deployed to TEST with a justification: shadow evaluation and impact report."""
    IN_PROD = "in_prod"
    """The version PROD runs."""
    DEGRADED = "degraded"
    """Still the version PROD runs, but a process refused to load it, or a platform admin
    or SOC lead marked it with a reason. Any platform admin may roll back."""
    RETIRED = "retired"


CONFIG_STATUS_TRANSITIONS: dict[ConfigVersionStatus, frozenset[ConfigVersionStatus]] = {
    ConfigVersionStatus.DRAFT: frozenset(
        {ConfigVersionStatus.VALIDATED, ConfigVersionStatus.INVALID}
    ),
    ConfigVersionStatus.INVALID: frozenset(),
    ConfigVersionStatus.VALIDATED: frozenset(
        {ConfigVersionStatus.IN_TEST, ConfigVersionStatus.INVALID, ConfigVersionStatus.RETIRED}
    ),
    ConfigVersionStatus.IN_TEST: frozenset(
        {
            ConfigVersionStatus.IN_PROD,
            ConfigVersionStatus.VALIDATED,
            ConfigVersionStatus.INVALID,
            ConfigVersionStatus.RETIRED,
        }
    ),
    ConfigVersionStatus.IN_PROD: frozenset(
        {ConfigVersionStatus.DEGRADED, ConfigVersionStatus.RETIRED}
    ),
    ConfigVersionStatus.DEGRADED: frozenset({ConfigVersionStatus.RETIRED}),
    ConfigVersionStatus.RETIRED: frozenset({ConfigVersionStatus.IN_PROD}),
}
"""The status state machine; migration 0019 enforces the same table in a trigger. A
retired version returns to PROD only by a rollback or break-glass, and only if it was in
PROD before. ``invalid`` is final: a fix is a new commit."""

IN_PROD_STATUSES = frozenset({ConfigVersionStatus.IN_PROD, ConfigVersionStatus.DEGRADED})
"""The statuses of the version PROD runs: at most one per domain."""
COMPILED_STATUSES = frozenset(
    {
        ConfigVersionStatus.VALIDATED,
        ConfigVersionStatus.IN_TEST,
        ConfigVersionStatus.IN_PROD,
        ConfigVersionStatus.DEGRADED,
        ConfigVersionStatus.RETIRED,
    }
)
"""The statuses that need a compiled value and its hash."""


class ConfigVersionOrigin(StrEnum):
    COMMIT = "commit"
    """A commit of a platform admin (or the UI editor writing it for them, C2)."""
    BASELINE = "baseline"
    """The shipped baseline, activated as version 1 on first start (ADR 0017 section 4,
    step 4): byte-identical to the code before, no four-eyes, ``config.baseline_activated``."""
    UPGRADE = "upgrade"
    """A config migration of a KNOTS release, authored by KNOTS (``config.upgrade_proposed``),
    through the normal four-eyes."""


class RestorePrevious(StrEnum):
    """Whether the version a promotion replaces may come back in one click (rollback)."""

    ALLOWED = "allowed"
    BLOCKED = "blocked"


class ConfigVersion(ContractModel):
    """One version of a domain (ADR 0017 section 5, ``config_versions``)."""

    id: Uuid
    domain: ConfigDomainId
    version: int = Field(ge=1, description="Sequence per domain.")
    origin: ConfigVersionOrigin = ConfigVersionOrigin.COMMIT
    commit_sha: CommitSha | None = Field(
        default=None, description="Absent only for the shipped baseline."
    )
    content_sha256: Sha256Hex = Field(description="SHA-256 of the domain's files.")
    compiled_sha256: Sha256Hex | None = Field(
        default=None, description="SHA-256 of the compiled value; absent until it compiled."
    )
    schema_version: int | None = Field(default=None, ge=1)
    status: ConfigVersionStatus
    author_id: UserId = Field(description="The commit's author; never promotes it.")
    contributor_ids: list[UserId] = Field(
        default_factory=list,
        max_length=50,
        description="Authors of every commit to the domain since the PROD version.",
    )
    committed_at: AwareDatetime
    synced_at: AwareDatetime
    deployed_by: UserId | None = Field(default=None, description="Who deployed it to TEST.")
    deployed_at: AwareDatetime | None = None
    justification: Justification | None = Field(
        default=None, description="Why it was deployed, given at deploy-test (C7)."
    )
    promoted_by: UserId | None = None
    promoted_at: AwareDatetime | None = None
    restored_by: UserId | None = Field(
        default=None, description="The platform admin who last rolled PROD back to it."
    )
    restored_at: AwareDatetime | None = None
    degraded_at: AwareDatetime | None = None
    wider: bool | None = Field(
        default=None, description="Someone gains a permission (impact report); absent before."
    )
    narrower: bool | None = Field(
        default=None, description="Someone loses a permission (impact report); absent before."
    )
    emergency: bool = Field(
        default=False, description="An emergency narrowing: only losses, skips the shadow wait."
    )
    restore_previous: RestorePrevious | None = Field(
        default=None, description="Recorded at promotion: may the replaced version return?"
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _together(self.deployed_by, self.deployed_at, "deployed_by and deployed_at")
        _together(self.promoted_by, self.promoted_at, "promoted_by and promoted_at")
        _together(self.restored_by, self.restored_at, "restored_by and restored_at")
        _together(self.wider, self.narrower, "wider and narrower")
        _unique(self.contributor_ids, "contributor_ids")
        if (self.origin is ConfigVersionOrigin.BASELINE) == (self.commit_sha is not None):
            msg = "every version but the shipped baseline names its commit"
            raise ValueError(msg)
        compiled = self.compiled_sha256 is not None
        if compiled != (self.schema_version is not None):
            msg = "compiled_sha256 and schema_version are set together"
            raise ValueError(msg)
        if self.status in COMPILED_STATUSES and not compiled:
            msg = f"a {self.status.value} version has a compiled value"
            raise ValueError(msg)
        if self.status is ConfigVersionStatus.DRAFT and compiled:
            msg = "a draft has not compiled yet"
            raise ValueError(msg)
        self._four_eyes()
        self._life_cycle()
        return self

    def _four_eyes(self) -> None:
        promoter = self.promoted_by
        if promoter is None:
            return
        if promoter == self.author_id or promoter in self.contributor_ids:
            msg = "the author or a contributor never promotes the version"
            raise ValueError(msg)
        if promoter == self.deployed_by:
            msg = "who deployed the version to TEST does not promote it"
            raise ValueError(msg)

    def _life_cycle(self) -> None:
        baseline = self.origin is ConfigVersionOrigin.BASELINE
        before_test = self.status in (
            ConfigVersionStatus.DRAFT,
            ConfigVersionStatus.VALIDATED,
            ConfigVersionStatus.INVALID,
        )
        deployed = self.status in IN_PROD_STATUSES or self.status is ConfigVersionStatus.IN_TEST
        if deployed and not baseline and (self.deployed_by is None or self.justification is None):
            msg = "a version in TEST or PROD was deployed with a justification"
            raise ValueError(msg)
        if self.status in IN_PROD_STATUSES and not baseline and self.promoted_by is None:
            msg = "a version in PROD names who promoted it"
            raise ValueError(msg)
        if baseline and (self.promoted_by is not None or self.deployed_by is not None):
            msg = "the baseline is activated by KNOTS, never deployed or promoted"
            raise ValueError(msg)
        if (before_test or self.status is ConfigVersionStatus.IN_TEST) and (
            self.promoted_by is not None or self.restore_previous is not None
        ):
            msg = "only a version that reached PROD has been promoted"
            raise ValueError(msg)
        if self.status in (ConfigVersionStatus.DRAFT, ConfigVersionStatus.INVALID) and (
            self.deployed_by is not None
        ):
            msg = "a draft or invalid version was never deployed"
            raise ValueError(msg)
        if (self.restore_previous is not None) and self.promoted_by is None:
            msg = "restore_previous is recorded at promotion"
            raise ValueError(msg)
        if self.restored_by is not None and self.status not in (
            *IN_PROD_STATUSES,
            ConfigVersionStatus.RETIRED,
        ):
            msg = "only a version that was in PROD is restored"
            raise ValueError(msg)
        if self.status is ConfigVersionStatus.DEGRADED and self.degraded_at is None:
            msg = "a degraded version names when it was degraded"
            raise ValueError(msg)
        if self.degraded_at is not None and self.status not in (
            ConfigVersionStatus.DEGRADED,
            ConfigVersionStatus.RETIRED,
        ):
            msg = "only a degraded version, or one retired after it, has degraded_at"
            raise ValueError(msg)
        if self.emergency and (self.wider is not False or self.narrower is not True):
            msg = "an emergency change only narrows"
            raise ValueError(msg)


class ConfigVersionRef(ContractModel):
    domain: ConfigDomainId
    version: int = Field(ge=1)
    commit_sha: CommitSha | None = None
    status: ConfigVersionStatus


class ConfigProcessKind(StrEnum):
    API = "api"
    WORKER = "worker"


class ConfigLoadStatus(StrEnum):
    LOADED = "loaded"
    REFUSED = "refused"


class ConfigLoadRefusal(StrEnum):
    """Why a process refused to load a version (G16): it keeps the old one."""

    HASH_MISMATCH = "hash_mismatch"
    UNREADABLE = "unreadable"
    GUARDRAILS_FAILED = "guardrails_failed"
    ACCESS_SUITE_FAILED = "access_suite_failed"


class ConfigLoad(ContractModel):
    """What one process has loaded (``config_loads``, ``/readyz``,
    ``knots_config_version_info``)."""

    process_instance: ProcessInstance
    process_kind: ConfigProcessKind
    domain: ConfigDomainId
    version: int = Field(ge=1)
    status: ConfigLoadStatus
    refusal: ConfigLoadRefusal | None = None
    loaded_at: AwareDatetime
    last_seen_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.status is ConfigLoadStatus.REFUSED) != (self.refusal is not None):
            msg = "a refused load, and only a refused load, names its refusal"
            raise ValueError(msg)
        if self.last_seen_at < self.loaded_at:
            msg = "last_seen_at is before loaded_at"
            raise ValueError(msg)
        return self


class ConfigDomain(ContractModel):
    """``listConfigDomains``: a domain with its PROD and TEST versions and what every
    process has loaded ("loaded by 3 of 3 processes")."""

    domain: ConfigDomainId
    prod: ConfigVersionRef | None = None
    test: ConfigVersionRef | None = None
    rollback_version: int | None = Field(
        default=None,
        ge=1,
        description="Where a rollback would return: the previous PROD version, while the "
        "PROD version is degraded and the rollback conditions hold.",
    )
    loads: list[ConfigLoad] = Field(default_factory=list, max_length=200)
    processes: int = Field(ge=0, description="Processes seen in the last poll interval.")
    loaded_by: int = Field(ge=0, description="Of these, the ones that loaded PROD.")
    upgrade_pending: bool = Field(
        default=False, description="A release's config migration waits for promotion."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.loaded_by > self.processes:
            msg = "loaded_by is at most processes"
            raise ValueError(msg)
        if self.prod is not None and self.prod.status not in IN_PROD_STATUSES:
            msg = "prod names the version PROD runs"
            raise ValueError(msg)
        if self.test is not None and self.test.status is not ConfigVersionStatus.IN_TEST:
            msg = "test names the version in TEST"
            raise ValueError(msg)
        if self.rollback_version is not None and (
            self.prod is None or self.prod.status is not ConfigVersionStatus.DEGRADED
        ):
            msg = "a rollback is offered only from a degraded PROD version"
            raise ValueError(msg)
        return self


class ConfigVersionQuery(ContractModel):
    status: ConfigVersionStatus | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class ConfigSyncResult(ContractModel):
    """New commits of ``config/<domain>/`` registered as versions; validation is queued."""

    domain: ConfigDomainId
    synced_at: AwareDatetime
    head_commit_sha: CommitSha
    registered: list[ConfigVersionRef] = Field(default_factory=list, max_length=500)


class ConfigCheckKind(StrEnum):
    """What validation runs on a version, in order (``config_checks``)."""

    SCHEMA = "schema"
    """Strict schema, safe loader (no anchors, aliases or tags), 256 KiB, unknown keys."""
    COMPILE = "compile"
    """The documents compile into a value (``PolicySet`` for ``rbac``)."""
    GUARDRAILS = "guardrails"
    """The guardrail suite (code, G1 to G17) on exactly this compiled hash."""
    ACCESS_SUITE = "access_suite"
    """The bank's access suite (content, ``config/<domain>/tests/*.yaml``)."""


class ConfigFailure(ContractModel):
    """One failure: a schema path or a case id, a reason code, and the guardrail."""

    path: SchemaPath | None = None
    case_id: CaseId | None = None
    reason: ReasonCode
    guardrail: GuardrailId | None = None

    @model_validator(mode="after")
    def _one_place(self) -> Self:
        if (self.path is None) == (self.case_id is None):
            msg = "a failure names exactly one of path and case_id"
            raise ValueError(msg)
        return self


class ConfigCheck(ContractModel):
    """One validation step of a version, with its failures (paths and case ids only)."""

    kind: ConfigCheckKind
    passed: bool
    compiled_sha256: Sha256Hex | None = Field(
        default=None, description="The compiled value the check ran on (absent for schema)."
    )
    failures: list[ConfigFailure] = Field(default_factory=list, max_length=MAX_FAILURES)
    failure_count: int = Field(
        default=0, ge=0, description="All failures; ``failures`` lists the first ones."
    )
    checked_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.passed != (self.failure_count == 0):
            msg = "a check passed exactly when it has no failure"
            raise ValueError(msg)
        if len(self.failures) > self.failure_count:
            msg = "failure_count counts every listed failure"
            raise ValueError(msg)
        if not self.passed and not self.failures:
            msg = "a failed check lists its first failure"
            raise ValueError(msg)
        if self.kind in (ConfigCheckKind.GUARDRAILS, ConfigCheckKind.ACCESS_SUITE) and (
            self.compiled_sha256 is None
        ):
            msg = "the suites name the compiled value they ran on"
            raise ValueError(msg)
        return self


class AccessExpectation(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    ALLOW_MASKED = "allow_masked"
    """Allowed, but client data stays masked."""


class AccessCase(ContractModel):
    """One named case of the bank's access suite (content): who does what on which
    synthetic resource, and what must happen. People and resources are synthetic names
    of the suite file, never real users or work items."""

    id: CaseId
    who: SuiteId = Field(description="A synthetic person of the suite file.")
    do: ActionId
    on: SuiteId = Field(description="A synthetic resource of the suite file.")
    expect: AccessExpectation
    reason: ReasonCode | None = Field(
        default=None, description="The expected reason code of a denial."
    )
    pinned: bool = Field(default=False, description="Also guards rollbacks.")

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.reason is not None and self.expect is not AccessExpectation.DENY:
            msg = "only a denial names its reason"
            raise ValueError(msg)
        return self


class AccessTestEnvironment(StrEnum):
    TEST = "TEST"
    """Run on request, on a version in validation or TEST."""
    PROD = "PROD"
    """Run by a process when it loads a version (the canary of configuration)."""
    CI = "CI"
    """``make config-test``."""


class AccessTestRunStatus(StrEnum):
    RUNNING = "running"
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"


class AccessTestRunCreate(ContractModel):
    """Run both suites on a version; the compiled hash is named again, so a stale view
    runs nothing."""

    compiled_sha256: Sha256Hex


class AccessTestRun(ContractModel):
    """One run of the guardrail suite (code) and the access suite (content) on a version:
    counts and case ids only (``access_test_runs``)."""

    id: Uuid
    domain: ConfigDomainId
    version: int = Field(ge=1)
    environment: AccessTestEnvironment
    status: AccessTestRunStatus
    compiled_sha256: Sha256Hex
    suite_sha256: Sha256Hex = Field(description="SHA-256 of the access suite files.")
    process_instance: ProcessInstance | None = Field(
        default=None, description="The process of a PROD load run."
    )
    requested_by: UserId | None = Field(default=None, description="Absent for a load run.")
    guardrail_decisions: int = Field(default=0, ge=0, description="Decisions of the sweep.")
    guardrail_failures: int = Field(default=0, ge=0)
    cases_total: int = Field(default=0, ge=0)
    cases_passed: int = Field(default=0, ge=0)
    cases_failed: int = Field(default=0, ge=0)
    failed_case_ids: list[CaseId] = Field(default_factory=list, max_length=MAX_CASES)
    removed_case_ids: list[CaseId] = Field(
        default_factory=list,
        max_length=MAX_CASES,
        description="Cases of the PROD suite missing here: refused (``access_case_removed``).",
    )
    changed_case_ids: list[CaseId] = Field(
        default_factory=list,
        max_length=MAX_CASES,
        description="Cases whose expectation changed against PROD: need the owner approval.",
    )
    started_at: AwareDatetime
    finished_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        done = self.status is not AccessTestRunStatus.RUNNING
        if done != (self.finished_at is not None):
            msg = "finished_at is set exactly when the run has finished"
            raise ValueError(msg)
        if self.finished_at is not None and self.finished_at < self.started_at:
            msg = "finished_at is before started_at"
            raise ValueError(msg)
        if self.cases_passed + self.cases_failed > self.cases_total:
            msg = "passed and failed cases are at most the total"
            raise ValueError(msg)
        if len(self.failed_case_ids) > self.cases_failed:
            msg = "failed_case_ids are failed cases"
            raise ValueError(msg)
        for ids, what in (
            (self.failed_case_ids, "failed_case_ids"),
            (self.removed_case_ids, "removed_case_ids"),
            (self.changed_case_ids, "changed_case_ids"),
        ):
            _unique(ids, what)
        clean = (
            self.guardrail_failures == 0 and self.cases_failed == 0 and not self.removed_case_ids
        )
        if self.status is AccessTestRunStatus.PASSED and not clean:
            msg = "a passed run has no failure and removes no case"
            raise ValueError(msg)
        if self.status is AccessTestRunStatus.FAILED and clean:
            msg = "a failed run names what failed"
            raise ValueError(msg)
        if (self.environment is AccessTestEnvironment.PROD) != (self.process_instance is not None):
            msg = "exactly a PROD load run names its process"
            raise ValueError(msg)
        return self


class ShadowEvaluationStatus(StrEnum):
    RUNNING = "running"
    COMPLETED = "completed"
    ABORTED = "aborted"
    """The candidate left TEST, or PROD changed under it."""


class ShadowCounts(ContractModel):
    same: int = Field(default=0, ge=0)
    newly_allowed: int = Field(default=0, ge=0)
    newly_denied: int = Field(default=0, ge=0)

    @property
    def decisions(self) -> int:
        return self.same + self.newly_allowed + self.newly_denied


class ShadowBreakdown(ContractModel):
    """Counts for one role, action, ticket type and reason pair. No user, ticket or value."""

    role: Role
    action: ActionId
    ticket_type: TicketType | None = None
    prod_reason: ReasonCode
    candidate_reason: ReasonCode
    counts: ShadowCounts


class ShadowEvaluation(ContractModel):
    """The candidate decides every PROD authorization next to PROD; only counts are kept
    (``config_shadow_evaluations``)."""

    id: Uuid
    domain: ConfigDomainId
    version: int = Field(ge=1)
    prod_version: int = Field(ge=1)
    status: ShadowEvaluationStatus
    started_at: AwareDatetime
    ended_at: AwareDatetime | None = None
    counts: ShadowCounts
    breakdown: list[ShadowBreakdown] = Field(default_factory=list, max_length=2000)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.prod_version == self.version:
            msg = "a candidate is evaluated against another version"
            raise ValueError(msg)
        done = self.status is not ShadowEvaluationStatus.RUNNING
        if done != (self.ended_at is not None):
            msg = "ended_at is set exactly when the evaluation has ended"
            raise ValueError(msg)
        if self.ended_at is not None and self.ended_at < self.started_at:
            msg = "ended_at is before started_at"
            raise ValueError(msg)
        if sum(b.counts.decisions for b in self.breakdown) > self.counts.decisions:
            msg = "the breakdown counts at most the decisions"
            raise ValueError(msg)
        return self


class AccessScope(StrEnum):
    """The scope vocabulary of the rules (code, G14). Containment: ``global`` contains
    every scope; ``approval`` ⊇ ``involved`` ⊇ ``work``; ``provenance`` ⊇ ``involved``;
    ``named`` ⊇ ``raised``."""

    GLOBAL = "global"
    WORK = "work"
    INVOLVED = "involved"
    APPROVAL = "approval"
    PROVENANCE = "provenance"
    NAMED = "named"
    RAISED = "raised"
    LINKED = "linked"
    BREACH_PARENT = "breach_parent"
    """The parent incident of a ``data_breach`` the subject works, read only (ADR 0028 PD7)."""


class ImpactDirection(StrEnum):
    WIDER = "wider"
    NARROWER = "narrower"
    BOTH = "both"
    """Neither contains the other: counts as wider."""


class ImpactArea(StrEnum):
    ACTION_SCOPE = "action_scope"
    """``roles.<role>.actions``."""
    TYPE_READ = "type_read"
    """``roles.<role>.readByTicketType``."""
    RISK_CEILING = "risk_ceiling"
    APPROVAL = "approval"
    ACTIVATION = "activation"
    ATTRIBUTE = "attribute"
    PORTAL = "portal"
    SLA_TARGET = "sla_target"
    """``sla``: a clock a new work item of a type and priority gets."""
    VULNERABILITY_DAYS = "vulnerability_days"
    """``sla``: remediation days per host or severity."""
    REPORTING_REGIME = "reporting_regime"
    """``compliance``: a regime, where it applies, its criteria, calendar and sign-off."""
    REPORTING_DEADLINE = "reporting_deadline"
    """``compliance``: one deadline rule of a regime (its offsets)."""
    CONTROL = "control"
    """``compliance``: a framework, a control, its capabilities and evidence."""
    CONNECTOR_INSTANCE = "connector_instance"
    """``connectors``: where one product runs (endpoint, tenant, secret reference, enabled)."""
    STEP_PROVIDER = "step_provider"
    """``connectors``: who provides a capability's ``detect``, ``investigate`` or ``act``."""
    SUPPRESSION_GUARDRAIL = "suppression_guardrail"
    """``detection``: a limit of the SOC's suppressions (width, expiry, approvals, limits)."""
    STANDING_SUPPRESSION = "standing_suppression"
    """``detection``: one standing suppression rule (KN-013's table)."""
    PLAYBOOK_CONFIG = "playbook_config"
    """``response``: one configured value of a playbook (a limit, a gate, a tier, a value)."""
    STANDING_REPLAY = "standing_replay"
    """``detection``: the candidate's standing rules over the stored signals of the last 30
    days, per source, kind and severity (``before``/``after``: signals hidden)."""
    ACTIVE_SUPPRESSION = "active_suppression"
    """``detection``: an active suppression the candidate puts outside its guardrails (it is
    suspended at the promotion, ``guardrails_changed``); ``after`` is the reason code."""
    BREACH_CONTROLLER = "breach_controller"
    """``privacy``: a controller, its jurisdiction or its DPO team (ADR 0028 PD6)."""
    BREACH_VOCABULARY = "breach_vocabulary"
    """``privacy``: an entry of a vocabulary (data categories, subject categories, likely
    harms) and its marks (``sensitive``, ``clientIdentifying``)."""
    BREACH_RISK_METHOD = "breach_risk_method"
    """``privacy``: a cell of the risk matrix or a rating floor."""
    BREACH_NOTICE_TEMPLATE = "breach_notice_template"
    """``privacy``: a data-subject notice template or one of its sections (as hashes)."""
    BREACH_RETENTION = "breach_retention"
    """``privacy``: how long breach documentation is kept."""
    INSIDER_TRIGGER_KIND = "insider_trigger_kind"
    """``insider``: a trigger kind a case may open from (ADR 0029 IR2); enabling one is
    ``wider``."""
    INSIDER_LEGAL_ENTITY = "insider_legal_entity"
    """``insider``: a legal entity whose employees a case may be about (IRG8), its country,
    its rules and its warning (as a hash)."""
    INSIDER_TIME_LIMIT = "insider_time_limit"
    """``insider``: the review period, an extension, the case duration, the collection
    window or a retention (IR6); a longer one is ``wider``."""
    INSIDER_REVEAL = "insider_reveal"
    """``insider``: a reveal's duration or its number of named readers (IR5)."""
    INSIDER_REFERENCE = "insider_reference"
    """``insider``: the DPIA or employee notice reference, the sign-off or the notes (as
    hashes)."""
    LINT_RULE = "lint_rule"
    """``lint``: a bank rule added (``narrower``: it can only add findings), removed
    (``wider``), or changed (its severity, kinds, matcher or texts)."""
    LINT_SHADOW = "lint_shadow"
    """``lint``: the shadow report (AN-074): per content item in PROD, the number of bank
    findings of one severity with PROD's rules (``before``) and with the candidate's
    (``after``). Content ids and counts only, never a matched value."""


class ImpactDiffLine(ContractModel):
    """One line of the structural diff of the compiled tables."""

    area: ImpactArea
    path: SchemaPath
    role: Role | None = None
    action: ActionId | None = None
    ticket_type: TicketType | None = None
    before: DiffValue | None = Field(default=None, description="Absent: no grant before.")
    after: DiffValue | None = Field(default=None, description="Absent: no grant after.")
    direction: ImpactDirection

    @model_validator(mode="after")
    def _changed(self) -> Self:
        if self.before == self.after:
            msg = "a diff line changes something"
            raise ValueError(msg)
        return self


class PermissionRef(ContractModel):
    """One permission: an action with its scope (per ticket type for reads), or a
    need-to-know topic held unmasked."""

    action: ActionId | None = None
    ticket_type: TicketType | None = None
    scope: AccessScope | None = None
    need_to_know: NeedToKnowTopic | None = Field(
        default=None, description="A need-to-know topic, for example ``hr`` (``uebaHr``)."
    )

    @model_validator(mode="after")
    def _one_kind(self) -> Self:
        if (self.action is None) == (self.need_to_know is None):
            msg = "a permission is an action or a need-to-know topic"
            raise ValueError(msg)
        if (self.action is None) != (self.scope is None):
            msg = "an action, and only an action, has a scope"
            raise ValueError(msg)
        if self.need_to_know is not None and self.ticket_type is not None:
            msg = "a need-to-know topic is not per ticket type"
            raise ValueError(msg)
        return self


class ReadCountChange(ContractModel):
    """Work items readable before and after, by type and classification."""

    ticket_type: TicketType
    classification: Classification
    before: int = Field(ge=0)
    after: int = Field(ge=0)


class PersonImpact(ContractModel):
    """What changes for one person and one role set they can hold."""

    user_id: UserId
    role_set: list[Role] = Field(min_length=1, max_length=len(Role))
    gained: list[PermissionRef] = Field(default_factory=list, max_length=500)
    lost: list[PermissionRef] = Field(default_factory=list, max_length=500)
    read_changes: list[ReadCountChange] | None = Field(
        default=None, description="Absent for platform admins (no read counts, ADR 0017)."
    )

    @model_validator(mode="after")
    def _changes(self) -> Self:
        if not self.gained and not self.lost and not self.read_changes:
            msg = "a person is listed only with a change"
            raise ValueError(msg)
        _unique([r.value for r in self.role_set], "role_set")
        return self


class ImpactTotals(ContractModel):
    people_gaining: int = Field(ge=0)
    people_losing: int = Field(ge=0)
    largest_read_change: int | None = Field(
        default=None, ge=0, description="Absent for platform admins."
    )


class ShadowCoverageKind(ContractModel):
    """One content kind of a ``lint`` shadow report: how many PROD items it read, and how
    many it could not cover, with why (never silently left out)."""

    kind: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{1,31}$")]
    read: int = Field(ge=0)
    not_covered: int = Field(default=0, ge=0)
    reason: ReasonCode | None = Field(
        default=None, description="Why the items of ``notCovered`` could not be read."
    )

    @model_validator(mode="after")
    def _reason_with_gap(self) -> Self:
        if (self.not_covered > 0) != (self.reason is not None):
            msg = "a kind with uncovered items names why, and only then"
            raise ValueError(msg)
        return self


class ShadowCoverage(ContractModel):
    """What the shadow report of a ``lint`` version read (AN-074): the digest of the PROD
    content set (the kind, id and content hash of every item read) and, per content kind,
    the items read and not covered. The gate computes the digest again at promotion: a PROD
    item changed since the report makes it stale (``impact_stale``)."""

    content_digest: Sha256Hex
    kinds: list[ShadowCoverageKind] = Field(default_factory=list, max_length=20)

    @property
    def not_covered(self) -> int:
        return sum(kind.not_covered for kind in self.kinds)


class AccessImpact(ContractModel):
    """What changes for whom (``access_impacts``): the structural diff, the gainers and
    losers, and the read count changes. Stored with its SHA-256; the promoter confirms
    that hash."""

    id: Uuid
    domain: ConfigDomainId
    version: int = Field(ge=1)
    against_version: int = Field(ge=1, description="The PROD version it is compared with.")
    directory_synced_at: AwareDatetime = Field(
        description="The latest directory sync it read (roles, groups, clearance)."
    )
    computed_at: AwareDatetime
    report_sha256: Sha256Hex
    diff: list[ImpactDiffLine] = Field(default_factory=list, max_length=5000)
    people: list[PersonImpact] = Field(default_factory=list, max_length=5000)
    totals: ImpactTotals
    wider: bool
    narrower: bool
    shadow_coverage: ShadowCoverage | None = Field(
        default=None,
        description="lint (AN-074): what the shadow report read; absent for other domains.",
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.against_version == self.version:
            msg = "an impact compares two versions"
            raise ValueError(msg)
        gaining = {p.user_id for p in self.people if p.gained}
        losing = {p.user_id for p in self.people if p.lost}
        if (self.totals.people_gaining, self.totals.people_losing) != (
            len(gaining),
            len(losing),
        ):
            msg = "the totals count the people listed"
            raise ValueError(msg)
        diff_wider = any(d.direction is not ImpactDirection.NARROWER for d in self.diff)
        diff_narrower = any(d.direction is not ImpactDirection.WIDER for d in self.diff)
        if self.wider != (diff_wider or bool(gaining)):
            msg = "wider exactly when a line widens or someone gains"
            raise ValueError(msg)
        if self.narrower != (diff_narrower or bool(losing)):
            msg = "narrower exactly when a line narrows or someone loses"
            raise ValueError(msg)
        return self


class SimulationTarget(StrEnum):
    CANDIDATE = "candidate"
    """The version in TEST."""
    PROD = "prod"


class AccessSimulationRequest(ContractModel):
    """``simulateAccess``: one person under PROD and under another version. Audited
    (``access.simulated``: caller, subject and version, never the results)."""

    user_id: UserId
    roles: list[Role] | None = Field(
        default=None,
        max_length=len(Role),
        description="A role set to simulate; absent: every set the person can activate.",
    )
    version: SimulationTarget | Annotated[int, Field(ge=1)] = SimulationTarget.CANDIDATE
    ticket_id: TicketId | None = Field(
        default=None,
        description="Probe one work item; only if the caller reads it under PROD (404 "
        "otherwise), never for a platform admin.",
    )

    @model_validator(mode="after")
    def _unique_roles(self) -> Self:
        if self.roles is not None:
            if not self.roles:
                msg = "roles, when given, name at least one role"
                raise ValueError(msg)
            _unique([r.value for r in self.roles], "roles")
        return self


class ReadableCounts(ContractModel):
    """Work items readable, by classification; CID split into masked and revealed."""

    internal: int = Field(ge=0)
    confidential: int = Field(ge=0)
    cid_masked: int = Field(ge=0)
    cid_revealed: int = Field(ge=0)


class ActionGrant(ContractModel):
    action: ActionId
    scope: AccessScope


class ApprovalStepKind(StrEnum):
    ACTION_RUN = "action_run"
    REQUEST = "request"
    ROUTED = "routed"
    ACCESS_SESSION = "access_session"
    RECLASSIFY_DOWNGRADE = "reclassify_downgrade"


class ApprovalStepRef(ContractModel):
    """An approval step a person could fill, for example step 2 of ``critical`` action runs."""

    kind: ApprovalStepKind
    risk_class: RiskClass | None = None
    ticket_type: TicketType | None = None
    step: int = Field(ge=1)

    @model_validator(mode="after")
    def _subject(self) -> Self:
        if (self.kind is ApprovalStepKind.ACTION_RUN) != (self.risk_class is not None):
            msg = "exactly an action run step names its risk class"
            raise ValueError(msg)
        typed = self.kind in (ApprovalStepKind.REQUEST, ApprovalStepKind.ROUTED)
        if typed != (self.ticket_type is not None):
            msg = "exactly a request or routed step names its ticket type"
            raise ValueError(msg)
        return self


class SimulatedAccess(ContractModel):
    readable: ReadableCounts
    actions: list[ActionGrant] = Field(default_factory=list, max_length=200)
    approval_steps: list[ApprovalStepRef] = Field(default_factory=list, max_length=200)


class SimulatedType(ContractModel):
    """One ticket type: PROD and the other version side by side."""

    ticket_type: TicketType
    prod: SimulatedAccess
    other: SimulatedAccess
    differs: bool

    @model_validator(mode="after")
    def _differs(self) -> Self:
        if self.differs != (self.prod != self.other):
            msg = "differs exactly when the two sides differ"
            raise ValueError(msg)
        return self


class ProbeDecision(ContractModel):
    action: ActionId
    prod_allowed: bool
    prod_reason: ReasonCode
    other_allowed: bool
    other_reason: ReasonCode


class TicketProbe(ContractModel):
    ticket_id: TicketId
    decisions: list[ProbeDecision] = Field(min_length=1, max_length=200)


class AccessSimulation(ContractModel):
    """What one person would see and do, PROD against another version."""

    user_id: UserId
    prod_version: int = Field(ge=1)
    other_version: int = Field(ge=1)
    eligible_roles: list[Role] = Field(max_length=len(Role))
    role_sets: list[list[Role]] = Field(default_factory=list, max_length=256)
    conflicts: list[RoleConflict] = Field(default_factory=list, max_length=50)
    step_up_roles: list[Role] = Field(default_factory=list, max_length=len(Role))
    types: list[SimulatedType] = Field(default_factory=list, max_length=len(TicketType))
    ticket_probe: TicketProbe | None = None
    counts_only: bool = Field(
        default=False, description="A platform admin's view: counts only, never a probe."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.counts_only and self.ticket_probe is not None:
            msg = "a counts-only simulation never probes a work item"
            raise ValueError(msg)
        _unique([t.ticket_type.value for t in self.types], "types")
        return self


class ConfigDeploy(ContractModel):
    """Deploy a ``validated`` version to TEST. The commit is named again, so a stale view
    deploys nothing; the justification is mandatory (C7)."""

    commit_sha: CommitSha
    justification: Justification
    note: str = Field(default="", max_length=MAX_NOTE)


class ConfigOwnerApprove(ContractModel):
    """The owner approval of a wider change (C1). Binds to the version, its compiled hash
    and the impact report the approver saw (CF-T15)."""

    compiled_sha256: Sha256Hex
    impact_sha256: Sha256Hex
    note: str = Field(min_length=1, max_length=MAX_NOTE)


class ConfigPromote(ContractModel):
    """Promote the version in TEST to PROD. The promoter confirms what they reviewed."""

    commit_sha: CommitSha
    compiled_sha256: Sha256Hex
    impact_sha256: Sha256Hex
    reviewed_shadow_evaluation_ids: list[Uuid] = Field(
        default_factory=list,
        max_length=200,
        description="The shadow evaluations the promoter saw; only these count for the gate.",
    )
    justification: Justification
    restore_previous: RestorePrevious
    emergency: bool = Field(
        default=False, description="An emergency narrowing: only losses, skips the shadow wait."
    )
    note: str = Field(min_length=1, max_length=MAX_NOTE)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _unique(self.reviewed_shadow_evaluation_ids, "reviewed_shadow_evaluation_ids")
        return self


class ConfigMarkDegraded(ContractModel):
    """Mark the PROD version degraded, with a reason ("SOC L1 lost their queue")."""

    reason: str = Field(min_length=1, max_length=MAX_NOTE)


class ConfigRollback(ContractModel):
    """Roll PROD back from a degraded version to the immediately previous PROD version.
    Any platform admin, without a second person; the versions are named again."""

    from_version: int = Field(ge=1, description="The degraded version PROD runs now.")
    to_version: int = Field(ge=1, description="The previous PROD version it returns to.")
    reason: str = Field(min_length=1, max_length=MAX_NOTE)

    @model_validator(mode="after")
    def _earlier(self) -> Self:
        if self.to_version >= self.from_version:
            msg = "a rollback returns to an earlier version"
            raise ValueError(msg)
        return self


class ConfigGateCheckName(StrEnum):
    """Every check of the configuration promotion gate, in the order the page shows."""

    SCHEMA = "schema"
    GUARDRAILS = "guardrails"
    ACCESS_SUITE = "access_suite"
    SHADOW = "shadow"
    IMPACT_REVIEWED = "impact_reviewed"
    OWNER_APPROVAL = "owner_approval"
    FOUR_EYES = "four_eyes"
    NO_SELF_ESCALATION = "no_self_escalation"
    JUSTIFICATION = "justification"


class ConfigGateRefusal(StrEnum):
    """Why a check failed: a closed catalog (``vibesoar_policy.config.gate``)."""

    NOT_VALIDATED = "not_validated"
    NOT_IN_TEST = "not_in_test"
    HASH_MISMATCH = "hash_mismatch"
    GUARDRAILS_MISSING = "guardrails_missing"
    GUARDRAILS_FAILED = "guardrails_failed"
    ACCESS_SUITE_MISSING = "access_suite_missing"
    ACCESS_SUITE_FAILED = "access_suite_failed"
    ACCESS_CASE_REMOVED = "access_case_removed"
    SHADOW_INSUFFICIENT = "shadow_insufficient"
    SHADOW_NOT_REVIEWED = "shadow_not_reviewed"
    NOT_AN_EMERGENCY = "not_an_emergency"
    """An emergency was claimed for a change that does not only narrow."""
    IMPACT_MISSING = "impact_missing"
    IMPACT_STALE = "impact_stale"
    """Computed before the latest directory sync."""
    IMPACT_NOT_REVIEWED = "impact_not_reviewed"
    OWNER_APPROVAL_MISSING = "owner_approval_missing"
    OWNER_IS_AUTHOR = "owner_is_author"
    OWNER_IS_GAINER = "owner_is_gainer"
    OWN_COMMIT = "own_commit"
    OWN_CONTRIBUTION = "own_contribution"
    OWN_DEPLOYMENT = "own_deployment"
    PROMOTER_NOT_ADMIN = "promoter_not_admin"
    PROMOTER_IS_GAINER = "promoter_is_gainer"
    JUSTIFICATION_MISSING = "justification_missing"
    """The version has no valid justification from deploy-test, or the promoter gave none."""
    NO_RULE = "no_rule"


class ConfigGateCheck(ContractModel):
    name: ConfigGateCheckName
    passed: bool
    refusal: ConfigGateRefusal | None = None
    waived: bool = Field(
        default=False,
        description="Shadow: an emergency narrowing. Owner approval: nobody gains.",
    )
    shadow_evaluation_ids: list[Uuid] = Field(default_factory=list, max_length=200)
    shadow_hours: float | None = Field(default=None, ge=0)
    shadow_decisions: int | None = Field(default=None, ge=0)
    impact_sha256: Sha256Hex | None = None
    approval_id: Uuid | None = None
    case_ids_failed: list[CaseId] = Field(default_factory=list, max_length=MAX_CASES)
    case_ids_removed: list[CaseId] = Field(default_factory=list, max_length=MAX_CASES)
    case_ids_changed: list[CaseId] = Field(default_factory=list, max_length=MAX_CASES)
    justification: Justification | None = Field(
        default=None, description="The version's justification from deploy-test."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.passed == (self.refusal is not None):
            msg = "a failed check, and only a failed check, names its refusal"
            raise ValueError(msg)
        waivable = (ConfigGateCheckName.SHADOW, ConfigGateCheckName.OWNER_APPROVAL)
        if self.waived and (self.name not in waivable or not self.passed):
            msg = "only a passed shadow or owner approval check is waived"
            raise ValueError(msg)
        shadow = self.shadow_evaluation_ids or self.shadow_hours is not None
        if (shadow or self.shadow_decisions is not None) and self.name is not (
            ConfigGateCheckName.SHADOW
        ):
            msg = "shadow evidence belongs to the shadow check"
            raise ValueError(msg)
        cases = self.case_ids_failed or self.case_ids_removed or self.case_ids_changed
        if cases and self.name is not ConfigGateCheckName.ACCESS_SUITE:
            msg = "case ids belong to the access suite check"
            raise ValueError(msg)
        if self.approval_id is not None and self.name is not ConfigGateCheckName.OWNER_APPROVAL:
            msg = "the approval belongs to the owner approval check"
            raise ValueError(msg)
        if self.justification is not None and self.name is not ConfigGateCheckName.JUSTIFICATION:
            msg = "the justification belongs to the justification check"
            raise ValueError(msg)
        return self


class ConfigPromotionGate(ContractModel):
    """The promotion checklist of one version for the caller, each check with its
    evidence. ``promoteConfigVersionToProd`` answers 409 ``conflict`` with
    ``details.gate`` when ``allowed`` is false, or 403 for four-eyes reasons."""

    domain: ConfigDomainId
    version: int = Field(ge=1)
    commit_sha: CommitSha
    compiled_sha256: Sha256Hex
    allowed: bool
    checks: list[ConfigGateCheck] = Field(min_length=len(ConfigGateCheckName))
    emergency: bool = False
    shadow_min_hours: int = Field(default=DEFAULT_SHADOW_MIN_HOURS, ge=1)
    shadow_min_decisions: int = Field(default=DEFAULT_SHADOW_MIN_DECISIONS, ge=1)
    evaluated_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if [c.name for c in self.checks] != list(ConfigGateCheckName):
            msg = "every check exactly once, in order"
            raise ValueError(msg)
        if self.allowed != all(c.passed for c in self.checks):
            msg = "allowed exactly when every check passed"
            raise ValueError(msg)
        return self


class ConfigActivationKind(StrEnum):
    PROMOTE = "promote"
    ROLLBACK = "rollback"
    BASELINE = "baseline"
    UPGRADE = "upgrade"
    BREAK_GLASS = "break_glass"


class ConfigActivation(ContractModel):
    """One row of ``config_activations`` (append-only): the switch of a domain."""

    id: Uuid
    domain: ConfigDomainId
    version: int = Field(ge=1)
    from_version: int | None = Field(default=None, ge=1, description="Absent for the first.")
    kind: ConfigActivationKind
    activated_by: UserId
    activated_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.from_version == self.version:
            msg = "an activation switches to another version"
            raise ValueError(msg)
        if (self.kind is ConfigActivationKind.BASELINE) != (self.from_version is None):
            msg = "exactly the baseline activation has no previous version"
            raise ValueError(msg)
        if self.kind is ConfigActivationKind.ROLLBACK and (
            self.from_version is None or self.version > self.from_version
        ):
            msg = "a rollback returns to an earlier version"
            raise ValueError(msg)
        return self


class ConfigDocument(ContractModel):
    """One document of a version as committed. Rules only, never people (ADR 0017)."""

    path: ContentPath
    sha256: Sha256Hex
    text: str = Field(max_length=MAX_DOCUMENT_BYTES)


class ConfigVersionDetail(ContractModel):
    """``getConfigVersion``: the version, its documents, the compiled view and checks."""

    version: ConfigVersion
    documents: list[ConfigDocument] = Field(default_factory=list, max_length=100)
    compiled: dict[str, JsonValue] | None = Field(
        default=None, description="The compiled value as canonical JSON; absent until compiled."
    )
    checks: list[ConfigCheck] = Field(default_factory=list, max_length=len(ConfigCheckKind))

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.compiled is None) != (self.version.compiled_sha256 is None):
            msg = "the compiled value is shown exactly when the version compiled"
            raise ValueError(msg)
        _unique([d.path for d in self.documents], "document paths")
        _unique([c.kind.value for c in self.checks], "check kinds")
        return self


class ConfigDiffQuery(ContractModel):
    against: str = Field(
        default="prod",
        pattern=r"^(prod|[1-9][0-9]{0,8})$",
        description="``prod`` or a version number of the same domain.",
    )


class ConfigTextDiff(ContractModel):
    path: ContentPath
    unified_diff: str = Field(max_length=2 * MAX_DOCUMENT_BYTES)


class ConfigDiff(ContractModel):
    """The structural diff of the compiled tables (what is reviewed) and the text diff."""

    domain: ConfigDomainId
    version: int = Field(ge=1)
    against_version: int = Field(ge=1)
    lines: list[ImpactDiffLine] = Field(default_factory=list, max_length=5000)
    text: list[ConfigTextDiff] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def _two(self) -> Self:
        if self.version == self.against_version:
            msg = "a diff compares two versions"
            raise ValueError(msg)
        return self


class ConfigEvidence(ContractModel):
    """``getConfigEvidence``: everything internal audit needs for one version, as one
    exportable bundle (``config.evidence_read``)."""

    version: ConfigVersion
    diff: ConfigDiff | None = None
    checks: list[ConfigCheck] = Field(default_factory=list, max_length=len(ConfigCheckKind))
    access_test_runs: list[AccessTestRun] = Field(default_factory=list, max_length=200)
    impact: AccessImpact | None = None
    shadow_evaluations: list[ShadowEvaluation] = Field(default_factory=list, max_length=200)
    approvals: list[Approval] = Field(default_factory=list, max_length=20)
    gate: ConfigPromotionGate | None = Field(
        default=None, description="The gate as the promoter passed it."
    )
    activations: list[ConfigActivation] = Field(
        default_factory=list,
        max_length=200,
        description="Every activation that switched to this version or away from it: when "
        "it entered PROD, and when it left (the next promotion, a rollback, break-glass).",
    )
    loads: list[ConfigLoad] = Field(default_factory=list, max_length=200)
    justification: Justification | None = Field(
        default=None, description="The version's justification from deploy-test."
    )
    generated_at: AwareDatetime

    @model_validator(mode="after")
    def _one_version(self) -> Self:
        number = self.version.version
        if self.diff is not None and self.diff.version != number:
            msg = "the diff is of this version"
            raise ValueError(msg)
        if self.impact is not None and self.impact.version != number:
            msg = "the impact is of this version"
            raise ValueError(msg)
        if any(r.version != number for r in self.access_test_runs):
            msg = "the access test runs are of this version"
            raise ValueError(msg)
        if any(s.version != number for s in self.shadow_evaluations):
            msg = "the shadow evaluations are of this version"
            raise ValueError(msg)
        if any(number not in (a.version, a.from_version) for a in self.activations):
            msg = "the activations switch to or away from this version"
            raise ValueError(msg)
        return self


class ConfigEvidenceExportFormat(StrEnum):
    JSON = "json"
    """The bundle of ``getConfigEvidence`` as a file to keep."""
    MARKDOWN = "markdown"
    """The printable page as markdown: ids, hashes, counts and reason codes, escaped."""
    HTML = "html"
    """The printable page rendered by the platform's markdown pipeline (HTML disabled,
    then sanitized) in a page without scripts."""


class ConfigEvidenceExportQuery(ContractModel):
    format: ConfigEvidenceExportFormat = ConfigEvidenceExportFormat.MARKDOWN


class ConfigAsOfQuery(ContractModel):
    """The version in force at ``at``; with ``userId`` and ``ticketId`` also whether that
    person could act on that work item then (auditors only, CF-024)."""

    at: AwareDatetime
    user_id: UserId | None = None
    ticket_id: TicketId | None = None
    action: ActionId | None = Field(
        default=None, description="One work item action; absent: every work item action."
    )

    @model_validator(mode="after")
    def _question(self) -> Self:
        if (self.user_id is None) != (self.ticket_id is None):
            msg = "a person and a work item are asked together"
            raise ValueError(msg)
        if self.action is not None and self.user_id is None:
            msg = "an action is asked for a person and a work item"
            raise ValueError(msg)
        return self


class AsOfFactSource(StrEnum):
    """Where a directory fact at a past time comes from (``directory.roles_synced``,
    ``directory.groups_synced`` in the audit trail)."""

    RECORDED = "recorded"
    """The last record of a change at or before the time."""
    BEFORE_NEXT_RECORD = "before_next_record"
    """No record by then: the state the first later record changed."""
    DIRECTORY_CACHE = "directory_cache"
    """No change was ever recorded: the directory cache, unchanged since KNOTS knew it."""
    UNKNOWN = "unknown"
    """KNOTS knows nothing of the person: no roles (deny by default)."""


_DATED_SOURCES = frozenset({AsOfFactSource.RECORDED, AsOfFactSource.BEFORE_NEXT_RECORD})


class AsOfDirectoryFacts(ContractModel):
    """One person's directory facts as KNOTS had recorded them at a time: eligible roles,
    IdP groups and clearance. Ids, role names and levels only."""

    user_id: UserId
    eligible_roles: list[Role] = Field(default_factory=list, max_length=len(Role))
    roles_source: AsOfFactSource
    roles_recorded_at: AwareDatetime | None = Field(
        default=None, description="The audit record the roles come from."
    )
    group_ids: list[GroupId] = Field(default_factory=list, max_length=200)
    clearance: Classification = Classification.INTERNAL
    groups_source: AsOfFactSource
    groups_recorded_at: AwareDatetime | None = Field(
        default=None, description="The audit record the groups and clearance come from."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        for source, recorded in (
            (self.roles_source, self.roles_recorded_at),
            (self.groups_source, self.groups_recorded_at),
        ):
            if (source in _DATED_SOURCES) != (recorded is not None):
                msg = "a recorded fact, and only a recorded fact, names its record's time"
                raise ValueError(msg)
        if self.roles_source is AsOfFactSource.UNKNOWN and self.eligible_roles:
            msg = "an unknown person has no roles"
            raise ValueError(msg)
        _unique([r.value for r in self.eligible_roles], "eligible_roles")
        return self


class AsOfDecision(ContractModel):
    action: ActionId
    allowed: bool
    reason: ReasonCode
    role_set: list[Role] = Field(
        default_factory=list,
        max_length=len(Role),
        description="The least privileged role set that allows it; empty when denied.",
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.allowed != bool(self.role_set):
            msg = "an allowed decision, and only an allowed one, names its role set"
            raise ValueError(msg)
        return self


class AccessAsOf(ContractModel):
    """Could one person act on one work item at a time: decided under the version in
    force then, with the directory facts recorded by then. The work item's own attributes
    (type, state, team, classification) are those at ``itemFactsAt``."""

    user_id: UserId
    ticket_id: TicketId
    facts: AsOfDirectoryFacts
    decisions: list[AsOfDecision] = Field(min_length=1, max_length=200)
    item_facts_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.facts.user_id != self.user_id:
            msg = "the facts are of this person"
            raise ValueError(msg)
        _unique([d.action for d in self.decisions], "decision actions")
        return self


class ConfigAsOf(ContractModel):
    """The version of a domain in force at a time (``config_activations``)."""

    domain: ConfigDomainId
    at: AwareDatetime
    version: int | None = Field(default=None, ge=1, description="Absent before the first.")
    compiled_sha256: Sha256Hex | None = None
    activation: ConfigActivation | None = None
    access: AccessAsOf | None = Field(
        default=None, description="The answer for a person and a work item, when asked."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        unset = {self.version is None, self.activation is None, self.compiled_sha256 is None}
        if len(unset) != 1:
            msg = "version, compiled_sha256 and activation are set together"
            raise ValueError(msg)
        if self.activation is not None and (
            self.activation.version != self.version or self.activation.activated_at > self.at
        ):
            msg = "the activation in force at that time"
            raise ValueError(msg)
        if self.access is not None and self.version is None:
            msg = "access is decided under the version in force"
            raise ValueError(msg)
        return self


MIN_COMMIT_MESSAGE = 10
MAX_COMMIT_MESSAGE = 500
MAX_PROPOSAL_DOCUMENTS = 8


def _one_paragraph(value: str) -> str:
    if _JUSTIFICATION.match(value) is None:
        msg = "a commit message has no control characters (one paragraph of plain text)"
        raise ValueError(msg)
    return value


CommitMessage = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=MIN_COMMIT_MESSAGE,
        max_length=MAX_COMMIT_MESSAGE,
    ),
    AfterValidator(_one_paragraph),
    Field(
        description="The commit message of a proposal: plain text, trimmed, 10 to 500 "
        "characters, one paragraph without control characters. Never rendered as HTML, "
        "never logged."
    ),
]
"""What a proposal says it changes, as a person would write it in the commit."""


class ConfigProposalDocument(ContractModel):
    """One document of the domain as the editor's forms wrote it: the whole YAML text,
    the same YAML a person would commit. Only the domain's documents
    (``config/<domain>/<name>.yaml``), never its access suite."""

    path: ContentPath
    text: Annotated[str, StringConstraints(strip_whitespace=False)] = Field(
        min_length=1,
        max_length=MAX_DOCUMENT_BYTES,
        description="Exactly the bytes to commit (UTF-8): never trimmed, so an unchanged "
        "document is byte for byte the committed one.",
    )

    @model_validator(mode="after")
    def _a_document(self) -> Self:
        if self.path.count("/") != 2:
            msg = "a proposal changes a document of the domain, never its access suite"
            raise ValueError(msg)
        return self


class ConfigProposal(ContractModel):
    """``proposeConfigChange``: documents edited in the matrix editor, committed as the
    signed-in platform admin (committer ``knots-api``) and synced, so the version enters
    the life cycle like any commit. A proposal never deploys or promotes."""

    base_commit_sha: CommitSha = Field(
        description="The branch head the documents were edited from; another head is "
        "409 ``stale_base``."
    )
    documents: list[ConfigProposalDocument] = Field(
        min_length=1,
        max_length=MAX_PROPOSAL_DOCUMENTS,
        description="The changed documents only, each as its whole new text.",
    )
    commit_message: CommitMessage

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        paths = [d.path for d in self.documents]
        _unique(paths, "document paths")
        if len({p.split("/")[1] for p in paths}) != 1:
            msg = "a proposal changes one domain"
            raise ValueError(msg)
        if sum(len(d.text.encode()) for d in self.documents) > MAX_DOCUMENT_BYTES:
            msg = "a proposal holds at most 256 KiB of documents"
            raise ValueError(msg)
        return self


class ConfigProposalOutcome(StrEnum):
    COMMITTED = "committed"
    """Committed to the branch and synced: ``version`` is the version it became."""
    MERGE_REQUEST = "merge_request"
    """Opened as a merge request (GitLab); it becomes a version when merged and synced."""
    REFUSED = "refused"
    """The compiler or a suite refused the documents (``checks``): nothing was written."""


class ConfigProposalResult(ContractModel):
    """The answer to a proposal: the commit and the sync, or the checks that refused it,
    with schema paths and case ids only (never a value of a document)."""

    id: Uuid = Field(description="The proposal; also the commit's ``KNOTS-Proposal`` trailer.")
    domain: ConfigDomainId
    outcome: ConfigProposalOutcome
    base_commit_sha: CommitSha
    commit_sha: CommitSha | None = None
    merge_request_iid: int | None = Field(default=None, ge=1)
    checks: list[ConfigCheck] = Field(default_factory=list, max_length=len(ConfigCheckKind))
    sync: ConfigSyncResult | None = None
    version: ConfigVersionRef | None = None
    proposed_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _unique([c.kind.value for c in self.checks], "check kinds")
        passed = len(self.checks) == len(ConfigCheckKind) and all(c.passed for c in self.checks)
        written = self.outcome is not ConfigProposalOutcome.REFUSED
        if written != passed:
            msg = "a proposal is written exactly when every check passed"
            raise ValueError(msg)
        if written != (self.commit_sha is not None):
            msg = "a written proposal names its commit, a refused one none"
            raise ValueError(msg)
        merge_request = self.outcome is ConfigProposalOutcome.MERGE_REQUEST
        if merge_request != (self.merge_request_iid is not None):
            msg = "only a merge request names its iid"
            raise ValueError(msg)
        committed = self.outcome is ConfigProposalOutcome.COMMITTED
        if committed != (self.sync is not None) or committed != (self.version is not None):
            msg = "a committed proposal was synced into a version, and only it"
            raise ValueError(msg)
        if self.version is not None and self.version.commit_sha != self.commit_sha:
            msg = "the version is the proposal's commit"
            raise ValueError(msg)
        return self


class DirectoryGroupsSynced(ContractModel):
    """Payload of ``directory.groups_synced``: one validated ID token changed a person's
    IdP groups or clearance. Ids, group ids and classification levels only."""

    user_id: UserId
    group_ids: list[GroupId] = Field(max_length=200)
    groups_added: list[GroupId] = Field(default_factory=list, max_length=200)
    groups_removed: list[GroupId] = Field(default_factory=list, max_length=200)
    clearance: Classification
    clearance_before: Classification | None = None
    source: Literal["sign_in", "step_up", "refresh"]
    session_id: str = Field(min_length=1, max_length=64)
    at: AwareDatetime

    @model_validator(mode="after")
    def _changed(self) -> Self:
        if not (
            self.groups_added or self.groups_removed or self.clearance_before != self.clearance
        ):
            msg = "a groups sync records a change"
            raise ValueError(msg)
        return self
