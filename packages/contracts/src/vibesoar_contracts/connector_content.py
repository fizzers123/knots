"""Connectors and actions as versioned content (ADR 0018, CN-001).

A **connector definition** is a folder of the content repository (``connectors/<id>/``,
next to ``flows/`` and ``config/``): ``connector.yaml`` (manifest, auth scheme and slot,
named requests, mappings, actions, queries, limits), optional action scripts with their
tests, synthetic fixtures and scenarios. Every commit that changes it becomes a
**version** (``ConnectorVersion``): its commit, the SHA-256 of the folder's files and of
each script, the compiled definition as canonical JSON with its own SHA-256, a summary and
a status. The life cycle is the one of flows and configuration (ADR 0011, 0015, 0017):
sync and validate, deploy to TEST with a justification, the generated checks and the
author's scenarios in a TEST tenant, the read and plan shadow, owner approval for any
action change, four-eyes promotion, one activation row as the switch, degraded and a
bounded rollback, an emergency stop, and an evidence bundle.

The action and query **kinds** stay code (``vibesoar_connector_sdk.kinds``, K2), and so
do the guardrails CG1 to CG20. Credentials and egress are never content: a definition
names a **slot**, the instance maps it to a secret reference (CF-053), and the base URL is
instance configuration.

Reports carry ids, counts, request names, schema paths, test and expectation ids, reason
codes and field names, **never record values, rendered paths, query strings or bodies**
(NFR-07, CG16).
"""

from enum import StrEnum
from typing import Annotated, Self

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.config import (
    ImpactDirection,
    Justification,
    ProcessInstance,
    ReasonCode,
    RestorePrevious,
    SchemaPath,
)
from vibesoar_contracts.enums import (
    ActionRunStatus,
    Capability,
    ConnectorImplementation,
    RiskClass,
)
from vibesoar_contracts.flows import CommitSha
from vibesoar_contracts.ids import (
    ActionId,
    ConnectorId,
    FieldName,
    Sha256Hex,
    Slug,
    UserId,
    Uuid,
)
from vibesoar_contracts.lint_gate import LintCheckEvidence

MAX_NOTE = 2000
MAX_FAILURES = 200
MAX_TESTS = 1000
MAX_DEFINITION_BYTES = 256 * 1024
"""At most 256 KiB per ``connector.yaml`` (ADR 0018 section 5, CN-T4)."""
MAX_SCRIPT_BYTES = 64 * 1024
"""At most 64 KiB per action script."""
MAX_FOLDER_BYTES = 2 * 1024 * 1024
"""At most 2 MiB per definition folder."""
REQUIRED_SCRIPT_COVERAGE = 100.0
"""Every script's unit test runs at 100 % line coverage (K12)."""
DEFAULT_SHADOW_MIN_POLLS = 3
"""Reviewed read shadow polls before a read change is promoted (K7)."""
SHADOW_EVERY_NTH_POLL = 4
"""The read shadow runs on at most every 4th PROD poll: at most 25 % more reads (K7)."""
CODE_CONNECTORS = frozenset({"cyberark", "entra-pim", "portal"})
"""Products that stay code connectors in version 1: the tier-0 PAM and PIM products and
the JIT path (K3, CG19), and the staff portal, which is KNOTS itself."""
OPTIONAL_CONNECTORS = frozenset(
    {"databricks-lakehouse", "exabeam", "taxii-cti", "taxii-cti-publish"}
)
"""Shipped definitions outside the baseline (LY-032): a product a bank may run or not, here
its own lakehouse (ADR 0019 section 8, never required), an external UEBA product
(Exabeam, FT-021) and a TAXII 2.1 server of threat intelligence (``taxii-cti``, ADR 0030
CT1, AN-032) with its push collection's own writer (``taxii-cti-publish``, CT6, AN-034).
Such a definition is never activated at first start; it reaches PROD only through the
life cycle (authored, tested, promoted by a second admin, approved by the owner team)."""

AUDIT_VERSIONS_SYNCED = "connector.versions_synced"
AUDIT_VALIDATED = "connector.validated"
AUDIT_DEPLOYED_TO_TEST = "connector.deployed_to_test"
AUDIT_TESTS_RUN = "connector.tests_run"
AUDIT_SCENARIOS_RUN = "connector.scenarios_run"
AUDIT_SHADOW_RECORDED = "connector.shadow_recorded"
AUDIT_OWNER_APPROVED = "connector.owner_approved"
AUDIT_PROMOTED_TO_PROD = "connector.promoted_to_prod"
AUDIT_LOADED = "connector.loaded"
AUDIT_LOAD_REFUSED = "connector.load_refused"
AUDIT_DEGRADED = "connector.degraded"
AUDIT_ROLLED_BACK = "connector.rolled_back"
AUDIT_EMERGENCY_STOPPED = "connector.emergency_stopped"
AUDIT_RESUMED = "connector.resumed"
AUDIT_BASELINE_ACTIVATED = "connector.baseline_activated"
AUDIT_UPGRADE_PROPOSED = "connector.upgrade_proposed"
AUDIT_BREAK_GLASS = "connector.break_glass"
AUDIT_EVIDENCE_READ = "connector.evidence_read"
"""Audit event types of the connector pipeline (``outbox.event_type``, ADR 0018 section 8)."""

RequestName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
"""A named request of a definition, for example ``alerts`` or ``machines_by_name``."""

QueryKindId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
"""A query kind of ``vibesoar_connector_sdk.kinds``, for example ``device_timeline``."""

TestId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.:-]{0,127}$")]
"""One replay test, script test or generated check, for example ``replay:alerts`` or
``script:endpoint.isolate:test_isolates_one_machine``."""

ScenarioId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$")]
"""One author scenario (``scenarios/<id>.yaml``) or expectation, for example
``isolate-one-laptop``."""

ConnectorGuardrailId = Annotated[str, StringConstraints(pattern=r"^CG([1-9]|1[0-9]|20)$")]
"""A guardrail in code, ``CG1`` to ``CG20`` (ADR 0018 section 6)."""

ConnectorContentPath = Annotated[
    str,
    StringConstraints(
        max_length=200,
        pattern=r"^connectors/[a-z][a-z0-9_-]{1,63}/(connector\.yaml"
        r"|actions/(test_)?[a-z][a-z0-9_]{0,63}\.py"
        r"|fixtures/[a-z0-9][a-z0-9_-]{0,63}\.json"
        r"|scenarios/[a-z0-9][a-z0-9_-]{0,63}\.yaml)$",
    ),
]
"""A file of a definition in the content repository, for example
``connectors/defender-xdr/connector.yaml`` or ``connectors/defender-endpoint/actions/
endpoint_isolate.py``. No ``..``, no other folder."""

InstanceHost = Annotated[
    str,
    StringConstraints(
        max_length=253,
        pattern=r"^[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))*(:[0-9]{1,5})?$",
    ),
]
"""The host of a connector instance (and its port), for platform admins only. Never a
path, a query or a credential."""

ConnectorDiffValue = Annotated[
    str, StringConstraints(max_length=200, pattern=r"^[A-Za-z0-9_.,:/\[\]{}|@$ -]*$")
]
"""A compiled value in a structural diff: a method, a path template, a JSON pointer, an
effect, a paging strategy, a limit, a risk class or a script path. Definition content
only, never a rendered path, a query string or a record value (no ``?``, ``&``, ``=``,
quotes or ``%``)."""

_RISK_ORDER = (RiskClass.LOW, RiskClass.MEDIUM, RiskClass.HIGH, RiskClass.CRITICAL)


def risk_rank(risk: RiskClass) -> int:
    """``low`` < ``medium`` < ``high`` < ``critical``."""
    return _RISK_ORDER.index(risk)


def _unique(values: list[str], what: str) -> None:
    if len(set(values)) != len(values):
        msg = f"{what} must be unique"
        raise ValueError(msg)


def _together(a: object, b: object, what: str) -> None:
    if (a is None) != (b is None):
        msg = f"{what} are set together"
        raise ValueError(msg)


def _finished(running: bool, started_at: AwareDatetime, ended_at: AwareDatetime | None) -> None:
    if running == (ended_at is not None):
        msg = "the end time is set exactly when the run has finished"
        raise ValueError(msg)
    if ended_at is not None and ended_at < started_at:
        msg = "a run ends after it started"
        raise ValueError(msg)


class ConnectorVersionStatus(StrEnum):
    DRAFT = "draft"
    """Registered from a commit; validation has not finished."""
    INVALID = "invalid"
    """Schema, compile, kinds, guardrail suite or replay tests failed (see its checks), or a
    purity proof broke (CG7)."""
    VALIDATED = "validated"
    """Compiled, within the kinds, the guardrail suite and the replay tests passed."""
    IN_TEST = "in_test"
    """Deployed to TEST with a justification: scenarios, generated checks and shadow."""
    IN_PROD = "in_prod"
    """The version every process loads."""
    DEGRADED = "degraded"
    """Still the PROD version, but a process refused it, a canary failed, or a platform admin
    or SOC lead marked it with a reason. Any platform admin may roll back."""
    RETIRED = "retired"


CONNECTOR_STATUS_TRANSITIONS: dict[ConnectorVersionStatus, frozenset[ConnectorVersionStatus]] = {
    ConnectorVersionStatus.DRAFT: frozenset(
        {ConnectorVersionStatus.VALIDATED, ConnectorVersionStatus.INVALID}
    ),
    ConnectorVersionStatus.INVALID: frozenset(),
    ConnectorVersionStatus.VALIDATED: frozenset(
        {
            ConnectorVersionStatus.IN_TEST,
            ConnectorVersionStatus.INVALID,
            ConnectorVersionStatus.RETIRED,
        }
    ),
    ConnectorVersionStatus.IN_TEST: frozenset(
        {
            ConnectorVersionStatus.IN_PROD,
            ConnectorVersionStatus.VALIDATED,
            ConnectorVersionStatus.INVALID,
            ConnectorVersionStatus.RETIRED,
        }
    ),
    ConnectorVersionStatus.IN_PROD: frozenset(
        {ConnectorVersionStatus.DEGRADED, ConnectorVersionStatus.RETIRED}
    ),
    ConnectorVersionStatus.DEGRADED: frozenset({ConnectorVersionStatus.RETIRED}),
    ConnectorVersionStatus.RETIRED: frozenset({ConnectorVersionStatus.IN_PROD}),
}
"""The status state machine (as ``CONFIG_STATUS_TRANSITIONS``); migration 0020 enforces the
same table in a trigger. A retired version returns to PROD only by a rollback or
break-glass, and only if it was in PROD before. ``invalid`` is final: a fix is a commit."""

CONNECTOR_IN_PROD_STATUSES = frozenset(
    {ConnectorVersionStatus.IN_PROD, ConnectorVersionStatus.DEGRADED}
)
"""The statuses of the version PROD runs: at most one per connector."""
CONNECTOR_COMPILED_STATUSES = frozenset(
    {
        ConnectorVersionStatus.VALIDATED,
        ConnectorVersionStatus.IN_TEST,
        ConnectorVersionStatus.IN_PROD,
        ConnectorVersionStatus.DEGRADED,
        ConnectorVersionStatus.RETIRED,
    }
)
"""The statuses that need a compiled definition and its hash."""


class ConnectorVersionOrigin(StrEnum):
    COMMIT = "commit"
    """A commit of a platform admin to ``connectors/<id>/``."""
    BASELINE = "baseline"
    """The shipped baseline, activated as version 1 on first start (ADR 0018 section 9,
    step 5): its wire log equals the code before, no four-eyes,
    ``connector.baseline_activated``."""
    UPGRADE = "upgrade"
    """A proposed version of a KNOTS release that changes a kind
    (``connector.upgrade_proposed``), through the normal four-eyes."""


class ScriptHash(ContractModel):
    """The SHA-256 of one action script and of its test, bound into approvals."""

    action_id: ActionId
    path: ConnectorContentPath
    sha256: Sha256Hex
    test_sha256: Sha256Hex

    @model_validator(mode="after")
    def _a_script(self) -> Self:
        if "/actions/" not in self.path or "/actions/test_" in self.path:
            msg = "a script hash names the script, not its test"
            raise ValueError(msg)
        return self


class ConnectorVersion(ContractModel):
    """One version of a definition (ADR 0018 section 8, ``connector_versions``)."""

    id: Uuid
    connector_id: ConnectorId
    version: int = Field(ge=1, description="Sequence per connector.")
    origin: ConnectorVersionOrigin = ConnectorVersionOrigin.COMMIT
    commit_sha: CommitSha | None = Field(
        default=None, description="Absent only for the shipped baseline."
    )
    content_sha256: Sha256Hex = Field(description="SHA-256 of the definition folder's files.")
    compiled_sha256: Sha256Hex | None = Field(
        default=None, description="SHA-256 of the compiled definition; absent until it compiled."
    )
    script_hashes: list[ScriptHash] = Field(default_factory=list, max_length=100)
    schema_version: int | None = Field(default=None, ge=1)
    reads_changed: bool | None = Field(
        default=None, description="A request, mapping or limit of a read changed against PROD."
    )
    actions_changed: bool | None = Field(
        default=None,
        description="An action implementation, an effect, a risk class, a blast radius or a "
        "script changed against PROD.",
    )
    owner_approval_required: bool | None = Field(
        default=None, description="The owner team approves the version (K5)."
    )
    status: ConnectorVersionStatus
    author_id: UserId = Field(description="The commit's author; never promotes it.")
    contributor_ids: list[UserId] = Field(
        default_factory=list,
        max_length=50,
        description="Authors of every commit to the folder since the PROD version.",
    )
    committed_at: AwareDatetime
    synced_at: AwareDatetime
    deployed_by: UserId | None = Field(default=None, description="Who deployed it to TEST.")
    deployed_at: AwareDatetime | None = None
    justification: Justification | None = Field(
        default=None, description="Why it was deployed, given at deploy-test (K15)."
    )
    promoted_by: UserId | None = None
    promoted_at: AwareDatetime | None = None
    restored_by: UserId | None = Field(
        default=None, description="The platform admin who last rolled PROD back to it."
    )
    restored_at: AwareDatetime | None = None
    degraded_at: AwareDatetime | None = None
    restore_previous: RestorePrevious | None = Field(
        default=None, description="Recorded at promotion: may the replaced version return?"
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _together(self.deployed_by, self.deployed_at, "deployed_by and deployed_at")
        _together(self.promoted_by, self.promoted_at, "promoted_by and promoted_at")
        _together(self.restored_by, self.restored_at, "restored_by and restored_at")
        _unique(self.contributor_ids, "contributor_ids")
        _unique([s.action_id for s in self.script_hashes], "script_hashes actions")
        if (self.origin is ConnectorVersionOrigin.BASELINE) == (self.commit_sha is not None):
            msg = "every version but the shipped baseline names its commit"
            raise ValueError(msg)
        compiled = self.compiled_sha256 is not None
        if compiled != (self.schema_version is not None):
            msg = "compiled_sha256 and schema_version are set together"
            raise ValueError(msg)
        if self.status in CONNECTOR_COMPILED_STATUSES and not compiled:
            msg = f"a {self.status.value} version has a compiled definition"
            raise ValueError(msg)
        if self.status is ConnectorVersionStatus.DRAFT and (compiled or self.script_hashes):
            msg = "a draft has not compiled yet"
            raise ValueError(msg)
        self._changes(compiled)
        self._four_eyes()
        self._life_cycle()
        return self

    def _changes(self, compiled: bool) -> None:
        flags = (self.reads_changed, self.actions_changed, self.owner_approval_required)
        if len({f is None for f in flags}) != 1:
            msg = "reads_changed, actions_changed and owner_approval_required are set together"
            raise ValueError(msg)
        if self.reads_changed is not None and not compiled:
            msg = "what changed is known once the version compiled"
            raise ValueError(msg)
        if self.actions_changed and not self.owner_approval_required:
            msg = "an action change needs the owner approval"
            raise ValueError(msg)
        if self.origin is ConnectorVersionOrigin.BASELINE and (
            self.reads_changed or self.actions_changed or self.owner_approval_required
        ):
            msg = "the baseline changes nothing against the code before"
            raise ValueError(msg)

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
        baseline = self.origin is ConnectorVersionOrigin.BASELINE
        before_test = self.status in (
            ConnectorVersionStatus.DRAFT,
            ConnectorVersionStatus.VALIDATED,
            ConnectorVersionStatus.INVALID,
        )
        deployed = (
            self.status in CONNECTOR_IN_PROD_STATUSES
            or self.status is ConnectorVersionStatus.IN_TEST
        )
        if deployed and not baseline and (self.deployed_by is None or self.justification is None):
            msg = "a version in TEST or PROD was deployed with a justification"
            raise ValueError(msg)
        if self.status in CONNECTOR_IN_PROD_STATUSES and not baseline and self.promoted_by is None:
            msg = "a version in PROD names who promoted it"
            raise ValueError(msg)
        if baseline and (self.promoted_by is not None or self.deployed_by is not None):
            msg = "the baseline is activated by KNOTS, never deployed or promoted"
            raise ValueError(msg)
        if (before_test or self.status is ConnectorVersionStatus.IN_TEST) and (
            self.promoted_by is not None or self.restore_previous is not None
        ):
            msg = "only a version that reached PROD has been promoted"
            raise ValueError(msg)
        if (
            self.status in (ConnectorVersionStatus.DRAFT, ConnectorVersionStatus.INVALID)
            and self.deployed_by is not None
        ):
            msg = "a draft or invalid version was never deployed"
            raise ValueError(msg)
        if self.restore_previous is not None and self.promoted_by is None:
            msg = "restore_previous is recorded at promotion"
            raise ValueError(msg)
        if self.restored_by is not None and self.status not in (
            *CONNECTOR_IN_PROD_STATUSES,
            ConnectorVersionStatus.RETIRED,
        ):
            msg = "only a version that was in PROD is restored"
            raise ValueError(msg)
        if self.status is ConnectorVersionStatus.DEGRADED and self.degraded_at is None:
            msg = "a degraded version names when it was degraded"
            raise ValueError(msg)
        if self.degraded_at is not None and self.status not in (
            ConnectorVersionStatus.DEGRADED,
            ConnectorVersionStatus.RETIRED,
        ):
            msg = "only a degraded version, or one retired after it, has degraded_at"
            raise ValueError(msg)


class ConnectorVersionRef(ContractModel):
    connector_id: ConnectorId
    version: int = Field(ge=1)
    commit_sha: CommitSha | None = None
    status: ConnectorVersionStatus


class RequestEffect(StrEnum):
    """What a named request does to the product (CG7)."""

    READ = "read"
    """A ``GET``, or another method only with the purity proof of this version."""
    WRITE = "write"


class ConnectorRole(StrEnum):
    """What a definition serves: the signal intake, actions and queries, or both."""

    SOURCE = "source"
    CONNECTOR = "connector"
    BOTH = "both"


class ConnectorActionImplementation(ContractModel):
    """One action of a version and how it is implemented."""

    action_id: ActionId
    implementation: ConnectorImplementation
    request_names: list[RequestName] = Field(
        min_length=1,
        max_length=20,
        description="The request it sends, or every request a script ``uses``.",
    )

    @model_validator(mode="after")
    def _one_request(self) -> Self:
        _unique(self.request_names, "request_names")
        if self.implementation is ConnectorImplementation.DECLARATIVE and (
            len(self.request_names) != 1
        ):
            msg = "a declarative action sends exactly one named request"
            raise ValueError(msg)
        return self


class ConnectorVersionSummary(ContractModel):
    """What a version declares, from its compiled definition: requests by effect, actions
    and their implementation, the kinds used. Names and counts only."""

    reads: int = Field(ge=0, description="Named requests with ``effect: read``.")
    writes: int = Field(ge=0, description="Named requests with ``effect: write``.")
    non_get_reads: list[RequestName] = Field(
        default_factory=list,
        max_length=100,
        description="Reads that are not a ``GET``: each needs the purity proof (CG7).",
    )
    native_dry_runs: list[ActionId] = Field(
        default_factory=list,
        max_length=100,
        description="Actions with a ``native`` dry run: each needs the purity proof (K6).",
    )
    actions: list[ConnectorActionImplementation] = Field(default_factory=list, max_length=100)
    query_kinds: list[QueryKindId] = Field(default_factory=list, max_length=100)
    role: ConnectorRole

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _unique([a.action_id for a in self.actions], "actions")
        _unique(self.query_kinds, "query_kinds")
        _unique(self.non_get_reads, "non_get_reads")
        _unique(self.native_dry_runs, "native_dry_runs")
        if len(self.non_get_reads) > self.reads:
            msg = "non_get_reads are reads"
            raise ValueError(msg)
        if not {*self.native_dry_runs} <= {a.action_id for a in self.actions}:
            msg = "a native dry run belongs to an action of the version"
            raise ValueError(msg)
        if self.role is ConnectorRole.SOURCE and (self.actions or self.query_kinds):
            msg = "a source-only definition has no actions or queries"
            raise ValueError(msg)
        return self


class ConnectorProcessKind(StrEnum):
    API = "api"
    """Definitions only, never scripts (K4)."""
    WORKER = "worker"


class ConnectorLoadStatus(StrEnum):
    LOADED = "loaded"
    REFUSED = "refused"


class ConnectorLoadRefusal(StrEnum):
    """Why a process refused to load a version (CG18): it keeps the old one and the version
    becomes ``degraded`` (``connector.load_refused``)."""

    HASH_MISMATCH = "hash_mismatch"
    UNREADABLE = "unreadable"
    KINDS_FAILED = "kinds_failed"
    """A kind of the release no longer accepts the definition."""
    GUARDRAILS_FAILED = "guardrails_failed"
    REPLAY_FAILED = "replay_failed"


class ConnectorLoad(ContractModel):
    """What one API or worker process has loaded (``connector_loads``, ``/readyz``,
    ``knots_connector_version_info``)."""

    process_instance: ProcessInstance
    process_kind: ConnectorProcessKind
    connector_id: ConnectorId
    version: int = Field(ge=1)
    status: ConnectorLoadStatus
    refusal: ConnectorLoadRefusal | None = None
    loaded_at: AwareDatetime
    last_seen_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.status is ConnectorLoadStatus.REFUSED) != (self.refusal is not None):
            msg = "a refused load, and only a refused load, names its refusal"
            raise ValueError(msg)
        if self.last_seen_at < self.loaded_at:
            msg = "last_seen_at is before loaded_at"
            raise ValueError(msg)
        return self


class ConnectorStopState(ContractModel):
    """An instance stopped at once (K18): every call to it stops, its sections show
    ``unavailable``, and a banner shows on the sources dashboard and in the topology."""

    stopped_by: UserId
    stopped_at: AwareDatetime
    activation_id: Uuid = Field(description="The ``stop`` row of ``connector_activations``.")


class ConnectorDefinitionSummary(ContractModel):
    """``listConnectorDefinitions``: one definition with its PROD and TEST versions, its
    instance host (platform admins only) and what every process has loaded."""

    connector_id: ConnectorId
    product: str = Field(min_length=1, max_length=100)
    capabilities: list[Capability] = Field(min_length=1, max_length=len(Capability))
    role: ConnectorRole
    prod: ConnectorVersionRef | None = None
    test: ConnectorVersionRef | None = None
    rollback_version: int | None = Field(
        default=None,
        ge=1,
        description="Where a rollback would return: the previous PROD version, while the "
        "PROD version is degraded and the rollback conditions hold.",
    )
    instance_host: InstanceHost | None = Field(
        default=None, description="The instance's host, for platform admins only."
    )
    loads: list[ConnectorLoad] = Field(default_factory=list, max_length=200)
    processes: int = Field(ge=0, description="Processes seen in the last poll interval.")
    loaded_by: int = Field(ge=0, description="Of these, the ones that loaded PROD.")
    stopped: ConnectorStopState | None = None
    upgrade_pending: bool = Field(
        default=False, description="A release's proposed version waits for promotion."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _unique([c.value for c in self.capabilities], "capabilities")
        if self.loaded_by > self.processes:
            msg = "loaded_by is at most processes"
            raise ValueError(msg)
        refs = (self.prod, self.test)
        if any(r is not None and r.connector_id != self.connector_id for r in refs):
            msg = "the versions are of this connector"
            raise ValueError(msg)
        if self.prod is not None and self.prod.status not in CONNECTOR_IN_PROD_STATUSES:
            msg = "prod names the version PROD runs"
            raise ValueError(msg)
        if self.test is not None and self.test.status is not ConnectorVersionStatus.IN_TEST:
            msg = "test names the version in TEST"
            raise ValueError(msg)
        if self.rollback_version is not None and (
            self.prod is None or self.prod.status is not ConnectorVersionStatus.DEGRADED
        ):
            msg = "a rollback is offered only from a degraded PROD version"
            raise ValueError(msg)
        if any(load.connector_id != self.connector_id for load in self.loads):
            msg = "the loads are of this connector"
            raise ValueError(msg)
        return self


class ConnectorVersionQuery(ContractModel):
    status: ConnectorVersionStatus | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class ConnectorSyncResult(ContractModel):
    """New commits of ``connectors/*/`` registered as versions; validation is queued."""

    synced_at: AwareDatetime
    head_commit_sha: CommitSha
    registered: list[ConnectorVersionRef] = Field(default_factory=list, max_length=500)


class ConnectorCheckKind(StrEnum):
    """What validation runs on a version at sync, in order (``connector_checks``)."""

    SCHEMA = "schema"
    """Strict schema, safe loader (no anchors, aliases, tags or duplicate keys), sizes,
    unknown keys refused."""
    COMPILE = "compile"
    """The documents compile into a ``CompiledDefinition`` with its canonical hash."""
    KINDS = "kinds"
    """Every action and query implements a known kind within its floor and ceilings, and
    no ``tier0`` kind is implemented (CG10, CG19)."""
    GUARDRAILS = "guardrails"
    """The guardrail suite (code) on exactly this compiled hash."""
    REPLAY = "replay"
    """Every request rendered and answered from ``fixtures/``, every mapping applied, every
    script's unit test at 100 % line coverage."""


class ConnectorFailure(ContractModel):
    """One failure: a schema path or a test id, a reason code, and the guardrail."""

    path: SchemaPath | None = None
    test_id: TestId | None = None
    reason: ReasonCode
    guardrail: ConnectorGuardrailId | None = None

    @model_validator(mode="after")
    def _one_place(self) -> Self:
        if (self.path is None) == (self.test_id is None):
            msg = "a failure names exactly one of path and test_id"
            raise ValueError(msg)
        return self


class ConnectorCheck(ContractModel):
    """One validation step of a version, with its failures (paths and test ids only)."""

    kind: ConnectorCheckKind
    passed: bool
    compiled_sha256: Sha256Hex | None = Field(
        default=None, description="The compiled definition it ran on (absent for schema)."
    )
    failures: list[ConnectorFailure] = Field(default_factory=list, max_length=MAX_FAILURES)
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
        after_compile = (
            ConnectorCheckKind.KINDS,
            ConnectorCheckKind.GUARDRAILS,
            ConnectorCheckKind.REPLAY,
        )
        if self.kind in after_compile and self.compiled_sha256 is None:
            msg = "a check after the compile names the compiled definition it ran on"
            raise ValueError(msg)
        return self


class ConnectorTestEnvironment(StrEnum):
    TEST = "TEST"
    """Run on request or at sync, on a version in validation or TEST."""
    PROD = "PROD"
    """Run by a process when it loads a version, in that process (section 5, step 8)."""
    CI = "CI"
    """``make connectors-test``."""


class ConnectorRunStatus(StrEnum):
    RUNNING = "running"
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"


class ConnectorTestRunCreate(ContractModel):
    """Run the guardrail suite, the replay tests and the script tests on a version; the
    compiled hash is named again, so a stale view runs nothing."""

    compiled_sha256: Sha256Hex


class ConnectorTestRun(ContractModel):
    """One run of the guardrail suite, the replay tests and the script unit tests on a
    version: counts and test ids only (``connector_test_runs``)."""

    id: Uuid
    connector_id: ConnectorId
    version: int = Field(ge=1)
    environment: ConnectorTestEnvironment
    status: ConnectorRunStatus
    compiled_sha256: Sha256Hex
    process_instance: ProcessInstance | None = Field(
        default=None, description="The process of a PROD load run."
    )
    requested_by: UserId | None = Field(default=None, description="Absent for a load run.")
    guardrail_failures: int = Field(default=0, ge=0)
    tests_total: int = Field(default=0, ge=0, description="Replay and script tests.")
    tests_passed: int = Field(default=0, ge=0)
    tests_failed: int = Field(default=0, ge=0)
    failed_test_ids: list[TestId] = Field(default_factory=list, max_length=MAX_TESTS)
    script_coverage_percent: float | None = Field(
        default=None,
        ge=0,
        le=100,
        description="The lowest line coverage of the version's scripts; absent without one.",
    )
    started_at: AwareDatetime
    finished_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _finished(self.status is ConnectorRunStatus.RUNNING, self.started_at, self.finished_at)
        if self.tests_passed + self.tests_failed > self.tests_total:
            msg = "passed and failed tests are at most the total"
            raise ValueError(msg)
        if len(self.failed_test_ids) > self.tests_failed:
            msg = "failed_test_ids are failed tests"
            raise ValueError(msg)
        _unique(self.failed_test_ids, "failed_test_ids")
        coverage_short = (
            self.script_coverage_percent is not None
            and self.script_coverage_percent < REQUIRED_SCRIPT_COVERAGE
        )
        clean = self.guardrail_failures == 0 and self.tests_failed == 0 and not coverage_short
        if self.status is ConnectorRunStatus.PASSED and not clean:
            msg = "a passed run has no failure and full script coverage"
            raise ValueError(msg)
        if self.status is ConnectorRunStatus.FAILED and clean:
            msg = "a failed run names what failed"
            raise ValueError(msg)
        if (self.environment is ConnectorTestEnvironment.PROD) != (
            self.process_instance is not None
        ):
            msg = "exactly a PROD load run names its process"
            raise ValueError(msg)
        return self


class ConnectorScenarioCheck(StrEnum):
    """What one scenario run checks (ADR 0018 section 5, step 4). The first four are
    generated from the kinds for every version; ``author_scenario`` is a file of
    ``scenarios/``."""

    READ_PURITY = "read_purity"
    """A read or a native dry run leaves the tenant's digest unchanged."""
    TARGET_CONFINEMENT = "target_confinement"
    """An action changes only objects among its targets."""
    IDEMPOTENCY = "idempotency"
    """The same idempotency key twice acts once."""
    ERROR_MAPPING = "error_mapping"
    """4xx, 429, 5xx, a timeout and a malformed body map to the right error family."""
    AUTHOR_SCENARIO = "author_scenario"


class ConnectorScenarioFailureReason(StrEnum):
    MISSING = "missing"
    UNEXPECTED = "unexpected"
    MISMATCH = "mismatch"
    TIMEOUT = "timeout"
    STATE_CHANGED = "state_changed"
    """A read or a native dry run changed the tenant (purity)."""
    OUTSIDE_TARGETS = "outside_targets"
    """An action changed an object that is not one of its targets."""
    ACTED_TWICE = "acted_twice"
    WRONG_ERROR_FAMILY = "wrong_error_family"


class ConnectorScenarioFailure(ContractModel):
    """Where a scenario run failed: the expectation, a reason, field names only."""

    expectation_id: ScenarioId
    reason: ConnectorScenarioFailureReason
    request_name: RequestName | None = None
    fields: list[FieldName] = Field(default_factory=list, max_length=20)


class ConnectorScenarioRunCreate(ContractModel):
    """Run the generated checks and the author's scenarios of a version in TEST in a fresh
    TEST tenant of the mock world; the commit is named again."""

    commit_sha: CommitSha


class ConnectorScenarioRun(ContractModel):
    """One check or scenario in a TEST tenant (``connector_scenario_runs``): ids, request
    names, expectation ids and field names only. A later failure overrides an earlier
    pass (ADR 0015)."""

    id: Uuid
    connector_id: ConnectorId
    version: int = Field(ge=1)
    commit_sha: CommitSha
    check: ConnectorScenarioCheck
    scenario_id: ScenarioId | None = Field(
        default=None, description="The author scenario; absent for a generated check."
    )
    scenario_sha256: Sha256Hex | None = None
    request_names: list[RequestName] = Field(
        default_factory=list,
        max_length=50,
        description="The requests a generated check covered, for example the non-GET reads.",
    )
    action_ids: list[ActionId] = Field(default_factory=list, max_length=50)
    status: ConnectorRunStatus
    failures: list[ConnectorScenarioFailure] = Field(default_factory=list, max_length=50)
    requested_by: UserId
    started_at: AwareDatetime
    finished_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _finished(self.status is ConnectorRunStatus.RUNNING, self.started_at, self.finished_at)
        author = self.check is ConnectorScenarioCheck.AUTHOR_SCENARIO
        if author != (self.scenario_id is not None):
            msg = "exactly an author scenario run names its scenario"
            raise ValueError(msg)
        _together(self.scenario_id, self.scenario_sha256, "scenario_id and scenario_sha256")
        _unique(self.request_names, "request_names")
        _unique(self.action_ids, "action_ids")
        if self.status is ConnectorRunStatus.PASSED and self.failures:
            msg = "a passed run has no failure"
            raise ValueError(msg)
        if self.status is ConnectorRunStatus.FAILED and not self.failures:
            msg = "a failed run names its first failure"
            raise ValueError(msg)
        return self


class ConnectorShadowKind(StrEnum):
    READ = "read"
    """Candidate reads next to PROD's on at most every 4th poll, compared by id, dropped."""
    PLAN = "plan"
    """The candidate's requests of a PROD action run rendered, never sent."""


class ConnectorShadowStatus(StrEnum):
    RUNNING = "running"
    COMPLETED = "completed"
    ABORTED = "aborted"
    """The candidate left TEST, or PROD changed under it."""


class ReadShadowCounts(ContractModel):
    """Items of the candidate against PROD's, by id. Never values (K7)."""

    polls: int = Field(default=0, ge=0)
    same: int = Field(default=0, ge=0)
    changed: int = Field(default=0, ge=0)
    new: int = Field(default=0, ge=0)
    missing: int = Field(default=0, ge=0)
    errors: int = Field(default=0, ge=0, description="Candidate polls that failed.")
    changed_fields: list[FieldName] = Field(
        default_factory=list, max_length=100, description="Names of fields that differ."
    )

    @model_validator(mode="after")
    def _fields(self) -> Self:
        _unique(self.changed_fields, "changed_fields")
        if self.changed_fields and not self.changed:
            msg = "changed field names come with changed items"
            raise ValueError(msg)
        return self


class PlanPart(StrEnum):
    """Which part of a rendered request differs between candidate and PROD."""

    METHOD = "method"
    PATH_TEMPLATE = "path_template"
    BODY_FIELDS = "body_fields"
    IDEMPOTENCY = "idempotency"
    REQUEST = "request"
    """The candidate renders another named request, or none."""


class PlanDifference(ContractModel):
    request_name: RequestName
    part: PlanPart
    count: int = Field(ge=1)


class PlanShadowCounts(ContractModel):
    """The plan shadow of the PROD action runs during TEST: counts by request name and
    differing part, and render errors."""

    runs: int = Field(default=0, ge=0)
    same: int = Field(default=0, ge=0)
    differing: list[PlanDifference] = Field(default_factory=list, max_length=200)
    render_errors: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _counts(self) -> Self:
        _unique([f"{d.request_name}:{d.part.value}" for d in self.differing], "differences")
        if self.same + self.render_errors > self.runs:
            msg = "same and render errors are at most the runs"
            raise ValueError(msg)
        return self


class ConnectorShadowRun(ContractModel):
    """One shadow of a version in TEST against PROD (``connector_shadow_runs``): counts,
    request names and field names only."""

    id: Uuid
    connector_id: ConnectorId
    version: int = Field(ge=1)
    prod_version: int = Field(ge=1)
    kind: ConnectorShadowKind
    status: ConnectorShadowStatus
    read: ReadShadowCounts | None = None
    plan: PlanShadowCounts | None = None
    started_at: AwareDatetime
    ended_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.prod_version == self.version:
            msg = "a candidate is shadowed against another version"
            raise ValueError(msg)
        _finished(self.status is ConnectorShadowStatus.RUNNING, self.started_at, self.ended_at)
        if (self.kind is ConnectorShadowKind.READ) != (self.read is not None):
            msg = "exactly a read shadow has read counts"
            raise ValueError(msg)
        if (self.kind is ConnectorShadowKind.PLAN) != (self.plan is not None):
            msg = "exactly a plan shadow has plan counts"
            raise ValueError(msg)
        return self


class ConnectorDiffArea(StrEnum):
    MANIFEST = "manifest"
    AUTH = "auth"
    HEADER = "header"
    REQUEST = "request"
    """Method, path template, effect, paging or response of a named request."""
    MAPPING = "mapping"
    """One mapped field of a record."""
    ACTION = "action"
    """Implementation, risk class, blast radius, dry-run mode or script hash."""
    QUERY = "query"
    LIMIT = "limit"


class ConnectorDiffLine(ContractModel):
    """One line of the structural diff of two compiled definitions (CN-011)."""

    area: ConnectorDiffArea
    path: SchemaPath
    request_name: RequestName | None = None
    action_id: ActionId | None = None
    field: FieldName | None = None
    before: ConnectorDiffValue | None = Field(default=None, description="Absent: added.")
    after: ConnectorDiffValue | None = Field(default=None, description="Absent: removed.")
    direction: ImpactDirection
    owner_approval: bool = Field(
        default=False, description="This line alone needs the owner approval (K5)."
    )

    @model_validator(mode="after")
    def _changed(self) -> Self:
        if self.before == self.after:
            msg = "a diff line changes something"
            raise ValueError(msg)
        if self.area is ConnectorDiffArea.ACTION and self.action_id is None:
            msg = "an action line names its action"
            raise ValueError(msg)
        if self.area is ConnectorDiffArea.ACTION and not self.owner_approval:
            msg = "every action change needs the owner approval"
            raise ValueError(msg)
        return self


class ConnectorDiffQuery(ContractModel):
    against: str = Field(
        default="prod",
        pattern=r"^(prod|[1-9][0-9]{0,8})$",
        description="``prod`` or a version number of the same connector.",
    )


class ConnectorTextDiff(ContractModel):
    path: ConnectorContentPath
    unified_diff: str = Field(max_length=2 * MAX_DEFINITION_BYTES)


class ConnectorDiff(ContractModel):
    """The structural diff of the compiled definitions (what is reviewed) and the text
    diff. ``reads_changed``, ``actions_changed`` and ``owner_approval_required`` are the
    input of ``vibesoar_policy.connectors``."""

    connector_id: ConnectorId
    version: int = Field(ge=1)
    against_version: int = Field(ge=1)
    lines: list[ConnectorDiffLine] = Field(default_factory=list, max_length=5000)
    text: list[ConnectorTextDiff] = Field(default_factory=list, max_length=200)
    reads_changed: bool
    actions_changed: bool
    owner_approval_required: bool

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.version == self.against_version:
            msg = "a diff compares two versions"
            raise ValueError(msg)
        if self.owner_approval_required != any(line.owner_approval for line in self.lines):
            msg = "owner approval is required exactly when a line needs it"
            raise ValueError(msg)
        actions = any(line.area is ConnectorDiffArea.ACTION for line in self.lines)
        if self.actions_changed != actions:
            msg = "actions_changed exactly when an action line is listed"
            raise ValueError(msg)
        if self.actions_changed and not self.owner_approval_required:
            msg = "an action change needs the owner approval"
            raise ValueError(msg)
        return self


class ConnectorGateCheckName(StrEnum):
    """Every check of the connector promotion gate, in the order the page shows them
    (ADR 0018 section 8)."""

    SCHEMA = "schema"
    KINDS = "kinds"
    GUARDRAILS = "guardrails"
    REPLAY = "replay"
    READ_PURITY = "read_purity"
    SCENARIOS = "scenarios"
    SHADOW = "shadow"
    DEPENDENCIES = "dependencies"
    OWNER_APPROVAL = "owner_approval"
    LINT = "lint"
    """No blocking lint finding of the action scripts without a waiver (AN-071)."""
    FOUR_EYES = "four_eyes"
    JUSTIFICATION = "justification"


class ConnectorGateRefusal(StrEnum):
    """Why a check failed: a closed catalog (``vibesoar_policy.connectors``)."""

    NOT_VALIDATED = "not_validated"
    NOT_IN_TEST = "not_in_test"
    HASH_MISMATCH = "hash_mismatch"
    """The promoter confirmed other hashes than the version has."""
    NOT_PROMOTABLE = "not_promotable"
    """A product the mock world does not model has no TEST stage (K13), or a code-only
    connector (K3)."""
    KINDS_MISSING = "kinds_missing"
    KINDS_FAILED = "kinds_failed"
    GUARDRAILS_MISSING = "guardrails_missing"
    GUARDRAILS_FAILED = "guardrails_failed"
    REPLAY_MISSING = "replay_missing"
    REPLAY_FAILED = "replay_failed"
    COVERAGE_INSUFFICIENT = "coverage_insufficient"
    PURITY_MISSING = "purity_missing"
    PURITY_FAILED = "purity_failed"
    SCENARIOS_MISSING = "scenarios_missing"
    SCENARIOS_FAILED = "scenarios_failed"
    SHADOW_INSUFFICIENT = "shadow_insufficient"
    SHADOW_NOT_REVIEWED = "shadow_not_reviewed"
    SHADOW_MISSING_UNCONFIRMED = "shadow_missing_unconfirmed"
    """The reviewed read shadow found ``missing`` items the promoter did not confirm."""
    PLAN_SHADOW_NOT_REVIEWED = "plan_shadow_not_reviewed"
    ACTION_IN_USE = "action_in_use"
    AUTOMATION_RISK_RAISED = "automation_risk_raised"
    OWNER_APPROVAL_MISSING = "owner_approval_missing"
    OWNER_APPROVAL_STALE = "owner_approval_stale"
    """The owner approved other hashes than the version has (CN-T15)."""
    OWNER_NOT_IN_TEAM = "owner_not_in_team"
    OWNER_CONFLICT = "owner_conflict"
    """The owner approver is the author, a contributor or the deployer."""
    OWN_COMMIT = "own_commit"
    OWN_CONTRIBUTION = "own_contribution"
    OWN_DEPLOYMENT = "own_deployment"
    PROMOTER_NOT_ADMIN = "promoter_not_admin"
    JUSTIFICATION_MISSING = "justification_missing"
    """The version has no valid justification from deploy-test, or the promoter gave none."""
    NO_RULE = "no_rule"
    LINT_BLOCKING = "lint_blocking"
    """A blocking lint finding has no approved, unexpired waiver (AN-071)."""
    LINT_UNAVAILABLE = "lint_unavailable"
    """The scripts could not be read: refused (fail closed)."""
    LINT_CONFIG_UNAVAILABLE = "lint_config_unavailable"
    """The bank's own lint rules (the ``lint`` domain, AN-074) cannot load: every promotion
    is refused (fail closed)."""
    OWN_WAIVER_REQUEST = "own_waiver_request"
    """The promoter requested a waiver the lint check would pass on (NFR-05)."""


class ConnectorRefusal(StrEnum):
    """Why a life cycle step other than the promotion was refused (``vibesoar_policy.
    connectors``): the 409 or 403 ``details.reason`` of the connector routes."""

    NO_RULE = "no_rule"
    WRONG_RESOURCE = "wrong_resource"
    NOT_IN_TEST = "not_in_test"
    NOT_IN_PROD = "not_in_prod"
    HASH_MISMATCH = "hash_mismatch"
    OWNER_APPROVAL_NOT_REQUIRED = "owner_approval_not_required"
    OWNER_NOT_IN_TEAM = "owner_not_in_team"
    OWNER_CONFLICT = "owner_conflict"
    """The owner approver is the author, a contributor or the deployer."""
    NOT_DEGRADED = "not_degraded"
    NO_PREVIOUS_VERSION = "no_previous_version"
    NOT_IMMEDIATE_PREDECESSOR = "not_immediate_predecessor"
    """A rollback goes to the immediately previous PROD version only (CN-T5)."""
    VERSION_MISMATCH = "version_mismatch"
    """The body names other versions than PROD runs (a stale view)."""
    RESTORE_BLOCKED = "restore_blocked"
    """The degraded version was promoted with ``restorePrevious: blocked``."""
    PREVIOUS_FAILS_CHECKS = "previous_fails_checks"
    """The previous version no longer passes today's guardrails, kinds and replay tests."""
    ALREADY_STOPPED = "already_stopped"
    NOT_STOPPED = "not_stopped"
    STOP_MISMATCH = "stop_mismatch"
    SAME_PERSON = "same_person"
    """Who stopped a connector does not resume it (K18)."""


class ConnectorDependencyKind(StrEnum):
    """A cross-domain dependency that refuses a promotion (CG20, K14)."""

    ACTION_IN_USE = "action_in_use"
    """The version removes an action that a PROD playbook uses."""
    AUTOMATION_RISK_RAISED = "automation_risk_raised"
    """The version raises an action's risk above a switched-on automation rule's
    ``maxRiskClass``, until that rule is approved again."""


class ConnectorDependency(ContractModel):
    kind: ConnectorDependencyKind
    action_id: ActionId
    playbook_id: Slug | None = None
    automation_rule_id: Slug | None = None

    @model_validator(mode="after")
    def _one_dependant(self) -> Self:
        if (self.kind is ConnectorDependencyKind.ACTION_IN_USE) != (self.playbook_id is not None):
            msg = "exactly an action in use names its playbook"
            raise ValueError(msg)
        if (self.kind is ConnectorDependencyKind.AUTOMATION_RISK_RAISED) != (
            self.automation_rule_id is not None
        ):
            msg = "exactly a raised risk names its automation rule"
            raise ValueError(msg)
        return self


class ConnectorGateCheck(ContractModel):
    name: ConnectorGateCheckName
    passed: bool
    refusal: ConnectorGateRefusal | None = None
    waived: bool = Field(
        default=False,
        description="Shadow: a first promotion, or no changed read and no plan shadow ran. "
        "Owner approval: a read-only change.",
    )
    test_run_ids: list[Uuid] = Field(default_factory=list, max_length=50)
    failed_test_ids: list[TestId] = Field(default_factory=list, max_length=MAX_TESTS)
    request_names: list[RequestName] = Field(
        default_factory=list,
        max_length=100,
        description="Read purity: the requests without a passing proof.",
    )
    scenario_run_ids: list[Uuid] = Field(default_factory=list, max_length=200)
    scenario_ids_failed: list[ScenarioId] = Field(default_factory=list, max_length=200)
    scenario_ids_missing: list[ScenarioId] = Field(default_factory=list, max_length=200)
    shadow_run_ids: list[Uuid] = Field(default_factory=list, max_length=200)
    shadow_polls: int | None = Field(default=None, ge=0)
    shadow_polls_required: int | None = Field(default=None, ge=1)
    shadow_missing: int | None = Field(default=None, ge=0)
    dependencies: list[ConnectorDependency] = Field(default_factory=list, max_length=100)
    approval_id: Uuid | None = None
    justification: Justification | None = Field(
        default=None, description="The version's justification from deploy-test."
    )
    lint: LintCheckEvidence | None = Field(
        default=None, description="Lint only: the findings it counted (AN-071)."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        name = self.name
        if self.lint is not None and name is not ConnectorGateCheckName.LINT:
            msg = "lint evidence belongs to the lint check"
            raise ValueError(msg)
        if self.passed == (self.refusal is not None):
            msg = "a failed check, and only a failed check, names its refusal"
            raise ValueError(msg)
        waivable = (ConnectorGateCheckName.SHADOW, ConnectorGateCheckName.OWNER_APPROVAL)
        if self.waived and (name not in waivable or not self.passed):
            msg = "only a passed shadow or owner approval check is waived"
            raise ValueError(msg)
        tests = (ConnectorGateCheckName.GUARDRAILS, ConnectorGateCheckName.REPLAY)
        if (self.test_run_ids or self.failed_test_ids) and name not in tests:
            msg = "test runs belong to the guardrails and replay checks"
            raise ValueError(msg)
        if self.request_names and name is not ConnectorGateCheckName.READ_PURITY:
            msg = "request names belong to the read purity check"
            raise ValueError(msg)
        scenarios = (ConnectorGateCheckName.READ_PURITY, ConnectorGateCheckName.SCENARIOS)
        scenario_detail = (
            self.scenario_run_ids or self.scenario_ids_failed or self.scenario_ids_missing
        )
        if scenario_detail and name not in scenarios:
            msg = "scenario runs belong to the read purity and scenarios checks"
            raise ValueError(msg)
        shadow = (
            self.shadow_run_ids
            or self.shadow_polls is not None
            or self.shadow_polls_required is not None
            or self.shadow_missing is not None
        )
        if shadow and name is not ConnectorGateCheckName.SHADOW:
            msg = "shadow evidence belongs to the shadow check"
            raise ValueError(msg)
        if self.dependencies and name is not ConnectorGateCheckName.DEPENDENCIES:
            msg = "dependencies belong to the dependencies check"
            raise ValueError(msg)
        if name is ConnectorGateCheckName.DEPENDENCIES and self.passed == bool(self.dependencies):
            msg = "the dependencies check fails exactly when it lists a dependency"
            raise ValueError(msg)
        if self.approval_id is not None and name is not ConnectorGateCheckName.OWNER_APPROVAL:
            msg = "the approval belongs to the owner approval check"
            raise ValueError(msg)
        if self.justification is not None and name is not ConnectorGateCheckName.JUSTIFICATION:
            msg = "the justification belongs to the justification check"
            raise ValueError(msg)
        return self


class ConnectorPromotionGate(ContractModel):
    """The promotion checklist of one version for the caller, each check with its
    evidence. ``promoteConnectorVersionToProd`` answers 409 ``conflict`` with
    ``details.gate`` when ``allowed`` is false, or 403 for four-eyes reasons."""

    connector_id: ConnectorId
    version: int = Field(ge=1)
    commit_sha: CommitSha
    content_sha256: Sha256Hex
    compiled_sha256: Sha256Hex
    allowed: bool
    checks: list[ConnectorGateCheck] = Field(min_length=len(ConnectorGateCheckName))
    owner_approval_required: bool
    shadow_min_polls: int = Field(default=DEFAULT_SHADOW_MIN_POLLS, ge=1)
    evaluated_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if [c.name for c in self.checks] != list(ConnectorGateCheckName):
            msg = "every check exactly once, in order"
            raise ValueError(msg)
        if self.allowed != all(c.passed for c in self.checks):
            msg = "allowed exactly when every check passed"
            raise ValueError(msg)
        owner = self.checks[
            list(ConnectorGateCheckName).index(ConnectorGateCheckName.OWNER_APPROVAL)
        ]
        if owner.waived and self.owner_approval_required:
            msg = "the owner approval is waived only when it is not required"
            raise ValueError(msg)
        return self


class ConnectorDeploy(ContractModel):
    """Deploy a ``validated`` version to TEST (``connector.deploy``). The commit and content
    hash are named again, so a stale view deploys nothing; the justification is mandatory
    (K15)."""

    commit_sha: CommitSha
    content_sha256: Sha256Hex
    justification: Justification
    note: str = Field(default="", max_length=MAX_NOTE)


class ConnectorOwnerApprove(ContractModel):
    """The owner team's approval of a version that changes an action (K5). Binds to the
    version and its hashes (CN-T15): a new commit is a new version without approvals."""

    content_sha256: Sha256Hex
    compiled_sha256: Sha256Hex
    script_hashes: list[ScriptHash] = Field(default_factory=list, max_length=100)
    note: str = Field(min_length=1, max_length=MAX_NOTE)

    @model_validator(mode="after")
    def _unique_scripts(self) -> Self:
        _unique([s.action_id for s in self.script_hashes], "script_hashes actions")
        return self


class ConnectorPromote(ContractModel):
    """Promote the version in TEST to PROD (``connector.promote``). The promoter confirms
    the commit, the hashes and the shadow runs they reviewed, gives the justification and
    says whether the replaced version may return."""

    commit_sha: CommitSha
    content_sha256: Sha256Hex
    compiled_sha256: Sha256Hex
    script_hashes: list[ScriptHash] = Field(default_factory=list, max_length=100)
    reviewed_shadow_run_ids: list[Uuid] = Field(
        default_factory=list,
        max_length=200,
        description="The shadow runs the promoter saw; only these count for the gate.",
    )
    missing_confirmed: bool = Field(
        default=False,
        description="The promoter confirms the ``missing`` items of the reviewed read shadow.",
    )
    justification: Justification
    restore_previous: RestorePrevious = Field(
        description="``blocked`` for a security fix: the replaced version never returns by "
        "rollback (CN-T5)."
    )
    note: str = Field(min_length=1, max_length=MAX_NOTE)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _unique(self.reviewed_shadow_run_ids, "reviewed_shadow_run_ids")
        _unique([s.action_id for s in self.script_hashes], "script_hashes actions")
        return self


class ConnectorMarkDegraded(ContractModel):
    """Mark the PROD version degraded (``connector.mark_degraded``), with a reason."""

    reason: str = Field(min_length=1, max_length=MAX_NOTE)


class ConnectorRollback(ContractModel):
    """Roll PROD back from a degraded version to the immediately previous PROD version
    (``connector.rollback``). Any platform admin, without a second person; the versions
    are named again."""

    from_version: int = Field(ge=1, description="The degraded version PROD runs now.")
    to_version: int = Field(ge=1, description="The previous PROD version it returns to.")
    reason: str = Field(min_length=1, max_length=MAX_NOTE)

    @model_validator(mode="after")
    def _earlier(self) -> Self:
        if self.to_version >= self.from_version:
            msg = "a rollback returns to an earlier version"
            raise ValueError(msg)
        return self


class ConnectorStop(ContractModel):
    """Stop every call to the connector's instance at once (``connector.emergency_stop``,
    K18): one audit record with the reason, and a banner."""

    reason: str = Field(min_length=1, max_length=MAX_NOTE)


class ConnectorResume(ContractModel):
    """Resume a stopped connector: another person than the one who stopped it (K18)."""

    stop_activation_id: Uuid = Field(description="The stop being ended, named again.")
    reason: str = Field(min_length=1, max_length=MAX_NOTE)


class ConnectorActivationKind(StrEnum):
    PROMOTE = "promote"
    ROLLBACK = "rollback"
    BASELINE = "baseline"
    UPGRADE = "upgrade"
    BREAK_GLASS = "break_glass"
    STOP = "stop"
    """The emergency stop: the version stays, every call stops."""
    RESUME = "resume"


SWITCH_KINDS = frozenset(
    {
        ConnectorActivationKind.PROMOTE,
        ConnectorActivationKind.ROLLBACK,
        ConnectorActivationKind.UPGRADE,
        ConnectorActivationKind.BREAK_GLASS,
    }
)
"""Activations that replace the PROD version by another one."""
FLAG_KINDS = frozenset({ConnectorActivationKind.STOP, ConnectorActivationKind.RESUME})
"""Activations that keep the version and switch the instance off or on."""


class ConnectorActivation(ContractModel):
    """One row of ``connector_activations`` (append-only): the switch of a connector, so
    "which definition fetched Defender XDR on 2026-11-15 at 10:00" is one query."""

    id: Uuid
    connector_id: ConnectorId
    version: int = Field(ge=1, description="The version in force after this row.")
    from_version: int | None = Field(
        default=None,
        ge=1,
        description="The version it replaced; absent for the first, a stop and a resume.",
    )
    kind: ConnectorActivationKind
    activated_by: UserId
    activated_at: AwareDatetime
    reason: str | None = Field(default=None, max_length=MAX_NOTE)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.from_version == self.version:
            msg = "an activation switches to another version"
            raise ValueError(msg)
        first = self.kind is ConnectorActivationKind.BASELINE
        if (first or self.kind in FLAG_KINDS) != (self.from_version is None):
            msg = "exactly the baseline, a stop and a resume name no previous version"
            raise ValueError(msg)
        if self.kind is ConnectorActivationKind.ROLLBACK and (
            self.from_version is None or self.version > self.from_version
        ):
            msg = "a rollback returns to an earlier version"
            raise ValueError(msg)
        needs_reason = {*FLAG_KINDS, ConnectorActivationKind.BREAK_GLASS}
        if self.kind in needs_reason and not self.reason:
            msg = "a stop, a resume and a break-glass activation name their reason"
            raise ValueError(msg)
        return self


class ConnectorDocument(ContractModel):
    """One file of a version as committed: definitions, scripts and synthetic fixtures."""

    path: ConnectorContentPath
    sha256: Sha256Hex
    text: str = Field(max_length=MAX_DEFINITION_BYTES)


class ConnectorVersionDetail(ContractModel):
    """``getConnectorVersion``: the version, its files, the compiled view, the summary and
    the checks. No secret, no reference value: a slot is shown by name only."""

    version: ConnectorVersion
    summary: ConnectorVersionSummary | None = Field(
        default=None, description="Absent until the version compiled."
    )
    documents: list[ConnectorDocument] = Field(default_factory=list, max_length=200)
    compiled: dict[str, JsonValue] | None = Field(
        default=None, description="The compiled definition as canonical JSON."
    )
    checks: list[ConnectorCheck] = Field(default_factory=list, max_length=len(ConnectorCheckKind))

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        compiled = self.version.compiled_sha256 is not None
        if (self.compiled is not None) != compiled or (self.summary is not None) != compiled:
            msg = "the compiled view and the summary are shown exactly when the version compiled"
            raise ValueError(msg)
        prefix = f"connectors/{self.version.connector_id}/"
        if any(not d.path.startswith(prefix) for d in self.documents):
            msg = "the documents are of this connector"
            raise ValueError(msg)
        _unique([d.path for d in self.documents], "document paths")
        _unique([c.kind.value for c in self.checks], "check kinds")
        return self


class ConnectorEvidence(ContractModel):
    """``getConnectorEvidence``: everything internal audit needs for one version, as one
    exportable bundle (``connector.evidence_read``)."""

    version: ConnectorVersion
    diff: ConnectorDiff | None = None
    checks: list[ConnectorCheck] = Field(default_factory=list, max_length=len(ConnectorCheckKind))
    test_runs: list[ConnectorTestRun] = Field(default_factory=list, max_length=200)
    scenario_runs: list[ConnectorScenarioRun] = Field(default_factory=list, max_length=500)
    shadow_runs: list[ConnectorShadowRun] = Field(default_factory=list, max_length=200)
    approvals: list[Approval] = Field(default_factory=list, max_length=20)
    gate: ConnectorPromotionGate | None = Field(
        default=None, description="The gate as the promoter passed it."
    )
    activations: list[ConnectorActivation] = Field(default_factory=list, max_length=200)
    loads: list[ConnectorLoad] = Field(default_factory=list, max_length=200)
    canary_run_ids: list[Uuid] = Field(default_factory=list, max_length=200)
    justification: Justification | None = Field(
        default=None, description="The version's justification from deploy-test."
    )
    generated_at: AwareDatetime

    @model_validator(mode="after")
    def _one_version(self) -> Self:
        number = self.version.version
        connector = self.version.connector_id
        if self.diff is not None and (
            self.diff.version != number or self.diff.connector_id != connector
        ):
            msg = "the diff is of this version"
            raise ValueError(msg)
        runs: list[ConnectorTestRun | ConnectorScenarioRun | ConnectorShadowRun] = [
            *self.test_runs,
            *self.scenario_runs,
            *self.shadow_runs,
        ]
        if any(r.version != number or r.connector_id != connector for r in runs):
            msg = "the test, scenario and shadow runs are of this version"
            raise ValueError(msg)
        if any(a.version != number or a.connector_id != connector for a in self.activations):
            msg = "the activations switch to this version"
            raise ValueError(msg)
        if self.gate is not None and (self.gate.version != number or not self.gate.allowed):
            msg = "the gate is the one this version passed"
            raise ValueError(msg)
        return self


class ConnectorAsOfQuery(ContractModel):
    at: AwareDatetime


class ConnectorAsOf(ContractModel):
    """The version of a connector in force at a time (``connector_activations``), and
    whether its instance was stopped then."""

    connector_id: ConnectorId
    at: AwareDatetime
    version: int | None = Field(default=None, ge=1, description="Absent before the first.")
    compiled_sha256: Sha256Hex | None = None
    activation: ConnectorActivation | None = Field(
        default=None, description="The last activation that switched the version."
    )
    stopped: bool = False

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        unset = {self.version is None, self.activation is None, self.compiled_sha256 is None}
        if len(unset) != 1:
            msg = "version, compiled_sha256 and activation are set together"
            raise ValueError(msg)
        if self.activation is not None and (
            self.activation.version != self.version
            or self.activation.activated_at > self.at
            or self.activation.kind in FLAG_KINDS
        ):
            msg = "the activation that switched to the version in force at that time"
            raise ValueError(msg)
        if self.stopped and self.version is None:
            msg = "only a connector with a version in force is stopped"
            raise ValueError(msg)
        return self


class DryRunMode(StrEnum):
    """How a dry run of an action is done (CG7, K6)."""

    NATIVE = "native"
    """The product's own what-if flag; only with the purity proof of this version."""
    PREVIEW = "preview"
    """KNOTS sends reads only and renders the writes without sending them."""


class ActionKindContract(ContractModel):
    """The contract of an action kind as data from code (``vibesoar_connector_sdk.kinds``):
    what no definition can change (CG10)."""

    action_id: ActionId
    capability: Capability
    params_schema: dict[str, JsonValue] = Field(description="JSON Schema of the parameters.")
    risk_floor: RiskClass
    blast_radius_ceiling: int | None = Field(default=None, ge=1)
    dry_run_modes: list[DryRunMode] = Field(min_length=1, max_length=len(DryRunMode))
    requires_dry_run: bool
    writes_per_target: int = Field(ge=1, le=100)
    timeout_ceiling_seconds: int = Field(ge=1, le=600)
    tier0: bool = Field(default=False, description="Only a code connector implements it (CG19).")

    @model_validator(mode="after")
    def _unique_modes(self) -> Self:
        _unique([m.value for m in self.dry_run_modes], "dry_run_modes")
        return self


class ActionRunCount(ContractModel):
    status: ActionRunStatus
    count: int = Field(ge=0)


class ConnectorActionDetail(ContractModel):
    """``getConnectorActionDetail``: an action of a connector's PROD version. The kind's
    contract, the implementation, the effective risk and blast radius, the playbooks and
    automation rules that use it, and run counts. Never a target, a parameter or a work
    item."""

    connector_id: ConnectorId
    version: int | None = Field(
        default=None, ge=1, description="The PROD version; absent for a code connector."
    )
    kind: ActionKindContract
    implementation: ConnectorImplementation | None = Field(
        default=None, description="Absent: a code connector."
    )
    request_names: list[RequestName] = Field(default_factory=list, max_length=20)
    script_path: ConnectorContentPath | None = None
    script_sha256: Sha256Hex | None = None
    script_coverage_percent: float | None = Field(default=None, ge=0, le=100)
    effective_risk_class: RiskClass
    effective_blast_radius_limit: int | None = Field(default=None, ge=1)
    dry_run_mode: DryRunMode | None = None
    playbook_ids: list[Slug] = Field(default_factory=list, max_length=200)
    automation_rule_ids: list[Slug] = Field(default_factory=list, max_length=200)
    run_counts: list[ActionRunCount] = Field(default_factory=list, max_length=len(ActionRunStatus))
    median_duration_ms: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        code = self.implementation is None
        if code != (self.version is None):
            msg = "exactly a code connector has no version"
            raise ValueError(msg)
        if self.kind.tier0 and not code:
            msg = "a tier-0 kind is only implemented by a code connector"
            raise ValueError(msg)
        if not code and not self.request_names:
            msg = "a content implementation names its requests"
            raise ValueError(msg)
        script = self.implementation is ConnectorImplementation.SCRIPT
        if script != (self.script_path is not None) or script != (self.script_sha256 is not None):
            msg = "exactly a script implementation names its script and hash"
            raise ValueError(msg)
        if self.script_coverage_percent is not None and not script:
            msg = "only a script has a coverage"
            raise ValueError(msg)
        if risk_rank(self.effective_risk_class) < risk_rank(self.kind.risk_floor):
            msg = "the effective risk class is at or above the kind's floor"
            raise ValueError(msg)
        ceiling = self.kind.blast_radius_ceiling
        limit = self.effective_blast_radius_limit
        if ceiling is not None and (limit is None or limit > ceiling):
            msg = "the effective blast radius is at or below the kind's ceiling"
            raise ValueError(msg)
        if self.dry_run_mode is not None and self.dry_run_mode not in self.kind.dry_run_modes:
            msg = "the dry-run mode is one the kind allows"
            raise ValueError(msg)
        if self.kind.requires_dry_run and not code and self.dry_run_mode is None:
            msg = "a kind that requires a dry run has a dry-run mode"
            raise ValueError(msg)
        _unique(self.request_names, "request_names")
        _unique(self.playbook_ids, "playbook_ids")
        _unique(self.automation_rule_ids, "automation_rule_ids")
        _unique([c.status.value for c in self.run_counts], "run_counts")
        return self
