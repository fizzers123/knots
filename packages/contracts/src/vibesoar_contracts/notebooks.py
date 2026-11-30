"""Capabilities as data products, built by notebooks (ADR 0021,
docs/history/notebooks/NOTEBOOKS_BACKLOG.md, NB-001).

Every step of a capability is a Jupyter notebook in ``capabilities/<capability>/<folder>/``
of the content repository (ND14), named by its kind (:class:`NotebookKind`) and kept in the
kind's folder (:data:`KIND_FOLDERS`, FT-012: ``bronze/``, ``silver/``, ``gold/``,
``decide/``, ``act/``, ``enrich/``):

- ``bronze-<source>.ipynb`` (``bronze_intake``) fetches what a product delivers, ticked by
  the intake in one long-lived kernel per source (NB3, ND5);
- ``bronze-<source>-requests.ipynb`` (``bronze_requests``) answers the query kinds KNOTS asks
  of the product, in its own kernel (NB5, ND8);
- ``silver-<source>.ipynb`` (``silver``) makes the records of ``vibesoar_contracts.silver``;
- ``gold.ipynb`` (``gold``) makes the capability's Gold datasets
  (``vibesoar_contracts.capability_data``), in one kernel per capability (ND11);
- ``decide-<point>.ipynb`` (``decide``) is a decision flow of ADR 0016, unchanged (NB7);
- ``act-<source>-<action>.ipynb`` (``act``) implements an action kind (NB6, ND9, ND15);
- ``enrich-<name>.ipynb`` (``enrich``) fills a context section (ND14).

``metadata.knots`` (:class:`NotebookMeta`) declares the notebook's kind, capability, source,
inputs, outputs, requests, schedule, decision point and action; ``capability.yaml``
(:class:`CapabilityManifest`) holds the sources' manifests (ND1). A notebook's id is
``<capability>/<stem>`` (ND13); a moved flow and a generated connector notebook continue
the history of their ``flows`` row or connector definition (``legacyFlowId``,
``legacyConnectorId``, read only).

The life cycle is the one of flows and connectors (ADR 0011, 0015, 0018): deploy to TEST
with a justification, tests at 100 %, scenarios, a shadow, owner approval where ADR 0018 K5
applies, four-eyes promotion, degraded and a bounded rollback, the source stop and the
capability switch as emergency stops (:class:`NotebookPromotionGate`, section 5 of the
backlog). Reports and answers carry ids, counts, hashes, request names, dataset and field
names, versions and reason codes, never a payload, a rendered path, a query string, a
secret or a slot value.
"""

import re
from datetime import date, timedelta
from enum import StrEnum
from typing import Annotated, Final, Literal, Self

from pydantic import AfterValidator, AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.capability_data import DatasetFreshness
from vibesoar_contracts.config import Justification, ProcessInstance, RestorePrevious
from vibesoar_contracts.connector_content import (
    ConnectorActivationKind,
    ConnectorDependency,
    ConnectorGateRefusal,
    ConnectorStopState,
    DryRunMode,
    QueryKindId,
    RequestEffect,
    RequestName,
    ScenarioId,
    TestId,
)
from vibesoar_contracts.content_tests import CanaryHealthStatus, PromotionRefusal
from vibesoar_contracts.datasets import DatasetSchema
from vibesoar_contracts.decisions import DecisionPointStatus
from vibesoar_contracts.enums import (
    Capability,
    Classification,
    ConnectorState,
    RiskClass,
    Step,
)
from vibesoar_contracts.flows import (
    DECISION_POINT_STAGES,
    CommitSha,
    DecisionPoint,
    FlowEnvironment,
    FlowLayer,
    FlowTestReport,
    RenderedNotebook,
)
from vibesoar_contracts.ids import (
    ActionId,
    ConnectorId,
    GroupId,
    NotebookId,
    NotebookStem,
    ProviderId,
    Sha256Hex,
    Slug,
    UserId,
    Uuid,
)
from vibesoar_contracts.lint_gate import LintCheckEvidence

MAX_NOTE: Final = 2000
MAX_NOTEBOOK_BYTES: Final = 2 * 1024 * 1024
"""A notebook file (NB-011's folder rules)."""
MAX_MANIFEST_BYTES: Final = 256 * 1024
"""A ``capability.yaml``."""
MAX_FOLDER_BYTES: Final = 8 * 1024 * 1024
"""A capability folder."""
MAX_REQUESTS: Final = 50
MAX_SOURCES: Final = 20
MAX_VERSIONS: Final = 500
MAX_REFS: Final = 64
"""``ContextSection.bronzeRefs`` and other lists of sealed item ids."""
DEFAULT_SHADOW_REQUIRED: Final = 3
"""Reviewed ticks, calls, batches or runs a promotion needs (section 5)."""
SWITCH_EQUIVALENCE_HOURS: Final = 24
"""A switch to ``gold`` needs an equivalence run of the PROD Gold version this recent (ND11)."""
MISSED_TICKS_LIMIT: Final = 2
"""A kernel that misses this many ticks in a row is restarted (ADR 0021 section 4)."""
DEFAULT_RESTART_HOURS: Final = 24
DEFAULT_IDLE_MINUTES: Final = 15
DEFAULT_QUEUE: Final = 4

CAPABILITIES_FOLDER: Final = "capabilities"

_CAPS = "|".join(c.value for c in Capability)
_STEM = r"[a-z][a-z0-9]*(-[a-z0-9]+)*"

_FOLDERS = "bronze|silver|gold|decide|act|enrich"

NotebookPath = Annotated[
    str,
    StringConstraints(
        max_length=160, pattern=rf"^capabilities/({_CAPS})/(({_FOLDERS})/)?{_STEM}\.ipynb$"
    ),
]
"""The notebook's file in the content repository, in its kind's folder (FT-012), for example
``capabilities/detection/gold/gold.ipynb``. A version committed before the move keeps the
flat path of its commit (``capabilities/detection/gold.ipynb``). No ``..``, no other folder."""
DatasetRef = Annotated[
    str,
    StringConstraints(
        max_length=140,
        pattern=rf"^(bronze\.[a-z][a-z0-9_-]{{1,63}}|silver\.[a-z][a-z0-9_]{{1,63}}"
        rf"|gold\.({_CAPS})\.[a-z][a-z0-9_]{{1,63}})$",
    ),
]
"""What a notebook reads or emits: ``bronze.<source>`` (the sealed items of a source),
``silver.<dataset>`` (``vibesoar_contracts.silver``) or ``gold.<capability>.<dataset>``
(``vibesoar_contracts.capability_data``)."""
KernelId = Annotated[
    str,
    StringConstraints(max_length=140, pattern=r"^(intake|requests|gold):[a-z][a-z0-9_/-]{1,130}$"),
]
"""A long-lived kernel: ``intake:<source>``, ``requests:<source>`` or ``gold:<capability>``."""
BaseUrl = Annotated[
    str,
    StringConstraints(
        max_length=300,
        pattern=r"^https?://[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))*(:[0-9]{1,5})?"
        r"(/[A-Za-z0-9._~-]+)*/?$",
    ),
]
"""A connector instance's base URL: scheme, host, port and path. Never a user, a password,
a query or a fragment."""
EgressEntry = Annotated[
    str,
    StringConstraints(
        max_length=260,
        pattern=r"^[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))*:[0-9]{1,5}$",
    ),
]
"""One entry of the egress allowlist, ``host:port``."""
SlotName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,63}$")]
"""A secret slot a source manifest names, for example ``api-token``. Never its value."""
HeaderName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9-]{0,63}$")]

AUDIT_NOTEBOOK_VERSIONS_SYNCED: Final = "notebook.versions_synced"
AUDIT_NOTEBOOK_DEPLOYED_TO_TEST: Final = "notebook.deployed_to_test"
AUDIT_NOTEBOOK_OWNER_APPROVED: Final = "notebook.owner_approved"
AUDIT_NOTEBOOK_PROMOTED_TO_PROD: Final = "notebook.promoted_to_prod"
AUDIT_NOTEBOOK_DEGRADED: Final = "notebook.degraded"
AUDIT_NOTEBOOK_ROLLED_BACK: Final = "notebook.rolled_back"
AUDIT_NOTEBOOK_BASELINE_ACTIVATED: Final = "notebook.baseline_activated"
AUDIT_NOTEBOOK_UPGRADE_PROPOSED: Final = "notebook.upgrade_proposed"
AUDIT_NOTEBOOK_EVIDENCE_READ: Final = "notebook.evidence_read"
AUDIT_SOURCE_STOPPED: Final = "source.stopped"
AUDIT_SOURCE_RESUMED: Final = "source.resumed"
AUDIT_EQUIVALENCE_REQUESTED: Final = "capability.equivalence_requested"
AUDIT_CAPABILITY_SWITCHED: Final = "capability.switched"
AUDIT_NOTEBOOK_DRAFT_OPENED: Final = "notebook.draft_opened"
AUDIT_NOTEBOOK_DRAFT_SUBMITTED: Final = "notebook.draft_submitted"
AUDIT_NOTEBOOK_DRAFT_DISCARDED: Final = "notebook.draft_discarded"
AUDIT_NOTEBOOK_ASSISTANT_SESSION_STARTED: Final = "notebook.assistant_session_started"
AUDIT_NOTEBOOK_ASSISTANT_SESSION_ENDED: Final = "notebook.assistant_session_ended"
AUDIT_NOTEBOOK_SHADOW_WAIVER_REQUESTED: Final = "notebook.shadow_waiver_requested"
AUDIT_NOTEBOOK_SHADOW_WAIVER_DECIDED: Final = "notebook.shadow_waiver_decided"
AUDIT_EVENTS: Final = frozenset(
    {
        AUDIT_NOTEBOOK_VERSIONS_SYNCED,
        AUDIT_NOTEBOOK_DEPLOYED_TO_TEST,
        AUDIT_NOTEBOOK_OWNER_APPROVED,
        AUDIT_NOTEBOOK_PROMOTED_TO_PROD,
        AUDIT_NOTEBOOK_DEGRADED,
        AUDIT_NOTEBOOK_ROLLED_BACK,
        AUDIT_NOTEBOOK_BASELINE_ACTIVATED,
        AUDIT_NOTEBOOK_UPGRADE_PROPOSED,
        AUDIT_NOTEBOOK_EVIDENCE_READ,
        AUDIT_SOURCE_STOPPED,
        AUDIT_SOURCE_RESUMED,
        AUDIT_EQUIVALENCE_REQUESTED,
        AUDIT_CAPABILITY_SWITCHED,
        AUDIT_NOTEBOOK_DRAFT_OPENED,
        AUDIT_NOTEBOOK_DRAFT_SUBMITTED,
        AUDIT_NOTEBOOK_DRAFT_DISCARDED,
        AUDIT_NOTEBOOK_ASSISTANT_SESSION_STARTED,
        AUDIT_NOTEBOOK_ASSISTANT_SESSION_ENDED,
        AUDIT_NOTEBOOK_SHADOW_WAIVER_REQUESTED,
        AUDIT_NOTEBOOK_SHADOW_WAIVER_DECIDED,
    }
)
"""Every audit event type (``outbox.event_type``) of the notebooks. The life cycle (NB-015)
writes one audit record per mutating route and no activity entry (BD-001). Draft workspaces
(NB-074, ADR 0022 E3) write one each on open, submit and discard; saving writes none. Claude
in the editor (NB-075, ADR 0022 E5) records counts only, reported by the editor. The read
shadow waiver (AN-048, ADR 0018 K7 amendment of 2026-11-20) writes one per request and per
decision, and no activity entry (BD-001: a version is no work item)."""


def _unique(values: list[str], what: str) -> None:
    if len(set(values)) != len(values):
        msg = f"{what} must be unique"
        raise ValueError(msg)


def _together(a: object, b: object, what: str) -> None:
    if (a is None) != (b is None):
        msg = f"{what} are set together"
        raise ValueError(msg)


class NotebookKind(StrEnum):
    """What a notebook does; its file prefix says it (``knots.notebook`` lints it, NB-010)."""

    BRONZE_INTAKE = "bronze_intake"
    """``bronze-<source>.ipynb``: scheduled intake, one long-lived kernel per source."""
    BRONZE_REQUESTS = "bronze_requests"
    """``bronze-<source>-requests.ipynb``: the query kinds KNOTS asks, its own kernel."""
    SILVER = "silver"
    """``silver-<source>.ipynb``: records of the Silver schemas."""
    GOLD = "gold"
    """``gold.ipynb``: the capability's Gold datasets, one kernel per capability."""
    DECIDE = "decide"
    """``decide-<point>.ipynb``: a decision flow (ADR 0016)."""
    ACT = "act"
    """``act-<source>-<action>.ipynb``: an action's implementation, a fresh kernel per run."""
    ENRICH = "enrich"
    """``enrich-<name>.ipynb``: fills a context section of a work item."""

    @property
    def layer(self) -> FlowLayer | None:
        """The layer it writes (:data:`KIND_LAYERS`)."""
        return KIND_LAYERS[self]

    @property
    def prefix(self) -> str:
        """The file name prefix (:data:`KIND_PREFIXES`)."""
        return KIND_PREFIXES[self]

    @property
    def folder(self) -> str:
        """The folder of the capability that holds the kind's notebooks (:data:`KIND_FOLDERS`)."""
        return KIND_FOLDERS[self]


KIND_LAYERS: Final[dict[NotebookKind, FlowLayer | None]] = {
    NotebookKind.BRONZE_INTAKE: FlowLayer.BRONZE,
    NotebookKind.BRONZE_REQUESTS: FlowLayer.BRONZE,
    NotebookKind.SILVER: FlowLayer.SILVER,
    NotebookKind.GOLD: FlowLayer.GOLD,
    NotebookKind.DECIDE: FlowLayer.GOLD,
    NotebookKind.ACT: None,
    NotebookKind.ENRICH: FlowLayer.GOLD,
}
"""The layer every kind writes: Bronze is sealed by the broker for the Bronze kinds (ND3),
decisions and context sections are Gold (ADR 0019 section 1). An Act notebook changes the
product and writes no layer: its responses stay in the run's redacted result (ND9)."""
KIND_PREFIXES: Final[dict[NotebookKind, str]] = {
    NotebookKind.BRONZE_INTAKE: "bronze-",
    NotebookKind.BRONZE_REQUESTS: "bronze-",
    NotebookKind.SILVER: "silver-",
    NotebookKind.GOLD: "gold",
    NotebookKind.DECIDE: "decide-",
    NotebookKind.ACT: "act-",
    NotebookKind.ENRICH: "enrich-",
}
KIND_FOLDERS: Final[dict[NotebookKind, str]] = {
    NotebookKind.BRONZE_INTAKE: "bronze",
    NotebookKind.BRONZE_REQUESTS: "bronze",
    NotebookKind.SILVER: "silver",
    NotebookKind.GOLD: "gold",
    NotebookKind.DECIDE: "decide",
    NotebookKind.ACT: "act",
    NotebookKind.ENRICH: "enrich",
}
"""FT-012: the folder inside ``capabilities/<capability>/`` of each kind's notebooks. Ids and
file names do not depend on it (``detection/bronze-defender-endpoint`` is the file
``bronze/bronze-defender-endpoint.ipynb``); ``vibesoar_connector_sdk.content.layout`` is
the one resolver of paths and ids."""
REQUESTS_SUFFIX: Final = "-requests"
"""The suffix of a requests notebook's stem (``bronze-<source>-requests``)."""
REQUEST_KINDS: Final = frozenset(
    {NotebookKind.BRONZE_INTAKE, NotebookKind.BRONZE_REQUESTS, NotebookKind.ACT}
)
"""Kinds that declare requests and send them through the broker."""
SOURCE_KINDS: Final = frozenset(
    {
        NotebookKind.BRONZE_INTAKE,
        NotebookKind.BRONZE_REQUESTS,
        NotebookKind.SILVER,
        NotebookKind.ACT,
    }
)
"""Kinds that belong to exactly one source."""
SCHEDULED_KINDS: Final = frozenset({NotebookKind.SILVER, NotebookKind.GOLD})
"""Kinds that may declare their own schedule (ND5, from NB-034)."""
LOOKUP_KINDS: Final = frozenset({NotebookKind.SILVER, NotebookKind.ENRICH, NotebookKind.DECIDE})
"""Kinds that run on the flow runtime with lookups and may name their lookup cap."""


def kind_of_stem(stem: str) -> NotebookKind | None:
    """The kind a file name stem says, or ``None`` if it names none."""
    if stem == KIND_PREFIXES[NotebookKind.GOLD]:
        return NotebookKind.GOLD
    if stem.startswith("bronze-"):
        rest = stem.removeprefix("bronze-")
        if rest.endswith(REQUESTS_SUFFIX) and len(rest) > len(REQUESTS_SUFFIX):
            return NotebookKind.BRONZE_REQUESTS
        return NotebookKind.BRONZE_INTAKE if rest else None
    for kind in (NotebookKind.SILVER, NotebookKind.DECIDE, NotebookKind.ACT, NotebookKind.ENRICH):
        prefix = KIND_PREFIXES[kind]
        if stem.startswith(prefix) and len(stem) > len(prefix):
            return kind
    return None


def act_stem(source: str, action: str) -> str:
    """ND15: ``act-<source>-<action id with "." and "_" as "-">``."""
    return f"act-{source}-{action.replace('.', '-').replace('_', '-')}"


def notebook_id(capability: Capability, stem: str) -> str:
    return f"{capability.value}/{stem}"


def notebook_file(stem: str) -> str:
    """FT-012: the notebook's file inside its capability folder, ``<folder>/<stem>.ipynb``.
    Raises ``ValueError`` for a stem that names no kind."""
    kind = kind_of_stem(stem)
    if kind is None:
        msg = "the file name names no kind"
        raise ValueError(msg)
    return f"{KIND_FOLDERS[kind]}/{stem}.ipynb"


def notebook_path(capability: Capability, stem: str) -> str:
    """The notebook's file in the content repository (FT-012: in its kind's folder)."""
    return f"{CAPABILITIES_FOLDER}/{capability.value}/{notebook_file(stem)}"


def legacy_notebook_path(capability: Capability, stem: str) -> str:
    """The flat path before FT-012 (``capabilities/<capability>/<stem>.ipynb``): only the
    commits of versions registered before the move hold it."""
    return f"{CAPABILITIES_FOLDER}/{capability.value}/{stem}.ipynb"


def notebook_test_path(capability: Capability, stem: str) -> str:
    """ND14: ``tests/test_<stem with dashes as underscores>.py``."""
    return f"{CAPABILITIES_FOLDER}/{capability.value}/tests/test_{stem.replace('-', '_')}.py"


class DeclaredRequest(ContractModel):
    """One named request in ``metadata.knots.requests``, in today's ``connector.yaml``
    syntax (ADR 0018). This model is the structural floor: the sync compiles the
    declaration with the connector SDK's schema, compiler and guardrails (NB-011), which
    decide everything below the top level. ``record`` is today's ``events.record`` or
    ``inventory.record`` mapping, applied by the broker after sealing (ND2)."""

    effect: RequestEffect
    method: str = Field(pattern=r"^(GET|POST|PUT|PATCH|DELETE)$")
    path: str = Field(min_length=1, max_length=500)
    query: dict[str, str] = Field(default_factory=dict, max_length=20)
    headers: dict[str, str] = Field(default_factory=dict, max_length=20)
    body: JsonValue = None
    params: dict[str, JsonValue] = Field(default_factory=dict, max_length=20)
    response: dict[str, JsonValue] | None = None
    paging: dict[str, JsonValue] | None = None
    dry_run: dict[str, JsonValue] | None = None
    idempotency: JsonValue = None
    statements: dict[str, JsonValue] = Field(default_factory=dict, max_length=50)
    media_type: Literal["json", "taxii"] | None = Field(
        default=None,
        description="``taxii`` for a TAXII 2.1 server (ADR 0030 CT1, AN-032): the request "
        "sends and expects ``application/taxii+json;version=2.1``; ``taxii`` paging needs it.",
    )
    record: dict[str, JsonValue] | None = Field(
        default=None,
        max_length=20,
        description="The record mapping (ND2): id, kind, time, entities.",
    )


class InputRead(StrEnum):
    """How a Gold notebook's tick reads one input (ND11a, NB-035)."""

    ALL = "all"
    """Every record, every tick (bounded by the runtime's input limit)."""
    CHANGES = "changes"
    """Only the Silver records committed since the capability's last committed tick, in
    commit order; once after a new version, a restart or a lost watermark, every record in
    bounded pages (the bootstrap). For a Gold whose output follows its input item by item
    (Detection's alerts): the cost of a tick follows the changes, not the store."""
    WINDOW = "window"
    """Every record observed within ``window`` before the tick: a full recompute over that
    window (UEBA baselines, access reviews). Gold records outside it are kept."""


MIN_INPUT_WINDOW: Final = timedelta(minutes=1)
MAX_INPUT_WINDOW: Final = timedelta(days=90)


class DatasetInput(ContractModel):
    """A dataset a notebook reads. ``source`` narrows a Silver dataset to one source, for
    example UEBA's Gold reading ``silver.cloud_sign_ins`` of ``entra-id`` (NB2). ``read``
    says how a Gold notebook's tick reads it (:class:`InputRead`, ND11a); ``window`` is the
    ISO 8601 duration of a ``window`` read (``PT15M``, ``P30D``), 1 minute to 90 days."""

    dataset: DatasetRef
    source: ConnectorId | None = None
    read: InputRead = InputRead.ALL
    window: timedelta | None = Field(
        default=None, description="ISO 8601 duration, only with read `window`: PT1M to P90D."
    )

    @model_validator(mode="after")
    def _source(self) -> Self:
        if self.source is not None and not self.dataset.startswith("silver."):
            msg = "only a Silver input names a source"
            raise ValueError(msg)
        if (self.read is InputRead.WINDOW) != (self.window is not None):
            msg = "a window read, and only a window read, names its window"
            raise ValueError(msg)
        if self.window is not None and not MIN_INPUT_WINDOW <= self.window <= MAX_INPUT_WINDOW:
            msg = "a window is 1 minute to 90 days"
            raise ValueError(msg)
        if self.read is InputRead.CHANGES and not self.dataset.startswith("silver."):
            msg = "only a Silver input reads changes (Silver records carry their commit order)"
            raise ValueError(msg)
        return self


class NotebookSchedule(ContractModel):
    """Ticks the kernel host makes itself, for Silver and Gold (ND5, NB-034)."""

    every_seconds: int = Field(ge=1, le=86_400)


class NotebookMeta(ContractModel):
    """``metadata.knots`` of a notebook. The sync refuses a notebook that emits an output
    it did not declare (``output_undeclared``) and a reader is refused a dataset outside its
    inputs (``input_undeclared``)."""

    kind: NotebookKind
    capability: Capability
    source: ConnectorId | None = None
    inputs: list[DatasetInput] = Field(default_factory=list, max_length=32)
    outputs: list[DatasetRef] = Field(default_factory=list, max_length=32)
    requests: dict[RequestName, DeclaredRequest] = Field(
        default_factory=dict, max_length=MAX_REQUESTS
    )
    query_kinds: list[QueryKindId] = Field(
        default_factory=list,
        max_length=32,
        description="Requests notebooks only: the query kinds it answers (ND8).",
    )
    schedule: NotebookSchedule | None = None
    decision_point: DecisionPoint | None = None
    action: ActionId | None = None
    max_classification: Classification | None = Field(
        default=None,
        description="Silver, Enrich and Decide notebooks (the flow runtime, ND10, ND13): the "
        "highest classification their PROD lookups may return, today's flow "
        "``maxClassification``; ``internal`` without it.",
    )

    @model_validator(mode="after")
    def _shape(self) -> Self:
        kind = self.kind
        if self.max_classification is not None and kind not in LOOKUP_KINDS:
            msg = "only Silver, Enrich and Decide notebooks name a lookup cap"
            raise ValueError(msg)
        if self.capability is Capability.ORCHESTRATION and kind is not NotebookKind.DECIDE:
            msg = "orchestration has no data notebooks (ADR 0021 section 1)"
            raise ValueError(msg)
        if (kind in SOURCE_KINDS) != (self.source is not None) and kind is not NotebookKind.ENRICH:
            msg = "a Bronze, Silver or Act notebook, and only those, names its source"
            raise ValueError(msg)
        if self.requests and kind not in REQUEST_KINDS:
            msg = "only Bronze and Act notebooks declare requests"
            raise ValueError(msg)
        if kind in REQUEST_KINDS and not self.requests:
            msg = "a Bronze or Act notebook declares at least one request"
            raise ValueError(msg)
        if (kind is NotebookKind.BRONZE_REQUESTS) != bool(self.query_kinds):
            msg = "a requests notebook, and only a requests notebook, names its query kinds"
            raise ValueError(msg)
        _unique(list(self.query_kinds), "query_kinds")
        if self.schedule is not None and kind not in SCHEDULED_KINDS:
            msg = "only Silver and Gold notebooks have their own schedule"
            raise ValueError(msg)
        if (kind is NotebookKind.DECIDE) != (self.decision_point is not None):
            msg = "a Decide notebook, and only a Decide notebook, names its decision point"
            raise ValueError(msg)
        if (
            self.decision_point is not None
            and DECISION_POINT_STAGES[self.decision_point][0] is not self.capability
        ):
            msg = "the decision point belongs to another capability"
            raise ValueError(msg)
        if (kind is NotebookKind.ACT) != (self.action is not None):
            msg = "an Act notebook, and only an Act notebook, names its action"
            raise ValueError(msg)
        self._io()
        return self

    def _io(self) -> None:
        kind, cap = self.kind, self.capability.value
        _unique([i.dataset + "@" + (i.source or "") for i in self.inputs], "inputs")
        _unique(list(self.outputs), "outputs")
        if kind is not NotebookKind.GOLD and any(i.read is not InputRead.ALL for i in self.inputs):
            msg = "only a Gold notebook reads changes or a window"
            raise ValueError(msg)
        if kind in (NotebookKind.BRONZE_INTAKE, NotebookKind.BRONZE_REQUESTS):
            if self.inputs or any(o != f"bronze.{self.source}" for o in self.outputs):
                msg = "a Bronze notebook reads nothing and emits only its source's Bronze"
                raise ValueError(msg)
        elif kind is NotebookKind.SILVER:
            if any(i.dataset != f"bronze.{self.source}" for i in self.inputs) or any(
                not o.startswith("silver.") for o in self.outputs
            ):
                msg = "a Silver notebook reads its source's Bronze and emits Silver"
                raise ValueError(msg)
        elif kind is NotebookKind.GOLD:
            if any(i.dataset.startswith("bronze.") for i in self.inputs) or any(
                not o.startswith(f"gold.{cap}.") for o in self.outputs
            ):
                msg = "a Gold notebook reads Silver or Gold and emits its capability's Gold"
                raise ValueError(msg)
        elif kind in (NotebookKind.DECIDE, NotebookKind.ACT, NotebookKind.ENRICH):
            if self.outputs:
                msg = "Decide, Act and Enrich notebooks emit no dataset"
                raise ValueError(msg)
            if kind is NotebookKind.ACT and self.inputs:
                msg = "an Act notebook reads no dataset"
                raise ValueError(msg)


class SourceAuth(ContractModel):
    """How the broker authenticates (ADR 0018 section 4): a scheme and a slot name. The
    instance maps the slot to a secret reference (CF-053); no secret is ever content."""

    scheme: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    slot: SlotName
    header: HeaderName | None = None


class SourceBasePaths(ContractModel):
    """Today's ``source.basePath`` and ``connector.basePath`` below the instance's base URL.
    Empty is the root, as a definition's ``basePath`` (``vibesoar_connector_sdk.plan``): a
    root-relative version whose API root is the instance's endpoint URL (AN-038)."""

    source: str | None = Field(default=None, max_length=200, pattern=r"^(|/[A-Za-z0-9._~/-]*)$")
    connector: str | None = Field(default=None, max_length=200, pattern=r"^(|/[A-Za-z0-9._~/-]*)$")

    @model_validator(mode="after")
    def _one(self) -> Self:
        if self.source is None and self.connector is None:
            msg = "a source has at least one base path"
            raise ValueError(msg)
        return self


class SourceLimits(ContractModel):
    page_size: int | None = Field(default=None, ge=1, le=10_000)
    max_pages: int | None = Field(default=None, ge=1, le=10_000)


MAX_RATE_LIMITS: Final = 16
"""Rate budgets one source declares (NB-094)."""
MAX_RATE_WINDOWS: Final = 4
MAX_RATE_SECONDS: Final = 86_400


class RateWindow(ContractModel):
    """At most ``calls`` requests in any ``seconds`` (a sliding window, NB-094)."""

    calls: int = Field(ge=1, le=1_000_000)
    seconds: int = Field(ge=1, le=MAX_RATE_SECONDS)


class SourceRateLimit(ContractModel):
    """A product's published limit on one of its APIs (NB-094), as data next to the
    source's other limits. Every request named in ``requests`` and every query kind of the
    source's requests notebook named in ``query_kinds`` draws from one budget, whoever sends
    it: the detection poll, a Silver schedule, a read shadow, a canary, an enrichment
    lookup. ``windows`` all apply (Microsoft's 100 a minute and 1,500 an hour are two).
    ``reference`` is where the vendor publishes the limit."""

    windows: list[RateWindow] = Field(min_length=1, max_length=MAX_RATE_WINDOWS)
    requests: list[RequestName] = Field(default_factory=list, max_length=MAX_REQUESTS)
    query_kinds: list[QueryKindId] = Field(default_factory=list, max_length=MAX_REQUESTS)
    reference: str | None = Field(default=None, max_length=300, pattern=r"^https://\S+$")

    @model_validator(mode="after")
    def _shape(self) -> Self:
        if not self.requests and not self.query_kinds:
            msg = "a rate limit names at least one request or query kind"
            raise ValueError(msg)
        _unique(list(self.requests), "requests")
        _unique(list(self.query_kinds), "query_kinds")
        _unique([str(w.seconds) for w in self.windows], "window seconds")
        return self


class SourceManifest(ContractModel):
    """``capability.yaml`` ``sources.<id>`` (ND1): today's ``connector.yaml`` without
    ``requests``, ``actions`` and ``queries``. The source's notebooks declare the requests."""

    product: str = Field(min_length=1, max_length=100)
    capabilities: list[Capability] = Field(
        min_length=1,
        max_length=len(Capability),
        description="Every capability it serves; the folder it is in is its home (NB2).",
    )
    auth: SourceAuth
    headers: dict[HeaderName, str] = Field(default_factory=dict, max_length=20)
    base_paths: SourceBasePaths
    health: RequestName | None = Field(
        default=None,
        description="The declared request the broker sends directly as the health check, "
        "without a notebook (ND7).",
    )
    limits: SourceLimits = Field(default_factory=SourceLimits)
    rate_limits: dict[Slug, SourceRateLimit] = Field(
        default_factory=dict,
        max_length=MAX_RATE_LIMITS,
        description="The product's published rate limits by budget name (NB-094); a request "
        "or query kind without one has no declared limit.",
    )

    @model_validator(mode="after")
    def _unique_capabilities(self) -> Self:
        _unique([c.value for c in self.capabilities], "capabilities")
        return self

    @model_validator(mode="after")
    def _one_budget(self) -> Self:
        requests = [r for limit in self.rate_limits.values() for r in limit.requests]
        kinds = [k for limit in self.rate_limits.values() for k in limit.query_kinds]
        _unique(requests, "rate limit requests (one budget per request)")
        _unique(kinds, "rate limit query kinds (one budget per query kind)")
        return self


class CapabilityManifest(ContractModel):
    """``capabilities/<capability>/capability.yaml`` (ADR 0021 section 2, ND1): the owner
    team, the step providers, the datasets of the contract it implements and the manifests
    of its home sources."""

    schema_version: int = Field(ge=1, le=1)
    capability: Capability
    owner_group_id: GroupId | None = Field(
        default=None,
        description=(
            "The owner team (K5, ADR 0024): an assignment group of this capability or the "
            "configured owner group. It approves once a promoted version declares it."
        ),
    )
    step_providers: dict[Step, ProviderId] = Field(default_factory=dict, max_length=len(Step))
    datasets: list[str] = Field(
        default_factory=list,
        max_length=32,
        description="The Gold datasets of the code contract this folder implements.",
    )
    sources: dict[ConnectorId, SourceManifest] = Field(default_factory=dict, max_length=MAX_SOURCES)

    @model_validator(mode="after")
    def _home(self) -> Self:
        _unique(self.datasets, "datasets")
        for source_id, source in self.sources.items():
            if self.capability not in source.capabilities:
                msg = f"source {source_id} serves the capability of its home folder"
                raise ValueError(msg)
        if self.capability is Capability.ORCHESTRATION and (self.sources or self.datasets):
            msg = "orchestration has no sources and no datasets"
            raise ValueError(msg)
        return self


class NotebookVersionStatus(StrEnum):
    """As ``ConnectorVersionStatus``; for the flow kinds ``validated`` is a flow's
    ``tested`` (the test passed at 100 %)."""

    DRAFT = "draft"
    INVALID = "invalid"
    VALIDATED = "validated"
    IN_TEST = "in_test"
    IN_PROD = "in_prod"
    DEGRADED = "degraded"
    RETIRED = "retired"


IN_PROD_STATUSES: Final = frozenset({NotebookVersionStatus.IN_PROD, NotebookVersionStatus.DEGRADED})
_ENVIRONMENT_OF_STATUS: Final = {
    NotebookVersionStatus.DRAFT: FlowEnvironment.NONE,
    NotebookVersionStatus.INVALID: FlowEnvironment.NONE,
    NotebookVersionStatus.VALIDATED: FlowEnvironment.NONE,
    NotebookVersionStatus.IN_TEST: FlowEnvironment.TEST,
    NotebookVersionStatus.IN_PROD: FlowEnvironment.PROD,
    NotebookVersionStatus.DEGRADED: FlowEnvironment.PROD,
    NotebookVersionStatus.RETIRED: FlowEnvironment.NONE,
}


class NotebookVersionOrigin(StrEnum):
    COMMIT = "commit"
    BASELINE = "baseline"
    """The shipped notebook, activated on a fresh database (``notebook.baseline_activated``)."""
    UPGRADE = "upgrade"
    """A generated notebook proposed as the next version of a PROD connector or flow
    (``notebook.upgrade_proposed``), through the gate."""


class AssistantId(StrEnum):
    """An AI assistant a person used while authoring (ADR 0022 E5). Never an author: the
    person who accepted its edits is the author and stays accountable."""

    CLAUDE = "claude"


MAX_ASSISTANTS: Final = 4


class NotebookVersion(ContractModel):
    """One git commit of a notebook: its file, its test and its declarations by hash."""

    notebook_id: NotebookId
    version: int = Field(ge=1)
    origin: NotebookVersionOrigin = NotebookVersionOrigin.COMMIT
    commit_sha: CommitSha
    path: NotebookPath
    notebook_sha256: Sha256Hex
    test_sha256: Sha256Hex | None = Field(default=None, description="Absent before the test ran.")
    requests_sha256: Sha256Hex | None = Field(
        default=None, description="The canonical declared requests (Bronze and Act kinds)."
    )
    manifest_sha256: Sha256Hex | None = Field(
        default=None, description="The source's manifest in ``capability.yaml`` at the commit."
    )
    code_sha256: Sha256Hex | None = Field(
        default=None, description="Act notebooks: the code cells, bound into owner approvals."
    )
    test_report: FlowTestReport | None = None
    author: UserId
    committed_at: AwareDatetime
    status: NotebookVersionStatus
    environment: FlowEnvironment = FlowEnvironment.NONE
    justification: Justification | None = Field(
        default=None, description="Given at deploy-test; mandatory from TEST on (BD-001)."
    )
    deployed_by: UserId | None = None
    deployed_at: AwareDatetime | None = None
    promoted_by: UserId | None = None
    promoted_at: AwareDatetime | None = None
    degraded_at: AwareDatetime | None = None
    restored_by: UserId | None = None
    restored_at: AwareDatetime | None = None
    owner_approval_required: bool = False
    moved_from_path: str | None = Field(
        default=None,
        max_length=200,
        pattern=r"^(flows|connectors)/[a-z0-9][a-z0-9_-]{0,63}/[a-z0-9_./-]{1,100}$",
        description="Read only: the file this version's history came from (ND13).",
        json_schema_extra={"readOnly": True},
    )
    legacy_flow_id: Slug | None = Field(
        default=None,
        description="Read only: the ``flows`` row whose history it continues (ND13).",
        json_schema_extra={"readOnly": True},
    )
    legacy_connector_id: ConnectorId | None = Field(
        default=None,
        description="Read only: the connector definition whose versions it continues (ND13).",
        json_schema_extra={"readOnly": True},
    )
    assisted_by: list[AssistantId] = Field(
        default_factory=list,
        max_length=MAX_ASSISTANTS,
        description=(
            "Read only: the assistants named by an ``Assisted-by:`` trailer of the version's "
            'commits (ADR 0022 E5), shown as "Claude assisted". The author is still the '
            "person; four-eyes is unchanged."
        ),
        json_schema_extra={"readOnly": True},
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _unique(list(self.assisted_by), "assisted_by")
        _together(self.deployed_by, self.deployed_at, "deployed_by and deployed_at")
        _together(self.promoted_by, self.promoted_at, "promoted_by and promoted_at")
        _together(self.restored_by, self.restored_at, "restored_by and restored_at")
        if self.promoted_by is not None and self.promoted_by in (self.author, self.deployed_by):
            msg = "neither the author nor the deployer promotes a version"
            raise ValueError(msg)
        if self.environment is not _ENVIRONMENT_OF_STATUS[self.status]:
            msg = f"a {self.status.value} version is deployed to {self.environment.value}"
            raise ValueError(msg)
        baseline = self.origin is NotebookVersionOrigin.BASELINE
        if baseline and (self.deployed_by is not None or self.promoted_by is not None):
            msg = "the baseline is activated by KNOTS, never deployed or promoted"
            raise ValueError(msg)
        tested = self.test_report is not None and self.test_report.sufficient
        if (
            self.status in (NotebookVersionStatus.IN_TEST, *IN_PROD_STATUSES)
            and not baseline
            and not (tested and self.justification is not None and self.deployed_by is not None)
        ):
            msg = "a version in TEST or PROD was tested at 100 % and deployed with a justification"
            raise ValueError(msg)
        if self.status in IN_PROD_STATUSES and not baseline and self.promoted_by is None:
            msg = "a version in PROD names who promoted it"
            raise ValueError(msg)
        if (self.status is NotebookVersionStatus.DEGRADED) and self.degraded_at is None:
            msg = "a degraded version says when"
            raise ValueError(msg)
        if self.legacy_flow_id is not None and self.legacy_connector_id is not None:
            msg = "a notebook continues a flow or a connector, not both"
            raise ValueError(msg)
        if self.notebook_id.split("/", 1)[1] != self.path.rsplit("/", 1)[1].removesuffix(".ipynb"):
            msg = "the path is the notebook's file"
            raise ValueError(msg)
        return self


class Notebook(ContractModel):
    """``getNotebook``: a notebook with its versions."""

    id: NotebookId
    capability: Capability
    stem: NotebookStem
    kind: NotebookKind
    layer: FlowLayer | None = Field(
        default=None,
        description="Read only: derived from the kind (``KIND_LAYERS``); absent for Act.",
        json_schema_extra={"readOnly": True},
    )
    path: NotebookPath
    source_id: ConnectorId | None = None
    decision_point: DecisionPoint | None = None
    action_id: ActionId | None = None
    description: str = Field(default="", max_length=2000)
    enabled: bool = Field(description="On: PROD runs the promoted version.")
    test_version: int | None = Field(default=None, ge=1)
    prod_version: int | None = Field(default=None, ge=1)
    rollback_version: int | None = Field(default=None, ge=1)
    stopped: bool = Field(
        default=False, description="Its source is stopped (Bronze, requests and Act kinds)."
    )
    versions: list[NotebookVersion] = Field(default_factory=list, max_length=MAX_VERSIONS)
    legacy_flow_id: Slug | None = Field(
        default=None, json_schema_extra={"readOnly": True}, description="Read only (ND13)."
    )
    legacy_connector_id: ConnectorId | None = Field(
        default=None, json_schema_extra={"readOnly": True}, description="Read only (ND13)."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.id != notebook_id(self.capability, self.stem):
            msg = "the id is <capability>/<stem>"
            raise ValueError(msg)
        if self.path != notebook_path(self.capability, self.stem):
            msg = "the path is capabilities/<capability>/<folder>/<stem>.ipynb"
            raise ValueError(msg)
        if kind_of_stem(self.stem) is not self.kind:
            msg = "the file prefix says the kind"
            raise ValueError(msg)
        if self.layer is not KIND_LAYERS[self.kind]:
            msg = "the layer is derived from the kind"
            raise ValueError(msg)
        if (self.kind in SOURCE_KINDS) != (self.source_id is not None) and (
            self.kind is not NotebookKind.ENRICH
        ):
            msg = "a Bronze, Silver or Act notebook, and only those, names its source"
            raise ValueError(msg)
        if (self.kind is NotebookKind.DECIDE) != (self.decision_point is not None):
            msg = "a Decide notebook, and only a Decide notebook, names its decision point"
            raise ValueError(msg)
        if (self.kind is NotebookKind.ACT) != (self.action_id is not None):
            msg = "an Act notebook, and only an Act notebook, names its action"
            raise ValueError(msg)
        if self.stopped and self.kind not in REQUEST_KINDS:
            msg = "only a notebook that sends requests is stopped with its source"
            raise ValueError(msg)
        if self.legacy_flow_id is not None and self.legacy_connector_id is not None:
            msg = "a notebook continues a flow or a connector, not both"
            raise ValueError(msg)
        numbers = [v.version for v in self.versions]
        if numbers != sorted(set(numbers)) or any(v.notebook_id != self.id for v in self.versions):
            msg = "versions are this notebook's, unique and in ascending order"
            raise ValueError(msg)
        for environment, statuses, pointer in (
            ("TEST", frozenset({NotebookVersionStatus.IN_TEST}), self.test_version),
            ("PROD", IN_PROD_STATUSES, self.prod_version),
        ):
            deployed = [v.version for v in self.versions if v.status in statuses]
            if deployed != ([] if pointer is None else [pointer]):
                msg = f"exactly the version in {environment} is named, and at most one"
                raise ValueError(msg)
        if self.enabled and self.prod_version is None:
            msg = "an enabled notebook has a version in PROD"
            raise ValueError(msg)
        return self

    @model_validator(mode="before")
    @classmethod
    def _derive_layer(cls, data: object) -> object:
        if not isinstance(data, dict) or data.get("layer") is not None:
            return data
        kind = data.get("kind")
        try:
            layer = KIND_LAYERS[NotebookKind(kind)] if isinstance(kind, str) else None
        except ValueError:
            return data
        return {**data, "layer": layer}


class NotebookVersionDetail(ContractModel):
    """``getNotebookVersion``: a version as reviewers read it: the notebook rendered read
    only, its declarations and its test."""

    version: NotebookVersion
    meta: NotebookMeta
    notebook: RenderedNotebook
    test_source: str = Field(default="", max_length=200_000, description="Plain text.")

    @model_validator(mode="after")
    def _same(self) -> Self:
        if self.notebook.notebook_sha256 != self.version.notebook_sha256:
            msg = "the rendered notebook is the version's"
            raise ValueError(msg)
        if self.version.notebook_id.split("/", 1)[0] != self.meta.capability.value:
            msg = "the declarations are of the notebook's capability"
            raise ValueError(msg)
        return self


class NotebookVersionRef(ContractModel):
    notebook_id: NotebookId
    version: int = Field(ge=1)
    commit_sha: CommitSha


class NotebookRefusal(StrEnum):
    """Why the sync, the runtime or a life cycle step other than the promotion refused: the
    409, 403 or 404 ``details.reason`` of the notebook routes and the codes of the SDK, the
    broker, the stores and the kernel host (NB-010 to NB-017). The promotion's codes are
    :class:`NotebookGateRefusal`."""

    KIND_MISMATCH = "kind_mismatch"
    """A sync refusal (NB-011, NB-015): the file prefix and ``metadata.knots.kind`` disagree."""
    SOURCE_HOMED_TWICE = "source_homed_twice"
    REQUEST_CONFLICT = "request_conflict"
    """Two notebooks of one source declare one request name differently (ND1)."""
    WRITE_IN_READ_MODE = "write_in_read_mode"
    """A Bronze notebook declares a request with a non-read effect (CG6)."""
    OUTPUT_UNDECLARED = "output_undeclared"
    GOLD_OUTPUT_OUTSIDE_CONTRACT = "gold_output_outside_contract"
    SCENARIO_REMOVED = "scenario_removed"
    FOLDER_RULES = "folder_rules"
    """A file, size, link or folder outside ND14's rules."""
    REQUEST_UNDECLARED = "request_undeclared"
    """A runtime refusal (NB-010, NB-012, NB-013, NB-014)."""
    REQUEST_NAME_NOT_LITERAL = "request_name_not_literal"
    INPUT_UNDECLARED = "input_undeclared"
    CURSOR_AHEAD = "cursor_ahead"
    """``knots.advance(to)`` beyond the newest cursor value the tick sealed (ND5)."""
    ANSWER_REF_UNKNOWN = "answer_ref_unknown"
    """A requests notebook's answer cites an item it was not given (ND8)."""
    SEAL_FAILED = "seal_failed"
    KERNEL_BUSY = "kernel_busy"
    NO_RULE = "no_rule"
    """A life cycle refusal, as in ``ConnectorRefusal`` (NB-015)."""
    WRONG_RESOURCE = "wrong_resource"
    NOT_IN_TEST = "not_in_test"
    NOT_IN_PROD = "not_in_prod"
    HASH_MISMATCH = "hash_mismatch"
    OWNER_APPROVAL_NOT_REQUIRED = "owner_approval_not_required"
    OWNER_NOT_IN_TEAM = "owner_not_in_team"
    OWNER_CONFLICT = "owner_conflict"
    OWNER_TEAM_MISSING = "owner_team_missing"
    """No owner team in force, or the version's ``capability.yaml`` declares none (ADR 0024)."""
    OWNER_TEAM_UNKNOWN = "owner_team_unknown"
    """The owner team is neither an assignment group of the capability nor the configured
    owner group (ADR 0024 O2)."""
    NOT_DEGRADED = "not_degraded"
    NO_PREVIOUS_VERSION = "no_previous_version"
    NOT_IMMEDIATE_PREDECESSOR = "not_immediate_predecessor"
    VERSION_MISMATCH = "version_mismatch"
    RESTORE_BLOCKED = "restore_blocked"
    PREVIOUS_FAILS_CHECKS = "previous_fails_checks"
    ALREADY_STOPPED = "already_stopped"
    NOT_STOPPED = "not_stopped"
    STOP_MISMATCH = "stop_mismatch"
    SAME_PERSON = "same_person"
    """Who stopped a source does not resume it; who requested an equivalence run does not
    switch on it (K18, ND11)."""
    JUSTIFICATION_MISSING = "justification_missing"
    EQUIVALENCE_MISSING = "equivalence_missing"
    """A refusal of the capability switch (ND11, NB-002)."""
    EQUIVALENCE_STALE = "equivalence_stale"
    """The equivalence run is older than 24 h or of another Gold version."""
    EQUIVALENCE_FAILED = "equivalence_failed"
    ALREADY_IN_MODE = "already_in_mode"
    NO_CONTRACT = "no_contract"
    """``orchestration`` has no Gold, so no switch."""
    MOVED_TO_NOTEBOOKS = "moved_to_notebooks"
    """A mutating flow or connector route after the cut-over (NB-060, ND16)."""
    WAIVER_NOT_APPLICABLE = "waiver_not_applicable"
    """The read shadow waiver (AN-048, ADR 0018 K7 amendment of 2026-11-20): only a Bronze
    intake or requests version in TEST against a PROD version has a read shadow to waive;
    never the plan shadow or any other check."""
    ENDPOINT_UNCHANGED = "endpoint_unchanged"
    """The candidate reads at PROD's endpoint (instance URL and API root): its shadow runs."""
    WAIVER_EXISTS = "waiver_exists"
    """The version has an open or approved waiver of this deployment already."""
    WAIVER_STALE = "waiver_stale"
    """PROD, the deployment or the endpoint pair changed since the request: a new one."""
    WAIVER_DECIDED = "waiver_decided"
    OWN_WAIVER_REQUEST = "own_waiver_request"
    """Who requested a waiver neither decides it nor promotes on it (NFR-05)."""
    OWN_COMMIT = "own_commit"
    OWN_CONTRIBUTION = "own_contribution"
    OWN_DEPLOYMENT = "own_deployment"
    PROMOTER_NOT_ADMIN = "promoter_not_admin"
    AUTHOR_NOT_ADMIN = "author_not_admin"
    """The promotion's four eyes for the waiver's approver (the gate's codes)."""


class NotebookSyncRefused(ContractModel):
    """One file the sync did not register: its path and the reason code, never content."""

    path: str = Field(max_length=200, pattern=r"^capabilities/[a-z0-9_./-]{1,180}$")
    reason: NotebookRefusal
    request_names: list[RequestName] = Field(default_factory=list, max_length=MAX_REQUESTS)
    datasets: list[DatasetRef] = Field(default_factory=list, max_length=32)


class NotebookSyncResult(ContractModel):
    """``syncNotebooks``: new commits of ``capabilities/`` registered as versions."""

    synced_at: AwareDatetime
    head_commit_sha: CommitSha
    registered: list[NotebookVersionRef] = Field(default_factory=list, max_length=500)
    refused: list[NotebookSyncRefused] = Field(default_factory=list, max_length=500)


class NotebookGateCheckName(StrEnum):
    """Every check of the notebook gate, in the order the page shows them. Which apply
    depends on the kind (:data:`GATE_CHECKS`)."""

    UNIT_TEST = "unit_test"
    """``tests/test_<stem>.py`` passes at 100 % line coverage of every code cell."""
    SCHEMA = "schema"
    """The declared requests compile with the manifest (ND1)."""
    KINDS = "kinds"
    GUARDRAILS = "guardrails"
    REPLAY = "replay"
    READ_PURITY = "read_purity"
    TEST_RUN = "test_run"
    """The version is in TEST with the reviewed hashes and its TEST pipeline passed."""
    SCENARIOS = "scenarios"
    """Connector scenarios (Bronze, requests, Act, with target confinement and idempotency
    for Act) or flow scenarios (Silver, Gold, Decide, Enrich)."""
    SHADOW = "shadow"
    EQUIVALENCE = "equivalence"
    """Gold: the switch's equivalence of consumers' output (new)."""
    DEPENDENCIES = "dependencies"
    """Act: ``action_in_use``, ``automation_risk_raised``."""
    OWNER_APPROVAL = "owner_approval"
    LINT = "lint"
    """No blocking lint finding of the notebook without an approved, unexpired waiver
    (AN-071); warnings never block."""
    FOUR_EYES = "four_eyes"
    JUSTIFICATION = "justification"


N = NotebookGateCheckName
_REQUEST_CHECKS: Final = (N.SCHEMA, N.KINDS, N.GUARDRAILS, N.REPLAY, N.READ_PURITY)
_CLOSING: Final = (N.LINT, N.FOUR_EYES, N.JUSTIFICATION)
GATE_CHECKS: Final[dict[NotebookKind, tuple[NotebookGateCheckName, ...]]] = {
    NotebookKind.BRONZE_INTAKE: (
        N.UNIT_TEST,
        *_REQUEST_CHECKS,
        N.TEST_RUN,
        N.SCENARIOS,
        N.SHADOW,
        N.OWNER_APPROVAL,
        *_CLOSING,
    ),
    NotebookKind.BRONZE_REQUESTS: (
        N.UNIT_TEST,
        *_REQUEST_CHECKS,
        N.TEST_RUN,
        N.SCENARIOS,
        N.SHADOW,
        N.OWNER_APPROVAL,
        *_CLOSING,
    ),
    NotebookKind.SILVER: (N.UNIT_TEST, N.TEST_RUN, N.SCENARIOS, N.SHADOW, *_CLOSING),
    NotebookKind.GOLD: (N.UNIT_TEST, N.TEST_RUN, N.SCENARIOS, N.SHADOW, N.EQUIVALENCE, *_CLOSING),
    NotebookKind.DECIDE: (N.UNIT_TEST, N.TEST_RUN, N.SCENARIOS, N.SHADOW, *_CLOSING),
    NotebookKind.ACT: (
        N.UNIT_TEST,
        *_REQUEST_CHECKS,
        N.TEST_RUN,
        N.SCENARIOS,
        N.SHADOW,
        N.DEPENDENCIES,
        N.OWNER_APPROVAL,
        *_CLOSING,
    ),
    NotebookKind.ENRICH: (N.UNIT_TEST, N.TEST_RUN, N.SCENARIOS, N.SHADOW, *_CLOSING),
}
"""The checks of every kind, in order (``docs/history/notebooks/NOTEBOOKS_BACKLOG.md`` section 5).
Every kind keeps every check it had as a flow or a connector; ``equivalence`` and
``justification`` for the flow kinds are new, and ``lint`` for every kind (AN-071)."""


class NotebookShadowKind(StrEnum):
    READ = "read"
    """Bronze intake: the candidate's items against PROD's, by id, at least 3 reviewed ticks."""
    REQUEST = "request"
    """Bronze requests (new): a sample of PROD's queries, by item id, at least 3 calls."""
    RECORD = "record"
    """Silver, Gold and Enrich: records against PROD's, at least 3 batches or runs."""
    DECISION = "decision"
    PLAN = "plan"
    """Act: requests planned on PROD's redacted responses, compared, never sent (ND9)."""


SHADOW_KINDS: Final[dict[NotebookKind, NotebookShadowKind]] = {
    NotebookKind.BRONZE_INTAKE: NotebookShadowKind.READ,
    NotebookKind.BRONZE_REQUESTS: NotebookShadowKind.REQUEST,
    NotebookKind.SILVER: NotebookShadowKind.RECORD,
    NotebookKind.GOLD: NotebookShadowKind.RECORD,
    NotebookKind.DECIDE: NotebookShadowKind.DECISION,
    NotebookKind.ACT: NotebookShadowKind.PLAN,
    NotebookKind.ENRICH: NotebookShadowKind.RECORD,
}


class NotebookGateRefusal(StrEnum):
    """Why a gate check failed: every value of ``PromotionRefusal`` and of
    ``ConnectorGateRefusal`` unchanged (a test checks it), plus the new ones."""

    TEST_INSUFFICIENT = "test_insufficient"
    TEST_RUN_MISSING = "test_run_missing"
    NOT_IN_TEST = "not_in_test"
    HASH_MISMATCH = "hash_mismatch"
    SCENARIOS_MISSING = "scenarios_missing"
    SCENARIOS_FAILED = "scenarios_failed"
    SHADOW_INSUFFICIENT = "shadow_insufficient"
    SHADOW_NOT_REVIEWED = "shadow_not_reviewed"
    OWN_COMMIT = "own_commit"
    OWN_DEPLOYMENT = "own_deployment"
    AUTHOR_NOT_ADMIN = "author_not_admin"
    NO_RULE = "no_rule"
    WRONG_RESOURCE = "wrong_resource"
    NOT_VALIDATED = "not_validated"
    NOT_PROMOTABLE = "not_promotable"
    KINDS_MISSING = "kinds_missing"
    KINDS_FAILED = "kinds_failed"
    GUARDRAILS_MISSING = "guardrails_missing"
    GUARDRAILS_FAILED = "guardrails_failed"
    REPLAY_MISSING = "replay_missing"
    REPLAY_FAILED = "replay_failed"
    COVERAGE_INSUFFICIENT = "coverage_insufficient"
    PURITY_MISSING = "purity_missing"
    PURITY_FAILED = "purity_failed"
    SHADOW_MISSING_UNCONFIRMED = "shadow_missing_unconfirmed"
    PLAN_SHADOW_NOT_REVIEWED = "plan_shadow_not_reviewed"
    ACTION_IN_USE = "action_in_use"
    AUTOMATION_RISK_RAISED = "automation_risk_raised"
    OWNER_APPROVAL_MISSING = "owner_approval_missing"
    OWNER_APPROVAL_STALE = "owner_approval_stale"
    OWNER_NOT_IN_TEAM = "owner_not_in_team"
    OWNER_CONFLICT = "owner_conflict"
    OWN_CONTRIBUTION = "own_contribution"
    PROMOTER_NOT_ADMIN = "promoter_not_admin"
    JUSTIFICATION_MISSING = "justification_missing"
    EQUIVALENCE_MISSING = "equivalence_missing"
    """Gold: no passing equivalence run of this version against the consumers' output."""
    REQUEST_CONFLICT = "request_conflict"
    """Another notebook of the source declares one of its request names differently."""
    OUTPUT_UNDECLARED = "output_undeclared"
    """A TEST run or shadow emitted a dataset the notebook does not declare."""
    CURSOR_AHEAD = "cursor_ahead"
    """A TEST run or shadow tick proposed a cursor beyond what it sealed."""
    OWNER_TEAM_MISSING = "owner_team_missing"
    """No owner team in force, or the version's ``capability.yaml`` declares none (NB-093, ADR
    0024)."""
    OWNER_TEAM_UNKNOWN = "owner_team_unknown"
    """The owner team is neither an assignment group of the capability nor the configured
    owner group."""
    SHADOW_WAIVER_STALE = "shadow_waiver_stale"
    """The approved read shadow waiver (AN-048) no longer binds: PROD, the deployment or the
    endpoint pair changed after it was requested. The shadow is required again."""
    OWN_WAIVER_REQUEST = "own_waiver_request"
    """The promoter requested the waiver the shadow or lint check passes on (NFR-05)."""
    LINT_BLOCKING = "lint_blocking"
    """A blocking lint finding has no approved, unexpired waiver (AN-071)."""
    LINT_UNAVAILABLE = "lint_unavailable"
    """The notebook could not be read: refused (fail closed)."""
    LINT_CONFIG_UNAVAILABLE = "lint_config_unavailable"
    """The bank's own lint rules (the ``lint`` domain, AN-074) cannot load: every promotion
    is refused (fail closed)."""


GATE_REFUSALS_INHERITED: Final = frozenset(
    {r.value for r in PromotionRefusal} | {r.value for r in ConnectorGateRefusal}
)
"""Every refusal the gate keeps unchanged from the flow and connector gates."""


SHADOW_WAIVER_KINDS: Final = frozenset({NotebookKind.BRONZE_INTAKE, NotebookKind.BRONZE_REQUESTS})
"""The kinds whose read or request shadow may be waived. Never the plan (write) shadow of an
Act notebook, never a flow kind's record or decision shadow, never any other check."""
MIN_WAIVER_TEXT: Final = 20
MAX_WAIVER_TEXT: Final = 2000
MAX_WAIVERS: Final = 50
_WAIVER_TEXT_RE: Final = re.compile(r"^[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f]*$")


def _waiver_text(value: str) -> str:
    """Markdown: lines and tabs, no other control character (checked here, not as a schema
    ``pattern``, so the zod schemas carry no control-character expression)."""
    if _WAIVER_TEXT_RE.match(value) is None:
        msg = "Markdown without control characters other than line breaks and tabs"
        raise ValueError(msg)
    return value


def waiver_text_valid(value: str | None) -> bool:
    """``value`` is a valid :data:`WaiverText` as stored: trimmed, 20 to 2000 characters, no
    control character but line breaks and tabs. The policy repeats the contract's rule."""
    return (
        value is not None
        and value == value.strip()
        and MIN_WAIVER_TEXT <= len(value) <= MAX_WAIVER_TEXT
        and _WAIVER_TEXT_RE.match(value) is not None
    )


WaiverText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, min_length=MIN_WAIVER_TEXT, max_length=MAX_WAIVER_TEXT
    ),
    AfterValidator(_waiver_text),
    Field(
        description="Markdown, 20 to 2000 characters. Rendered sanitised (markdown-it with "
        "HTML disabled, then nh3; DOMPurify again in the browser), never logged; the audit "
        "record carries its SHA-256 only."
    ),
]


class ShadowWaiverStatus(StrEnum):
    REQUESTED = "requested"
    APPROVED = "approved"
    REJECTED = "rejected"


class ShadowWaiverDecisionKind(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"


class ShadowWaiverEndpoints(ContractModel):
    """The endpoint pair a waiver compares: PROD's (the instance in force and PROD's API
    root) and the candidate's (the instance of the ``connectors`` version in TEST, else
    PROD's, and the version's API root), as SHA-256 of their canonical form. The values
    stay in the configuration and the compiled definitions."""

    prod_sha256: Sha256Hex
    candidate_sha256: Sha256Hex
    api_root_changed: bool
    instance_changed: bool

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        changed = self.api_root_changed or self.instance_changed
        if changed == (self.prod_sha256 == self.candidate_sha256):
            msg = "the endpoints differ exactly when the API root or the instance changed"
            raise ValueError(msg)
        return self


class ShadowWaiverEligibility(ContractModel):
    """Whether the version's shadow may be waived now, and the pair a request binds to."""

    applicable: bool
    refusal: NotebookRefusal | None = None
    prod_version: int | None = Field(default=None, ge=1)
    endpoints: ShadowWaiverEndpoints | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.applicable == (self.refusal is not None):
            msg = "a waiver that is not applicable, and only such, names its refusal"
            raise ValueError(msg)
        if self.applicable and (self.prod_version is None or self.endpoints is None):
            msg = "an applicable waiver names the PROD version and the endpoint pair"
            raise ValueError(msg)
        return self


class ShadowWaiverRequest(ContractModel):
    """``requestNotebookShadowWaiver`` (``notebook.deploy``): the reason, and the PROD version
    and endpoint pair the requester saw, so a stale view requests nothing."""

    reason: WaiverText
    prod_version: int = Field(ge=1)
    prod_endpoint_sha256: Sha256Hex
    candidate_endpoint_sha256: Sha256Hex


class ShadowWaiverDecision(ContractModel):
    """``decideNotebookShadowWaiver`` (``notebook.promote``, the promotion's four eyes, never
    the requester): approve or reject, with a note."""

    decision: ShadowWaiverDecisionKind
    note: WaiverText


class ShadowWaiver(ContractModel):
    """One waiver of a version's read or request shadow, as the version page and the
    evidence show it: "read shadow waived" with the reason and both people, never
    "passed"."""

    id: Uuid
    notebook_id: NotebookId
    version: int = Field(ge=1)
    shadow_kind: NotebookShadowKind
    prod_version: int = Field(ge=1)
    endpoints: ShadowWaiverEndpoints
    status: ShadowWaiverStatus
    requested_by: UserId
    requested_at: AwareDatetime
    reason: str = Field(max_length=MAX_WAIVER_TEXT, description="Markdown source.")
    reason_html: str = Field(description="Server-rendered, sanitised HTML of the reason.")
    decided_by: UserId | None = None
    decided_at: AwareDatetime | None = None
    decision_note: str = Field(default="", max_length=MAX_WAIVER_TEXT)
    decision_note_html: str = ""
    binding: bool | None = Field(
        default=None,
        description="Whether it binds the version in TEST now (the same deployment, PROD "
        "version and endpoint pair). Absent in the evidence, where the promotion's gate "
        "names the waiver its shadow check passed on.",
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        decided = self.status is not ShadowWaiverStatus.REQUESTED
        if decided != (self.decided_by is not None) or decided != (self.decided_at is not None):
            msg = "a decided waiver, and only such, names who decided and when"
            raise ValueError(msg)
        if self.decided_by is not None and self.decided_by == self.requested_by:
            msg = "the requester never decides the waiver (NFR-05)"
            raise ValueError(msg)
        if self.shadow_kind not in (NotebookShadowKind.READ, NotebookShadowKind.REQUEST):
            msg = "only a read or request shadow is waived"
            raise ValueError(msg)
        return self


class ShadowWaivers(ContractModel):
    """``listNotebookShadowWaivers``: the version's eligibility and its waivers, newest first
    (the version's history of the waiver: every request and decision)."""

    eligibility: ShadowWaiverEligibility
    waivers: list[ShadowWaiver] = Field(default_factory=list, max_length=MAX_WAIVERS)


class ShadowWaiverRef(ContractModel):
    """The waiver a shadow check passed on, or the stale one it no longer counts."""

    id: Uuid
    requested_by: UserId
    approved_by: UserId
    approved_at: AwareDatetime


class NotebookGateCheck(ContractModel):
    name: NotebookGateCheckName
    passed: bool
    refusal: NotebookGateRefusal | None = None
    waived: bool = Field(
        default=False,
        description="Shadow: no PROD version yet. Owner approval: not required (ADR 0018 K5).",
    )
    test_run_ids: list[Uuid] = Field(default_factory=list, max_length=50)
    failed_test_ids: list[TestId] = Field(default_factory=list, max_length=1000)
    request_names: list[RequestName] = Field(default_factory=list, max_length=MAX_REQUESTS)
    scenario_run_ids: list[Uuid] = Field(default_factory=list, max_length=200)
    scenario_ids_failed: list[ScenarioId] = Field(default_factory=list, max_length=200)
    scenario_ids_missing: list[ScenarioId] = Field(default_factory=list, max_length=200)
    shadow_run_ids: list[Uuid] = Field(default_factory=list, max_length=200)
    shadow_reviewed: int | None = Field(
        default=None, ge=0, description="Reviewed ticks, calls, batches or runs."
    )
    shadow_required: int | None = Field(default=None, ge=1)
    shadow_missing: int | None = Field(default=None, ge=0)
    equivalence_run_id: Uuid | None = None
    dependencies: list[ConnectorDependency] = Field(default_factory=list, max_length=100)
    approval_id: Uuid | None = None
    justification: Justification | None = None
    waiver: ShadowWaiverRef | None = Field(
        default=None,
        description="Shadow (AN-048): the approved waiver the check passes on (shown as "
        '"read shadow waived", never "passed"), or the stale one it no longer counts '
        "(refusal ``shadow_waiver_stale``).",
    )
    lint: LintCheckEvidence | None = Field(
        default=None, description="Lint only: the findings it counted (AN-071)."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        name = self.name
        if self.lint is not None and name is not N.LINT:
            msg = "lint evidence belongs to the lint check"
            raise ValueError(msg)
        if self.passed == (self.refusal is not None):
            msg = "a failed check, and only a failed check, names its refusal"
            raise ValueError(msg)
        if self.waived and (name not in (N.SHADOW, N.OWNER_APPROVAL) or not self.passed):
            msg = "only a passed shadow or owner approval check is waived"
            raise ValueError(msg)
        if self.waiver is not None and (
            name is not N.SHADOW
            or self.waived
            or not (self.passed or self.refusal is NotebookGateRefusal.SHADOW_WAIVER_STALE)
        ):
            msg = "a waiver belongs to a shadow check that passed on it or names it stale"
            raise ValueError(msg)
        evidence: list[tuple[bool, tuple[NotebookGateCheckName, ...], str]] = [
            (
                bool(self.test_run_ids or self.failed_test_ids),
                (N.UNIT_TEST, N.GUARDRAILS, N.REPLAY),
                "test runs",
            ),
            (bool(self.request_names), (N.READ_PURITY, N.SCHEMA), "request names"),
            (
                bool(
                    self.scenario_run_ids or self.scenario_ids_failed or self.scenario_ids_missing
                ),
                (N.READ_PURITY, N.SCENARIOS),
                "scenario runs",
            ),
            (
                bool(self.shadow_run_ids)
                or self.shadow_reviewed is not None
                or self.shadow_required is not None
                or self.shadow_missing is not None,
                (N.SHADOW,),
                "shadow evidence",
            ),
            (self.equivalence_run_id is not None, (N.EQUIVALENCE,), "the equivalence run"),
            (bool(self.dependencies), (N.DEPENDENCIES,), "dependencies"),
            (self.approval_id is not None, (N.OWNER_APPROVAL,), "the approval"),
            (self.justification is not None, (N.JUSTIFICATION,), "the justification"),
        ]
        for present, checks, what in evidence:
            if present and name not in checks:
                msg = f"{what} belong to another check"
                raise ValueError(msg)
        if name is N.DEPENDENCIES and self.passed == bool(self.dependencies):
            msg = "the dependencies check fails exactly when it lists a dependency"
            raise ValueError(msg)
        return self


class NotebookPromotionGate(ContractModel):
    """``getNotebookPromotionGate``: the checklist of one version for the caller, the
    kind's checks in order (:data:`GATE_CHECKS`), each with its evidence.
    ``promoteNotebookVersionToProd`` answers 409 ``conflict`` with ``details.gate`` when
    ``allowed`` is false, or 403 for four-eyes reasons."""

    notebook_id: NotebookId
    kind: NotebookKind
    version: int = Field(ge=1)
    commit_sha: CommitSha
    notebook_sha256: Sha256Hex
    requests_sha256: Sha256Hex | None = None
    allowed: bool
    checks: list[NotebookGateCheck] = Field(min_length=1, max_length=len(NotebookGateCheckName))
    owner_approval_required: bool
    shadow_kind: NotebookShadowKind
    shadow_required: int = Field(default=DEFAULT_SHADOW_REQUIRED, ge=1)
    evaluated_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if tuple(c.name for c in self.checks) != GATE_CHECKS[self.kind]:
            msg = "the kind's checks, each exactly once, in order"
            raise ValueError(msg)
        if self.allowed != all(c.passed for c in self.checks):
            msg = "allowed exactly when every check passed"
            raise ValueError(msg)
        if self.shadow_kind is not SHADOW_KINDS[self.kind]:
            msg = "the shadow is the kind's"
            raise ValueError(msg)
        if (self.kind in REQUEST_KINDS) != (self.requests_sha256 is not None):
            msg = "a notebook that declares requests, and only such, names their hash"
            raise ValueError(msg)
        if self.kind is NotebookKind.ACT and not self.owner_approval_required:
            msg = "every change of an Act notebook needs owner approval (ADR 0021 section 6)"
            raise ValueError(msg)
        owner = next((c for c in self.checks if c.name is N.OWNER_APPROVAL), None)
        if owner is not None and owner.waived and self.owner_approval_required:
            msg = "the owner approval is waived only when it is not required"
            raise ValueError(msg)
        return self


class NotebookDeploy(ContractModel):
    """Deploy a version to TEST (``notebook.deploy``). The commit and the notebook hash are
    named again, so a stale view deploys nothing."""

    commit_sha: CommitSha
    notebook_sha256: Sha256Hex
    justification: Justification
    note: str = Field(default="", max_length=MAX_NOTE)


class NotebookOwnerApprove(ContractModel):
    """The owner team's approval (ADR 0018 K5, ADR 0021 section 6): binds to the version's
    hashes; a new commit is a new version without approvals."""

    notebook_sha256: Sha256Hex
    requests_sha256: Sha256Hex | None = None
    code_sha256: Sha256Hex | None = None
    justification: Justification
    note: str = Field(default="", max_length=MAX_NOTE)


class NotebookPromote(ContractModel):
    """Promote the version in TEST to PROD (``notebook.promote``): the promoter confirms the
    commit, the hashes and the shadow runs they reviewed."""

    commit_sha: CommitSha
    notebook_sha256: Sha256Hex
    test_sha256: Sha256Hex
    requests_sha256: Sha256Hex | None = None
    reviewed_shadow_run_ids: list[Uuid] = Field(default_factory=list, max_length=200)
    missing_confirmed: bool = Field(
        default=False, description="The promoter confirms the shadow's ``missing`` items."
    )
    equivalence_run_id: Uuid | None = Field(
        default=None, description="Gold: the equivalence run the promoter reviewed."
    )
    justification: Justification
    restore_previous: RestorePrevious
    note: str = Field(default="", max_length=MAX_NOTE)

    @model_validator(mode="after")
    def _unique_runs(self) -> Self:
        _unique(self.reviewed_shadow_run_ids, "reviewed_shadow_run_ids")
        return self


class NotebookMarkDegraded(ContractModel):
    """Mark the PROD version degraded, with a reason (platform admins and SOC leads)."""

    reason: str = Field(min_length=1, max_length=MAX_NOTE)


class NotebookRollback(ContractModel):
    """Roll PROD back from a degraded version to the immediately previous PROD version. The
    versions are named again, so a stale view rolls back nothing."""

    from_version: int = Field(ge=1)
    to_version: int = Field(ge=1)
    justification: Justification

    @model_validator(mode="after")
    def _earlier(self) -> Self:
        if self.to_version >= self.from_version:
            msg = "a rollback returns to an earlier version"
            raise ValueError(msg)
        return self


class SourceStop(ContractModel):
    """Stop every request of a source at once (K18): its intake, requests and Act kernels
    stop, its sections show ``unavailable``. ``platform_admin`` or ``soc_lead``."""

    justification: Justification


class SourceResume(ContractModel):
    """Resume a stopped source: another person than the one who stopped it (K18)."""

    stop_activation_id: Uuid = Field(description="The stop being ended, named again.")
    justification: Justification


class SourceStopStatus(ContractModel):
    """A source's emergency stop, after ``stopSource`` or ``resumeSource``."""

    source_id: ConnectorId
    capability: Capability
    stopped: bool
    stop: ConnectorStopState | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.stopped != (self.stop is not None):
            msg = "a stopped source, and only a stopped source, names its stop"
            raise ValueError(msg)
        return self


class CapabilitySwitchMode(StrEnum):
    """Whether consumers read Gold (ND11). ``legacy`` is the rollback and the default."""

    LEGACY = "legacy"
    GOLD = "gold"


class CapabilitySwitch(ContractModel):
    """Switch a capability's consumers (``capability.switch``, ND11). To ``gold``: a second
    platform admin, not the one who requested the equivalence run, names a passing run of
    the PROD Gold version within 24 h. To ``legacy``: at once, by any platform admin."""

    mode: CapabilitySwitchMode
    gold_version: int | None = Field(default=None, ge=1, description="The PROD Gold version.")
    equivalence_run_id: Uuid | None = None
    justification: Justification

    @model_validator(mode="after")
    def _evidence(self) -> Self:
        gold = self.mode is CapabilitySwitchMode.GOLD
        if gold != (self.equivalence_run_id is not None) or gold != (self.gold_version is not None):
            msg = "a switch to gold, and only to gold, names its Gold version and equivalence run"
            raise ValueError(msg)
        return self


class CapabilitySwitchState(ContractModel):
    """The switch of a capability now (``capability_switches``, append-only)."""

    capability: Capability
    mode: CapabilitySwitchMode
    gold_version: int | None = Field(default=None, ge=1)
    equivalence_run_id: Uuid | None = None
    switched_by: UserId | None = None
    switched_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _together(self.switched_by, self.switched_at, "switched_by and switched_at")
        gold = self.mode is CapabilitySwitchMode.GOLD
        if gold and (
            self.gold_version is None or self.equivalence_run_id is None or self.switched_by is None
        ):
            msg = "a capability on gold names its version, its equivalence run and who switched"
            raise ValueError(msg)
        if not gold and (self.gold_version is not None or self.equivalence_run_id is not None):
            msg = "a capability on legacy names no Gold version"
            raise ValueError(msg)
        if self.capability is Capability.ORCHESTRATION and gold:
            msg = "orchestration has no Gold"
            raise ValueError(msg)
        return self


class EquivalenceRunStatus(StrEnum):
    RUNNING = "running"
    PASSED = "passed"
    FAILED = "failed"


class GoldEquivalenceRunCreate(ContractModel):
    """Start an equivalence run of the PROD Gold version: each consumer's output with the
    switch on against its output with the switch off, on the same inputs (ND11)."""

    gold_version: int = Field(ge=1)
    justification: Justification


class GoldEquivalenceRun(ContractModel):
    """One row of ``gold_equivalence_runs``: counts, consumer names and dataset names only."""

    id: Uuid
    capability: Capability
    gold_version: int = Field(ge=1)
    requested_by: UserId
    started_at: AwareDatetime
    ended_at: AwareDatetime | None = None
    status: EquivalenceRunStatus
    consumers: list[Slug] = Field(
        default_factory=list, max_length=20, description="The consumers compared."
    )
    compared: int = Field(default=0, ge=0, description="Outputs compared.")
    differing: int = Field(default=0, ge=0)
    differing_consumers: list[Slug] = Field(default_factory=list, max_length=20)
    code: str | None = Field(
        default=None,
        max_length=40,
        pattern=r"^[a-z][a-z0-9_]{0,39}$",
        description=(
            "Why a failed run compared nothing (AN-043): version_mismatch, no_consumer, "
            "candidate_failed or gold_not_current. Absent for a passed run, a run that found "
            "differing outputs, and runs recorded before AN-043."
        ),
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.code is not None and self.status is not EquivalenceRunStatus.FAILED:
            msg = "only a failed run names a code"
            raise ValueError(msg)
        running = self.status is EquivalenceRunStatus.RUNNING
        if running == (self.ended_at is not None):
            msg = "ended_at is set exactly when the run has finished"
            raise ValueError(msg)
        if self.ended_at is not None and self.ended_at < self.started_at:
            msg = "a run ends after it starts"
            raise ValueError(msg)
        if self.differing > self.compared:
            msg = "more differing outputs than compared"
            raise ValueError(msg)
        if (self.status is EquivalenceRunStatus.PASSED) and (
            self.differing or self.differing_consumers or not self.compared
        ):
            msg = "a passed run compared outputs and found no difference"
            raise ValueError(msg)
        if not set(self.differing_consumers) <= set(self.consumers):
            msg = "differing consumers are among the compared consumers"
            raise ValueError(msg)
        if self.capability is Capability.ORCHESTRATION:
            msg = "orchestration has no Gold"
            raise ValueError(msg)
        return self


class NotebookEvidence(ContractModel):
    """``getNotebookEvidence``: what internal audit needs for one version, as one bundle
    (``notebook.evidence_read``). Shadow, scenario and test runs are listed by id; their
    detail is on the flow and connector routes the notebook continues (ND16)."""

    version: NotebookVersion
    gate: NotebookPromotionGate | None = Field(
        default=None, description="The gate as the promoter passed it."
    )
    approval_ids: list[Uuid] = Field(default_factory=list, max_length=20)
    shadow_waivers: list[ShadowWaiver] = Field(
        default_factory=list,
        max_length=MAX_WAIVERS,
        description="Every waiver request of the version and its decision (AN-048).",
    )
    test_run_ids: list[Uuid] = Field(default_factory=list, max_length=200)
    scenario_run_ids: list[Uuid] = Field(default_factory=list, max_length=500)
    shadow_run_ids: list[Uuid] = Field(default_factory=list, max_length=200)
    equivalence_run_ids: list[Uuid] = Field(default_factory=list, max_length=50)
    canary_run_ids: list[Uuid] = Field(default_factory=list, max_length=200)
    generated_at: AwareDatetime

    @model_validator(mode="after")
    def _one_version(self) -> Self:
        if self.gate is not None and (
            self.gate.version != self.version.version
            or self.gate.notebook_id != self.version.notebook_id
            or not self.gate.allowed
        ):
            msg = "the gate is the one this version passed"
            raise ValueError(msg)
        return self


class KernelState(StrEnum):
    STARTING = "starting"
    RUNNING = "running"
    IDLE = "idle"
    """A requests kernel stopped after its idle time; the next call starts it."""
    STOPPED = "stopped"
    """Its source is stopped, or its notebook has no PROD version or is disabled."""
    RESTARTING = "restarting"


class KernelRestartReason(StrEnum):
    NEW_VERSION = "new_version"
    ROLLBACK = "rollback"
    SOURCE_STOP = "source_stop"
    DAILY = "daily"
    MISSED_TICKS = "missed_ticks"
    MEMORY = "memory"
    CRASH = "crash"


class KernelConfinement(StrEnum):
    """What the kernel's sandbox enforces (ADR 0011, NB-014)."""

    LANDLOCK = "landlock"
    SECCOMP = "seccomp"
    NO_NETWORK = "no_network"
    EMPTY_ENVIRONMENT = "empty_environment"
    MEMORY_LIMIT = "memory_limit"


class KernelStatus(ContractModel):
    """``getNotebookKernel``: one long-lived kernel (intake, requests or Gold) as the
    notebook page shows it. Counts, times and states only; the cursor is kept by the
    intake, never in the kernel (ADR 0021 section 3)."""

    kernel_id: KernelId
    notebook_id: NotebookId
    kind: NotebookKind
    version: int | None = Field(default=None, ge=1, description="The PROD version it runs.")
    state: KernelState
    holder: ProcessInstance | None = Field(
        default=None, description="The worker process that holds its lease (ND6)."
    )
    running_since: AwareDatetime | None = None
    ticks: int = Field(default=0, ge=0, description="Ticks or calls since it started.")
    interval_seconds: int | None = Field(default=None, ge=1, description="Intake and Gold.")
    missed_ticks: int = Field(default=0, ge=0, description="In a row.")
    missed_ticks_limit: int = Field(default=MISSED_TICKS_LIMIT, ge=1)
    last_tick_seconds: float | None = Field(default=None, ge=0)
    tick_timeout_seconds: float = Field(gt=0)
    rss_bytes: int | None = Field(default=None, ge=0)
    memory_limit_bytes: int = Field(ge=1)
    restarts_last_day: int = Field(default=0, ge=0)
    last_restart_reason: KernelRestartReason | None = None
    last_restart_at: AwareDatetime | None = None
    restart_every_hours: int = Field(default=DEFAULT_RESTART_HOURS, ge=1)
    queue_depth: int | None = Field(default=None, ge=0, description="Requests kernels.")
    queue_limit: int | None = Field(default=None, ge=1)
    idle_stop_minutes: int | None = Field(default=None, ge=1, description="Requests kernels.")
    confinement: list[KernelConfinement] = Field(min_length=1, max_length=len(KernelConfinement))

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.kind not in (
            NotebookKind.BRONZE_INTAKE,
            NotebookKind.BRONZE_REQUESTS,
            NotebookKind.GOLD,
        ):
            msg = "only intake, requests and Gold notebooks run in a long-lived kernel"
            raise ValueError(msg)
        prefix = {
            NotebookKind.BRONZE_INTAKE: "intake:",
            NotebookKind.BRONZE_REQUESTS: "requests:",
            NotebookKind.GOLD: "gold:",
        }[self.kind]
        if not self.kernel_id.startswith(prefix):
            msg = "the kernel id says its kind"
            raise ValueError(msg)
        running = self.state in (KernelState.RUNNING, KernelState.IDLE)
        if self.state is KernelState.RUNNING and (
            self.running_since is None or self.version is None
        ):
            msg = "a running kernel says since when and which version"
            raise ValueError(msg)
        if not running and self.state is not KernelState.RESTARTING and self.rss_bytes:
            msg = "only a live kernel has a memory figure"
            raise ValueError(msg)
        requests = self.kind is NotebookKind.BRONZE_REQUESTS
        if requests != (self.queue_limit is not None) or requests != (
            self.idle_stop_minutes is not None
        ):
            msg = "a requests kernel, and only a requests kernel, has a queue and an idle stop"
            raise ValueError(msg)
        if self.queue_depth is not None and (
            self.queue_limit is None or self.queue_depth > self.queue_limit
        ):
            msg = "the queue holds at most its limit"
            raise ValueError(msg)
        if self.state is KernelState.IDLE and not requests:
            msg = "only a requests kernel goes idle"
            raise ValueError(msg)
        _together(self.last_restart_reason, self.last_restart_at, "last_restart_reason and _at")
        _unique([c.value for c in self.confinement], "confinement")
        return self


class NotebookRef(ContractModel):
    """A notebook as a card on the capability page links it."""

    id: NotebookId
    kind: NotebookKind
    prod_version: int | None = Field(default=None, ge=1)
    test_version: int | None = Field(default=None, ge=1)
    every_seconds: int | None = Field(default=None, ge=1, description="Scheduled kinds.")
    query_kinds: int | None = Field(default=None, ge=1, description="Requests notebooks.")
    canary: CanaryHealthStatus | None = None
    stopped: bool = False

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.query_kinds is not None and self.kind is not NotebookKind.BRONZE_REQUESTS:
            msg = "only a requests notebook counts query kinds"
            raise ValueError(msg)
        if self.stopped and self.kind not in REQUEST_KINDS:
            msg = "only a notebook that sends requests is stopped with its source"
            raise ValueError(msg)
        return self


class DayVolume(ContractModel):
    """Bronze items of one source and UTC day (``bronze_counters``)."""

    day: date
    items: int = Field(ge=0)
    budget_dropped: bool = Field(
        default=False, description="The byte budget dropped payloads that day (hash kept)."
    )
    partial: bool = Field(default=False, description="Today, so far.")


class BronzeCard(ContractModel):
    """A source in the Bronze column: health, last item, lag and volume per day. A source of
    another capability that this one reads (NB2) shows only its home and its notebooks."""

    source_id: ConnectorId
    product: str = Field(min_length=1, max_length=100)
    home_capability: Capability
    health: ConnectorState | None = None
    stopped: bool = False
    last_item_at: AwareDatetime | None = None
    lag_seconds: int | None = Field(default=None, ge=0)
    lag_target_seconds: int | None = Field(default=None, ge=1)
    volume: list[DayVolume] = Field(default_factory=list, max_length=14)
    intake: NotebookRef | None = None
    requests: NotebookRef | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _unique([v.day.isoformat() for v in self.volume], "volume days")
        if self.intake is not None and self.intake.kind is not NotebookKind.BRONZE_INTAKE:
            msg = "intake is an intake notebook"
            raise ValueError(msg)
        if self.requests is not None and self.requests.kind is not NotebookKind.BRONZE_REQUESTS:
            msg = "requests is a requests notebook"
            raise ValueError(msg)
        return self


class SilverCard(ContractModel):
    """A Silver notebook with its counts over the window."""

    source_id: ConnectorId
    notebook: NotebookRef
    home_capability: Capability
    items_in: int | None = Field(default=None, ge=0)
    records_out: int | None = Field(default=None, ge=0)
    rejected: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _kind(self) -> Self:
        if self.notebook.kind is not NotebookKind.SILVER:
            msg = "a Silver card links a Silver notebook"
            raise ValueError(msg)
        return self


class DatasetCount(ContractModel):
    dataset: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    records: int = Field(ge=0)


class GoldCard(ContractModel):
    """The Gold notebook: records emitted per dataset over the window, those the contract
    rejected, and who reads them (KNOTS code and Decide notebooks)."""

    notebook: NotebookRef | None = Field(default=None, description="Absent before NB-040.")
    emitted: list[DatasetCount] = Field(default_factory=list, max_length=32)
    rejected_by_contract: int = Field(default=0, ge=0)
    consumers: list[Slug] = Field(
        default_factory=list, max_length=20, description="KNOTS code: correlation, routing..."
    )
    read_by: list[NotebookRef] = Field(default_factory=list, max_length=20)
    work_items: int | None = Field(default=None, ge=0, description="Opened or joined.")

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.notebook is not None and self.notebook.kind is not NotebookKind.GOLD:
            msg = "the Gold card links the Gold notebook"
            raise ValueError(msg)
        _unique([e.dataset for e in self.emitted], "emitted datasets")
        if any(r.kind is not NotebookKind.DECIDE for r in self.read_by):
            msg = "Gold is read by Decide notebooks"
            raise ValueError(msg)
        return self


class CapabilityPipeline(ContractModel):
    """Three columns, Bronze, Silver and Gold, lineage from each notebook's ``metadata.knots``."""

    window_hours: int = Field(default=24, ge=1, le=168)
    bronze: list[BronzeCard] = Field(default_factory=list, max_length=MAX_SOURCES * 2)
    silver: list[SilverCard] = Field(default_factory=list, max_length=MAX_SOURCES * 2)
    gold: GoldCard | None = None

    @model_validator(mode="after")
    def _unique_cards(self) -> Self:
        _unique([c.source_id for c in self.bronze], "Bronze cards")
        _unique([c.notebook.id for c in self.silver], "Silver cards")
        return self


class DecideEntry(ContractModel):
    """A decision point of the capability with its Decide notebook and last 24 h counts."""

    status: DecisionPointStatus
    notebook: NotebookRef | None = None
    canary: CanaryHealthStatus = CanaryHealthStatus.UNKNOWN
    inputs: int = Field(default=0, ge=0, description="Inputs in the last 24 h.")
    decided: int = Field(default=0, ge=0, description="Decided in the last 24 h.")
    fallbacks: int = Field(default=0, ge=0, description="KNOTS defaults in the last 24 h.")

    @model_validator(mode="after")
    def _kind(self) -> Self:
        if self.notebook is not None and self.notebook.kind is not NotebookKind.DECIDE:
            msg = "a decision point's notebook is a Decide notebook"
            raise ValueError(msg)
        return self


class ActEntry(ContractModel):
    """An action kind of the capability with its Act notebook. The kind stays code: risk
    floor, blast-radius ceiling, dry run; approvals bind to the kind and its params."""

    action_id: ActionId
    source_id: ConnectorId
    notebook: NotebookRef | None = None
    risk_class: RiskClass
    dry_run_modes: list[DryRunMode] = Field(default_factory=list, max_length=len(DryRunMode))
    blast_radius_ceiling: int | None = Field(default=None, ge=1)
    timeout_seconds: int | None = Field(default=None, ge=1, le=600)

    @model_validator(mode="after")
    def _kind(self) -> Self:
        if self.notebook is not None and self.notebook.kind is not NotebookKind.ACT:
            msg = "an action's notebook is an Act notebook"
            raise ValueError(msg)
        return self


class CapabilityHealth(StrEnum):
    OK = "ok"
    DEGRADED = "degraded"
    """A source is degraded or stopped, or a dataset is late."""
    DOWN = "down"
    NO_DATASETS = "no_datasets"
    """``orchestration``: no contract, nothing to be healthy about."""


class CapabilitySummary(ContractModel):
    """``listCapabilities``: one row per capability."""

    capability: Capability
    team_ids: list[GroupId] = Field(default_factory=list, max_length=20)
    datasets: list[str] = Field(default_factory=list, max_length=32)
    source_ids: list[ConnectorId] = Field(
        default_factory=list, max_length=MAX_SOURCES, description="Its home sources."
    )
    input_source_ids: list[ConnectorId] = Field(
        default_factory=list,
        max_length=MAX_SOURCES,
        description="Sources of other capabilities whose Silver it reads (NB2).",
    )
    health: CapabilityHealth
    degraded_source_ids: list[ConnectorId] = Field(default_factory=list, max_length=MAX_SOURCES)
    freshness: DatasetFreshness | None = Field(
        default=None, description="The oldest Gold dataset against its target."
    )
    notebooks_in_prod: int = Field(default=0, ge=0)
    notebooks_newer_in_test: int = Field(default=0, ge=0)
    notebooks_test_only: int = Field(default=0, ge=0)
    switch: CapabilitySwitchMode = CapabilitySwitchMode.LEGACY

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        none = self.capability is Capability.ORCHESTRATION
        if none != (self.health is CapabilityHealth.NO_DATASETS):
            msg = "exactly orchestration has no datasets"
            raise ValueError(msg)
        if none and (self.datasets or self.source_ids or self.freshness is not None):
            msg = "orchestration has no datasets, sources or freshness"
            raise ValueError(msg)
        if self.degraded_source_ids and self.health is CapabilityHealth.OK:
            msg = "a capability with a degraded source is not ok"
            raise ValueError(msg)
        _unique(self.datasets, "datasets")
        _unique([*self.source_ids, *self.input_source_ids], "sources")
        return self


MAX_OWNER_HISTORY: Final = 20
"""Changes of the owner in force a capability page lists, newest first."""
MAX_OWNER_APPROVERS: Final = 10
OWNER_IN_FORCE_KINDS: Final = frozenset(
    {
        ConnectorActivationKind.PROMOTE,
        ConnectorActivationKind.UPGRADE,
        ConnectorActivationKind.BASELINE,
    }
)
"""The activations that move the owner in force (ADR 0024 O3); never a rollback, a break
glass, a stop or a resume."""


class CapabilityOwnerTeam(ContractModel):
    """A team that owns, or is declared to own, a capability (ADR 0024 O2). ``name`` is the
    assignment group's name from the directory (``assignment_groups``); the configured owner
    group (``VIBESOAR_CONFIG_OWNER_GROUP``) is an IdP group without a queue and has none.
    ``known``: an assignment group of this capability or the configured owner group; any
    other group fails the gate closed (``owner_team_unknown``)."""

    group_id: GroupId
    name: str | None = Field(default=None, min_length=1, max_length=200)
    known: bool


class CapabilityOwnerChange(ContractModel):
    """How an owner came into force (ADR 0024 O3): the gated activation of a request
    notebook of the capability whose ``capability.yaml`` declared it, or (``kind`` null)
    the shipped release while nothing is activated yet. ``team`` is null when that
    ``capability.yaml`` cannot be read: the gate refuses ``owner_team_missing``.
    ``activatedBy`` is the promoter (``knots`` for a baseline), ``approverIds`` the owner
    approvals of the promoted version. Ids, versions and times only."""

    team: CapabilityOwnerTeam | None = None
    kind: ConnectorActivationKind | None = None
    notebook_id: NotebookId | None = None
    version: int | None = Field(default=None, ge=1)
    commit_sha: CommitSha | None = None
    activated_at: AwareDatetime | None = None
    activated_by: UserId | None = None
    approver_ids: list[UserId] = Field(default_factory=list, max_length=MAX_OWNER_APPROVERS)

    @model_validator(mode="after")
    def _activation(self) -> Self:
        named = (self.notebook_id, self.version, self.activated_at, self.activated_by)
        if self.kind is None:
            if any(v is not None for v in (*named, self.commit_sha)) or self.approver_ids:
                msg = "the shipped release names no activation"
                raise ValueError(msg)
            return self
        if self.kind not in OWNER_IN_FORCE_KINDS:
            msg = "only a promote, an upgrade or a baseline moves the owner in force"
            raise ValueError(msg)
        if any(v is None for v in named):
            msg = "an activation names its notebook, version, time and actor"
            raise ValueError(msg)
        if self.kind is ConnectorActivationKind.BASELINE and (
            self.commit_sha is not None or self.approver_ids
        ):
            msg = "a baseline has no commit and no approval"
            raise ValueError(msg)
        _unique(self.approver_ids, "approverIds")
        return self


class CapabilityPendingOwner(ContractModel):
    """A declared owner that is not in force (ADR 0024 O5): the head of the content branch
    declares another ``ownerGroupId``. It comes into force when a version of a request
    notebook of the capability is promoted from a commit that declares it, approved by the
    owner in force (the outgoing team) and promoted by a second platform admin."""

    team: CapabilityOwnerTeam
    commit_sha: CommitSha


class CapabilityOwner(ContractModel):
    """The owner team of a capability (ADR 0024 O8): the owner in force as the gate
    resolves it, a declared and pending owner, and each change of the owner in force with
    the activation that made it, newest first (``history[0]`` is ``inForce``).
    ``historyTruncated``: older activations were not read."""

    in_force: CapabilityOwnerChange
    pending: CapabilityPendingOwner | None = None
    history: list[CapabilityOwnerChange] = Field(
        default_factory=list, min_length=1, max_length=MAX_OWNER_HISTORY
    )
    history_truncated: bool = False

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.history[0] != self.in_force:
            msg = "the history starts with the owner in force"
            raise ValueError(msg)
        current = None if self.in_force.team is None else self.in_force.team.group_id
        if self.pending is not None and self.pending.team.group_id == current:
            msg = "a pending owner differs from the owner in force"
            raise ValueError(msg)
        return self


class CapabilityPage(ContractModel):
    """``getCapability``: one capability as Platform > Capabilities shows it (ADR 0021
    section 8). A section is present only for a caller who could read the page it replaces
    (NB-017): ``contract`` and ``freshness`` (today's capabilities page), ``pipeline``
    (``connector.read``, ``flow.read``, ``layers.read``), ``decide`` (``flow.read``) and
    ``act`` (``connector.read``). The Connection is a route of its own, for platform admins
    only. Never a secret, a slot value or a record value."""

    summary: CapabilitySummary
    repository_path: str = Field(pattern=rf"^capabilities/({_CAPS})/$")
    head_commit_sha: CommitSha | None = None
    step_providers: dict[Step, ProviderId] = Field(default_factory=dict, max_length=len(Step))
    switch: CapabilitySwitchState
    contract: list[DatasetSchema] | None = None
    freshness: list[DatasetFreshness] | None = None
    pipeline: CapabilityPipeline | None = None
    decide: list[DecideEntry] | None = None
    act: list[ActEntry] | None = None
    owner: CapabilityOwner = Field(
        description=(
            "The owner team (ADR 0024 O8, FT-011), for every reader of the page: the owner "
            "in force as the gate resolves it, a declared and pending owner, the history."
        )
    )
    generated_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        capability = self.summary.capability
        if self.repository_path != f"{CAPABILITIES_FOLDER}/{capability.value}/":
            msg = "the repository path is the capability's folder"
            raise ValueError(msg)
        if self.switch.capability is not capability or self.switch.mode is not self.summary.switch:
            msg = "the switch is the capability's"
            raise ValueError(msg)
        if self.contract is not None:
            names = [d.name for d in self.contract]
            if names != self.summary.datasets:
                msg = "the contract lists the summary's datasets, in order"
                raise ValueError(msg)
        if self.freshness is not None:
            _unique([f.dataset for f in self.freshness], "freshness")
            if not {f.dataset for f in self.freshness} <= set(self.summary.datasets):
                msg = "freshness is of the contract's datasets"
                raise ValueError(msg)
        if self.decide is not None and any(
            d.status.capability is not capability for d in self.decide
        ):
            msg = "decision points are the capability's"
            raise ValueError(msg)
        return self


class SlotStatus(ContractModel):
    """A secret slot of a source: its name and whether the instance maps it. Never the
    secret, never the reference it maps to."""

    slot: SlotName
    configured: bool


class SourceConnection(ContractModel):
    """``getSourceConnection``: how the broker reaches a source's instance (ADR 0021
    section 8). Platform admins only; never a secret or a slot value (NFR-08)."""

    source_id: ConnectorId
    capability: Capability
    product: str = Field(min_length=1, max_length=100)
    instance_id: Slug | None = None
    base_url: BaseUrl | None = Field(default=None, description="Absent: not configured.")
    egress: list[EgressEntry] = Field(default_factory=list, max_length=20)
    tls: bool
    slots: list[SlotStatus] = Field(default_factory=list, max_length=10)
    enabled: bool
    stopped: bool = False

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.base_url is not None and self.tls != self.base_url.startswith("https://"):
            msg = "tls says whether the base URL is https"
            raise ValueError(msg)
        _unique(list(self.egress), "egress")
        _unique([s.slot for s in self.slots], "slots")
        return self


class LegacyMappingQuery(ContractModel):
    """``resolveLegacyNotebook``: a flow id, or a connector id with an optional action id,
    and an optional version (the redirects of NB-070)."""

    flow_id: Slug | None = None
    connector_id: ConnectorId | None = None
    action_id: ActionId | None = None
    version: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _one(self) -> Self:
        if (self.flow_id is None) == (self.connector_id is None):
            msg = "give exactly one of flowId or connectorId"
            raise ValueError(msg)
        if self.action_id is not None and self.connector_id is None:
            msg = "an action id goes with a connector id"
            raise ValueError(msg)
        return self


class LegacyMapping(ContractModel):
    """Where a flow, a connector or a connector's action lives now."""

    notebook_id: NotebookId
    capability: Capability
    kind: NotebookKind
    version: int | None = Field(default=None, ge=1, description="The same version number (ND13).")

    @model_validator(mode="after")
    def _capability(self) -> Self:
        if not self.notebook_id.startswith(f"{self.capability.value}/"):
            msg = "the notebook is of the capability"
            raise ValueError(msg)
        return self


DRAFT_BRANCH_PREFIX: Final = "draft"
MAX_DRAFT_PATHS: Final = 1000
_DRAFT_USER = r"[a-z][a-z0-9_.-]{1,63}"
_DRAFT_NAME = rf"({_CAPS})-[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}"

DraftBranch = Annotated[
    str,
    StringConstraints(
        max_length=120, pattern=rf"^{DRAFT_BRANCH_PREFIX}/{_DRAFT_USER}/{_DRAFT_NAME}$"
    ),
]
"""A draft's git branch in the content repository, ``draft/<user>/<capability>-<date>``
(ADR 0022 E3), for example ``draft/admin1/detection-2026-11-07``."""
DraftWorkspace = Annotated[
    str,
    StringConstraints(
        max_length=200,
        pattern=rf"^{_DRAFT_USER}/{_DRAFT_NAME}/{CAPABILITIES_FOLDER}/({_CAPS})$",
    ),
]
"""The folder the editor opens, relative to its drafts volume (``/home/knots/drafts``):
``<user>/<capability>-<date>/capabilities/<capability>``."""
DraftPath = Annotated[
    str,
    StringConstraints(
        max_length=200,
        pattern=rf"^{CAPABILITIES_FOLDER}/({_CAPS})(/[a-z0-9][a-z0-9_.-]{{0,99}}){{1,7}}$",
    ),
]
"""A file of the draft's capability folder, as the content repository names it."""


class NotebookDraftState(StrEnum):
    OPEN = "open"
    """The editor saves into its worktree; nothing runs, nothing is a version."""
    SUBMITTED = "submitted"
    """Its submit made one commit on the content branch and the sync registered the
    versions; the worktree is gone. Submitting again deploys the notebook's version to
    TEST through ``NotebookDeploy`` once its tests passed."""
    IN_TEST = "in_test"
    """Answer only: the version is in TEST, the draft is closed (its branch removed)."""
    DISCARDED = "discarded"
    """Answer only: the worktree and the branch are removed; a submitted commit and its
    versions stay."""


class AiAssistantOffReason(StrEnum):
    SWITCHED_OFF = "switched_off"
    """No platform admin has switched on the connector ``ai-assistant`` (the default)."""
    NO_EGRESS = "no_egress"
    """The install has no egress entry for Anthropic's endpoints (air-gapped)."""


class AiAssistantStatus(ContractModel):
    """Whether Claude Code runs in the editor (ADR 0022 E5, NB-075): bundled, but off until
    a platform admin switches on the connector ``ai-assistant``. The edit page shows why it
    is off. Never an account, a token or the organisation's id."""

    enabled: bool = False
    off_reason: AiAssistantOffReason | None = AiAssistantOffReason.SWITCHED_OFF
    organisation_restricted: bool = Field(
        default=False,
        description="Sign-in is limited to the bank's Claude organisation (forceLoginOrgUUID).",
    )

    @model_validator(mode="after")
    def _reason(self) -> Self:
        if self.enabled == (self.off_reason is not None):
            msg = "the assistant is either on, or off with a reason"
            raise ValueError(msg)
        return self


class NotebookDraft(ContractModel):
    """A person's draft workspace of one capability folder (ADR 0022 E3,
    ``listNotebookDrafts``, ``openNotebookDraft``, ``submitNotebookDraft``,
    ``discardNotebookDraft``): a git worktree of ``capabilities/<capability>/`` on the
    branch ``draft/<user>/<capability>-<date>``. Saving in the editor changes only the
    worktree; nothing runs and nothing is a version until it is submitted, and from there
    every gate of the notebook applies unchanged."""

    branch: DraftBranch
    user_id: UserId
    capability: Capability
    opened_on: date
    state: NotebookDraftState
    head_commit_sha: CommitSha = Field(
        description="Open: the commit of the content branch the draft started from. "
        "Submitted: the commit its submit made."
    )
    content_sha256: Sha256Hex = Field(
        description="The folder as the draft holds it (open: the saved files; submitted: "
        "the commit). Submit and discard name it, so a stale view changes nothing."
    )
    changed_paths: list[DraftPath] = Field(
        default_factory=list,
        max_length=MAX_DRAFT_PATHS,
        description="Files added, changed or removed against the head commit (open) or by "
        "the submit's commit (submitted).",
    )
    workspace: DraftWorkspace | None = Field(
        default=None,
        description="The folder the editor opens: only for the draft's own person, while open.",
    )
    versions: list[NotebookVersionRef] = Field(
        default_factory=list,
        max_length=MAX_VERSIONS,
        description="Submitted: the versions the sync registered at the submit's commit.",
    )
    assisted_by: list[AssistantId] = Field(
        default_factory=list,
        max_length=MAX_ASSISTANTS,
        description="Submitted: the ``Assisted-by:`` trailers of the submit's commit.",
    )
    assistant: AiAssistantStatus = Field(default_factory=AiAssistantStatus)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        expected = (
            f"{DRAFT_BRANCH_PREFIX}/{self.user_id}/{self.capability.value}-"
            f"{self.opened_on.isoformat()}"
        )
        if self.branch != expected:
            msg = "the branch is draft/<user>/<capability>-<date>"
            raise ValueError(msg)
        if self.workspace is not None and (
            self.state is not NotebookDraftState.OPEN
            or self.workspace
            != f"{expected.removeprefix(DRAFT_BRANCH_PREFIX + '/')}/{CAPABILITIES_FOLDER}/"
            f"{self.capability.value}"
        ):
            msg = "only an open draft has a workspace, the folder of its branch"
            raise ValueError(msg)
        if self.state is NotebookDraftState.OPEN and (self.versions or self.assisted_by):
            msg = "an open draft has no versions and no trailers yet"
            raise ValueError(msg)
        prefix = f"{CAPABILITIES_FOLDER}/{self.capability.value}/"
        if any(not p.startswith(prefix) for p in self.changed_paths):
            msg = "a draft changes its own capability folder only"
            raise ValueError(msg)
        if any(not v.notebook_id.startswith(f"{self.capability.value}/") for v in self.versions):
            msg = "the versions are of the draft's capability"
            raise ValueError(msg)
        _unique(list(self.changed_paths), "changed_paths")
        _unique(list(self.assisted_by), "assisted_by")
        return self


class NotebookDraftSubmit(ContractModel):
    """``submitNotebookDraft`` (BD-001: with a justification). An open draft becomes one
    commit of the person on the content branch and the sync registers its versions; a
    submitted draft's version of this notebook goes to TEST through ``NotebookDeploy``
    once its tests passed. The head commit and the content are named again, so a stale
    view submits nothing."""

    head_commit_sha: CommitSha
    content_sha256: Sha256Hex
    justification: Justification
    assisted_by: list[AssistantId] = Field(
        default_factory=list,
        max_length=MAX_ASSISTANTS,
        description="Written as ``Assisted-by:`` trailers of the commit (ADR 0022 E5). The "
        "person who submits is the author; four-eyes is unchanged.",
    )
    note: str = Field(default="", max_length=MAX_NOTE)

    @model_validator(mode="after")
    def _unique_assistants(self) -> Self:
        _unique(list(self.assisted_by), "assisted_by")
        return self


class NotebookDraftDiscard(ContractModel):
    """``discardNotebookDraft``: the person confirms the head commit and the content they
    throw away. A submitted commit and its versions stay."""

    head_commit_sha: CommitSha
    content_sha256: Sha256Hex


class EditorAccess(ContractModel):
    """``getEditorAccess`` (NB-073, ADR 0022 E1): the caller may use the notebook editor.
    Only a 200 lets nginx pass a request to the editor; 401 without a session, 403 for
    anyone who may not author notebooks (everyone but a platform admin). The edit page
    reads ``enabled`` (FT-001) and frames ``/editor/`` only when the editor runs."""

    allowed: Literal[True]
    enabled: bool = Field(
        default=False,
        description="This installation runs the notebook editor (KNOTS_EDITOR=on, "
        "docs/homelab.md section 7). Off (the default): /editor/ has nothing behind it, and "
        "the edit page says so instead of framing it.",
    )
