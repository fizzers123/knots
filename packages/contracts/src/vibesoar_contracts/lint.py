"""The content lint where content enters, and its waivers (AN-071).

The engine (``knots.lint``, AN-070) runs at sync for notebooks, legacy flows and connector
action scripts; its findings are stored per content hash (``lint_results``) and shown on the
capability page and the TEST card with the fix they name. The promotion gates of notebooks,
flows and connectors each have a ``lint`` check (``vibesoar_policy.lint``): a **blocking**
finding refuses the promotion to PROD while it has no waiver; a **warning** never blocks.

**The waiver** follows the read shadow waiver of AN-048 (ADR 0018 K7): a platform admin
with the deploy right requests it with a reason, a second person with the promotion's four
eyes decides it, never the requester, the author, a contributor or the deployer. It is
scoped to one rule at one location of one content hash of one version row, and it has an
expiry of at most :data:`MAX_WAIVER_DAYS` days. An expired waiver lifts nothing at the next
promotion; content already in PROD stays there. A new content hash drops every waiver. A
rule that is not waivable (the structural floor of ``Notebook.lint``, KL-22, KL-31) is never
waived. Each step is one audit record and no activity entry (BD-001: a version is no work
item); the version's own history lists every request and decision.
"""

from enum import StrEnum
from typing import Annotated, Final, Self

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.ids import Sha256Hex, UserId, Uuid
from vibesoar_contracts.lint_gate import LintCheckEvidence
from vibesoar_contracts.notebooks import (
    MAX_WAIVER_TEXT,
    MAX_WAIVERS,
    ShadowWaiverDecisionKind,
    ShadowWaiverStatus,
    WaiverText,
)

MAX_WAIVER_DAYS: Final = 90
"""The longest a lint waiver lasts, from its request."""
MAX_FINDINGS: Final = 500
MAX_LINT_TEXT: Final = 2000
RULE_ID_PATTERN: Final = r"^(KL|BL)-[1-9][0-9]{0,3}$"
LOCATION_PATTERN: Final = r"^[\x20-\x7e]{1,300}$"
CONTENT_PATH_PATTERN: Final = r"^[a-z0-9_./-]{1,200}$"
BANK_RULES_UNAVAILABLE: Final = "bank_rules_unavailable"
"""The note of a report shown without the bank's rules (AN-074): the gate refuses."""
LINT_CONFIG_UNAVAILABLE: Final = "lint_config_unavailable"
"""The refusal of every promotion while the bank's rules (the ``lint`` domain) cannot load."""

AUDIT_LINT_WAIVER_REQUESTED: Final = "lint.waiver_requested"
AUDIT_LINT_WAIVER_DECIDED: Final = "lint.waiver_decided"
AUDIT_EVENTS: Final = frozenset({AUDIT_LINT_WAIVER_REQUESTED, AUDIT_LINT_WAIVER_DECIDED})

LintRuleId = Annotated[str, StringConstraints(pattern=RULE_ID_PATTERN)]
"""A KNOTS rule ``KL-<n>`` or a bank's rule ``BL-<n>``."""
LintLocation = Annotated[str, StringConstraints(pattern=LOCATION_PATTERN)]
"""``knots.lint.Location.key()``: ``cell3:line5``, ``line12``, a metadata path, ``file``."""
LintText = Annotated[str, StringConstraints(max_length=MAX_LINT_TEXT)]


class LintSeverity(StrEnum):
    BLOCKING = "blocking"
    """Refuses promotion to PROD; only an audited waiver lifts a waivable one."""
    WARNING = "warning"
    """Shown in the editor, on the capability page and on the TEST card; never blocks."""


class LintSubjectKind(StrEnum):
    """What a waiver binds to: a notebook version, a legacy flow version, a connector version."""

    NOTEBOOK = "notebook"
    FLOW = "flow"
    CONNECTOR = "connector"


class LintContentKind(StrEnum):
    """The engine's content kinds (``knots.lint.ContentKind``) the sync lints."""

    NOTEBOOK = "notebook"
    LEGACY_FLOW = "legacy_flow"
    ACTION_SCRIPT = "action_script"
    DETECTION_RULE = "detection_rule"


class LintRefusal(StrEnum):
    """Why a waiver step was refused: the 409 or 403 ``details.reason`` of the lint routes."""

    NO_RULE = "no_rule"
    WRONG_RESOURCE = "wrong_resource"
    NOT_IN_TEST = "not_in_test"
    LINT_UNAVAILABLE = "lint_unavailable"
    """The content could not be read: nothing is waived (fail closed)."""
    LINT_CONFIG_UNAVAILABLE = "lint_config_unavailable"
    """The bank's own lint rules (the ``lint`` domain, AN-074) cannot load: nothing is
    waived or promoted (fail closed)."""
    LINT_FINDING_MISSING = "lint_finding_missing"
    """The version has no finding of that rule at that location of that content hash."""
    LINT_NOT_BLOCKING = "lint_not_blocking"
    """A warning never blocks, so it is never waived."""
    LINT_NOT_WAIVABLE = "lint_not_waivable"
    """The rule is not waivable (the engine's flag): fix the content."""
    LINT_EXPIRY_INVALID = "lint_expiry_invalid"
    """The expiry is not in the future, or more than 90 days after the request."""
    JUSTIFICATION_MISSING = "justification_missing"
    WAIVER_EXISTS = "waiver_exists"
    """An open request, or an approved waiver that has not expired, binds the finding."""
    WAIVER_DECIDED = "waiver_decided"
    WAIVER_STALE = "waiver_stale"
    """The finding is gone or its content hash changed since the request."""
    WAIVER_EXPIRED = "waiver_expired"
    OWN_WAIVER_REQUEST = "own_waiver_request"
    OWN_COMMIT = "own_commit"
    OWN_CONTRIBUTION = "own_contribution"
    OWN_DEPLOYMENT = "own_deployment"
    PROMOTER_NOT_ADMIN = "promoter_not_admin"
    AUTHOR_NOT_ADMIN = "author_not_admin"


class LintFinding(ContractModel):
    """One finding as the engine gave it: what is wrong, what to write instead and the path
    of a good example. Never a value of the content."""

    content_kind: LintContentKind
    content_sha256: Sha256Hex
    content_path: str = Field(
        pattern=CONTENT_PATH_PATTERN, description="The file in the content repository."
    )
    rule_id: LintRuleId
    severity: LintSeverity
    title: LintText
    location: LintLocation
    cell: int | None = Field(default=None, ge=0)
    line: int | None = Field(default=None, ge=1)
    message: LintText
    fix: LintText
    example: LintText
    alias: str | None = Field(default=None, max_length=64)
    waivable: bool
    waiver_id: Uuid | None = Field(
        default=None, description="The approved, unexpired waiver that lifts it now."
    )


class LintWaiverRequest(ContractModel):
    """``request*LintWaiver`` (the deploy right): one blocking finding of the version in TEST,
    a reason and an expiry of at most 90 days."""

    content_sha256: Sha256Hex
    rule_id: LintRuleId
    location: LintLocation
    reason: WaiverText
    expires_at: AwareDatetime


class LintWaiverDecision(ContractModel):
    """``decide*LintWaiver`` (the promotion's four eyes, never the requester)."""

    decision: ShadowWaiverDecisionKind
    note: WaiverText


class LintWaiver(ContractModel):
    """One waiver request and its decision, as the version's history shows it."""

    id: Uuid
    subject_kind: LintSubjectKind
    subject_id: str = Field(max_length=200)
    version: int = Field(ge=1)
    content_sha256: Sha256Hex
    rule_id: LintRuleId
    location: LintLocation
    status: ShadowWaiverStatus
    requested_by: UserId
    requested_at: AwareDatetime
    expires_at: AwareDatetime
    reason: str = Field(max_length=MAX_WAIVER_TEXT, description="Markdown source.")
    reason_html: str = Field(description="Server-rendered, sanitised HTML of the reason.")
    decided_by: UserId | None = None
    decided_at: AwareDatetime | None = None
    decision_note: str = Field(default="", max_length=MAX_WAIVER_TEXT)
    decision_note_html: str = ""
    binding: bool = Field(
        description="It binds a finding of the version now: the same content hash, rule and "
        "location, and it has not expired."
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
        if self.expires_at <= self.requested_at:
            msg = "a waiver expires after its request"
            raise ValueError(msg)
        return self


class LintReport(ContractModel):
    """``get*Lint``: the version's findings (per content hash, with the fix) and every waiver
    request and decision of the version, newest first."""

    subject_kind: LintSubjectKind
    subject_id: str = Field(max_length=200)
    version: int = Field(ge=1)
    rules_sha256: Sha256Hex | None = Field(
        default=None, description="The rule set the findings come from; absent when unreadable."
    )
    available: bool = Field(
        description="The rules and the content could be read. When not, the gate refuses."
    )
    note: str | None = Field(
        default=None,
        max_length=64,
        description="``bank_rules_unavailable``: shown without the bank's rules (AN-074).",
    )
    ruff_ran: bool = Field(
        default=False, description="Ruff's warnings (KL-20) are included; absent where ruff is not."
    )
    blocking: int = Field(ge=0, description="Blocking findings no waiver lifts now.")
    warnings: int = Field(ge=0)
    findings: list[LintFinding] = Field(default_factory=list, max_length=MAX_FINDINGS)
    waivers: list[LintWaiver] = Field(default_factory=list, max_length=MAX_WAIVERS)
    can_waive: bool = Field(
        default=False, description="The version is in TEST: a waiver may be requested."
    )


__all__ = [
    "AUDIT_EVENTS",
    "AUDIT_LINT_WAIVER_DECIDED",
    "AUDIT_LINT_WAIVER_REQUESTED",
    "BANK_RULES_UNAVAILABLE",
    "LINT_CONFIG_UNAVAILABLE",
    "MAX_FINDINGS",
    "MAX_WAIVER_DAYS",
    "LintCheckEvidence",
    "LintContentKind",
    "LintFinding",
    "LintLocation",
    "LintRefusal",
    "LintReport",
    "LintRuleId",
    "LintSeverity",
    "LintSubjectKind",
    "LintWaiver",
    "LintWaiverDecision",
    "LintWaiverRequest",
]
