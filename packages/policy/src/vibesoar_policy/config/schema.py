"""The schema of the ``rbac`` documents (ADR 0017 section 3), strict and camelCase.

``roles.yaml``, ``approvals.yaml``, ``activation.yaml`` and ``attributes.yaml``. Enums
only, wherever a value names something (roles, actions, scopes, ticket types, risk
classes, priorities, capabilities): a typo is an error, never ignored (G1). Unknown keys
are refused, snake_case spellings of the keys too. Values are validated as JSON in
strict mode, so ``"1"`` is not a number and ``"true"`` not a boolean. Every error is
reported as a :class:`~vibesoar_policy.config.refusals.Refusal` with its schema path.

The documents never name a person: who holds a role, who is in a team and who has which
clearance stay in the identity provider.
"""

import json
from typing import Annotated, cast

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)
from pydantic.alias_generators import to_camel
from pydantic_core import ErrorDetails, PydanticCustomError

from vibesoar_contracts.enums import Capability, Priority, RiskClass, Role, TicketType
from vibesoar_contracts.ids import SLUG_PATTERN
from vibesoar_contracts.lint_rules import LintDocumentModel
from vibesoar_policy.config.refusals import Guardrail, Refusal, RefusalReason, path_of
from vibesoar_policy.config.vocabulary import CODE_SUBJECTS, RoleKind
from vibesoar_policy.config.yaml_safe import Plain
from vibesoar_policy.model import Action
from vibesoar_policy.policy_set import ApproverScope, Scope

SNAKE_CASE_KEY = "snake_case_key"


class DocumentModel(BaseModel):
    """camelCase keys only, unknown keys refused, strict values, immutable.

    The Python names of the fields (``max_action_risk``) are refused as keys, so a
    document can never say one thing twice in two spellings."""

    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_alias=True,
        validate_by_name=True,
        extra="forbid",
        frozen=True,
        strict=True,
    )

    @model_validator(mode="before")
    @classmethod
    def _camel_case_only(cls, data: object) -> object:
        if isinstance(data, dict):
            for name, info in cls.model_fields.items():
                if info.alias is not None and info.alias != name and name in data:
                    raise PydanticCustomError(
                        SNAKE_CASE_KEY, "use the camelCase key", {"key": name}
                    )
        return data


Duration = Annotated[str, StringConstraints(pattern=r"^[1-9][0-9]{0,4}(m|h|d)$")]
"""Minutes, hours or days, for example ``8h`` or ``30d``."""
RoleSetName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
TeamId = Annotated[str, StringConstraints(pattern=SLUG_PATTERN)]
"""A KNOTS team (assignment group), for example ``soc-l1``."""
IdpGroup = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")]
TeamName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9 &()./-]{0,63}$")]
Topic = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
ClaimName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
PamRole = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
_MANY = 64


class RoleDocument(DocumentModel):
    """One role: its kind (fixed in code), what it inherits and what it grants."""

    kind: RoleKind
    """Fixed per role in code (``vocabulary.ROLE_KINDS``); another kind is refused."""
    extends: Role | None = None
    """Inherit the actions and the per-type reads of another role of the same kind. The
    compiled table is what is reviewed, never the text."""
    max_action_risk: RiskClass | None = None
    """The highest action risk class it may request; not inherited. Missing: none."""
    actions: dict[Action, Scope] = Field(default_factory=dict)
    read_by_ticket_type: dict[TicketType, Scope] = Field(default_factory=dict)
    """Widens ``ticket.read`` (and so ``ticket.watch``) for these types only (GP-009)."""
    work_by_ticket_type: dict[TicketType, Scope] = Field(default_factory=dict)
    """The work actions on one ticket type only, at most ``work`` (AN-010, ADR 0028 PD7):
    read, watch, comment, update, transition, assign and the type's own actions."""
    reveal_by_ticket_type: dict[TicketType, Scope] = Field(default_factory=dict)
    """``cid.reveal`` on one per-type-only ticket type (AN-046): ``data_breach`` only, at
    most ``work``, and only with ``workByTicketType`` of the same type (G3). It still needs
    ``cid`` clearance (code, with the approver ceiling)."""
    portal_types: list[TicketType] | None = Field(default=None, max_length=_MANY)
    """``employee`` only: what ``portal.create`` may raise."""


class RolesDocument(DocumentModel):
    schema_version: int
    roles: dict[Role, RoleDocument]


class StepDocument(DocumentModel):
    roles: RoleSetName | list[Role]
    """A role set of ``roleSets`` by name, or the roles themselves."""
    scope: ApproverScope = ApproverScope.ANY
    group: TeamId | None = None
    """The team of a ``group`` step (and only of one)."""


Steps = Annotated[list[StepDocument], Field(max_length=8)]


class BreachStepsDocument(DocumentModel):
    """``breaches.<controller>``: the steps of a breach of that controller (ADR 0028 PD7)."""

    assessment: Steps
    draft: Steps
    notice: Steps


class InsiderStepsDocument(DocumentModel):
    """``insider``: the steps of an insider case's decisions (ADR 0029 IR5, IRG6, IR6)."""

    reveal: Steps
    collection: Steps
    extension: Steps
    start: Steps | None = None
    """Legal's approval of a whistleblowing case's start (AN-044). Optional, so a version
    written before it still compiles; without it no start is decided (fail closed)."""


class LegalHoldStepsDocument(DocumentModel):
    """``legalHolds``: who decides a hold's release (ADR 0029 IR7)."""

    release: Steps


class ActionRunsDocument(DocumentModel):
    low: Steps
    medium: Steps
    high: Steps
    critical: Steps
    blast_radius_step: StepDocument
    """Always added over the action's blast-radius limit (NFR-16)."""


class ApprovalsDocument(DocumentModel):
    schema_version: int
    role_sets: dict[RoleSetName, list[Role]] = Field(default_factory=dict, max_length=_MANY)
    action_runs: ActionRunsDocument
    requests: dict[TicketType, Steps]
    routed: dict[TicketType, Steps] = Field(default_factory=dict)
    access_session: Steps
    reclassify_downgrade: Steps
    group_bound_approvers: list[TeamId] = Field(default_factory=list, max_length=_MANY)
    """Teams whose members decide only the ``group`` steps naming their own team (the
    guard of ADR 0028 PD7)."""
    breaches: dict[TeamId, BreachStepsDocument] = Field(default_factory=dict, max_length=_MANY)
    """The breach steps per controller of ``privacy`` (its id as the key)."""
    insider: InsiderStepsDocument | None = None
    """The insider case steps (AN-020); none until a version enables ``insider_case``."""
    legal_holds: LegalHoldStepsDocument | None = None
    """The release step of legal holds (AN-020); none means no release can be decided."""


class ConflictDocument(DocumentModel):
    role: Role
    excludes: list[Role]


class JitDocument(DocumentModel):
    auto_approve_pam_roles: list[PamRole] = Field(max_length=_MANY)
    auto_approve_priorities: list[Priority] = Field(max_length=_MANY)


class ActivationDocument(DocumentModel):
    schema_version: int
    default_order: list[Role] = Field(max_length=_MANY)
    step_up: list[Role] = Field(max_length=_MANY)
    max_duration: dict[Role, Duration]
    extra_conflicts: list[ConflictDocument] = Field(default_factory=list, max_length=_MANY)
    standing_roles_max_unconfirmed: Duration
    jit: JitDocument


class TeamDocument(DocumentModel):
    name: TeamName
    capability: Capability
    """Gates the reads of unlinked signals (detection teams)."""
    idp_groups: list[IdpGroup] = Field(min_length=1, max_length=_MANY)


class ClearanceDocument(DocumentModel):
    claim: ClaimName
    """The IdP attribute that holds a person's clearance; missing or unknown is internal."""


class NeedToKnowDocument(DocumentModel):
    roles: list[Role] = Field(max_length=_MANY)
    granted_to_teams: list[TeamId] = Field(max_length=_MANY)


class AttributesDocument(DocumentModel):
    schema_version: int
    teams: dict[TeamId, TeamDocument] = Field(max_length=256)
    clearance: ClearanceDocument
    need_to_know: dict[Topic, NeedToKnowDocument] = Field(default_factory=dict, max_length=_MANY)


_REASONS: dict[str, RefusalReason] = {
    "extra_forbidden": RefusalReason.UNKNOWN_KEY,
    "missing": RefusalReason.MISSING_KEY,
    "enum": RefusalReason.UNKNOWN_VALUE,
    "literal_error": RefusalReason.UNKNOWN_VALUE,
    "string_pattern_mismatch": RefusalReason.INVALID_VALUE,
    "too_long": RefusalReason.TOO_MANY_VALUES,
    "too_short": RefusalReason.INVALID_VALUE,
}
_TYPE_ERRORS = ("_type", "_parsing")
_UNION_TAGS = frozenset({"str", "constrained-str", "int", "bool", "list", "dict"})


def _data_part(part: str | int) -> bool:
    """Not one of pydantic's own location tags (a union member, a validator)."""
    if isinstance(part, int):
        return True
    return part not in _UNION_TAGS and "[" not in part and not part.startswith("function-")


def _refusal(document: str, error: ErrorDetails) -> Refusal:
    """One pydantic error as a refusal. An unknown or misspelt key of an enum-keyed table
    is refused at the key itself."""
    loc = [part for part in error["loc"] if _data_part(part)]
    context = error.get("ctx") or {}
    key = context.get("key")
    if error["type"] == SNAKE_CASE_KEY and isinstance(key, str):
        return Refusal(path_of(document, [*loc, key]), RefusalReason.UNKNOWN_KEY, Guardrail.G1)
    kind = error["type"]
    reason = _REASONS.get(kind)
    if reason is None:
        reason = (
            RefusalReason.WRONG_TYPE
            if any(kind.endswith(suffix) for suffix in _TYPE_ERRORS)
            else RefusalReason.INVALID_VALUE
        )
    unknown_key_of_enum_table = "[key]" in error["loc"]
    if unknown_key_of_enum_table:
        reason = RefusalReason.UNKNOWN_KEY
    guardrail = Guardrail.G1
    last = loc[-1] if loc else None
    if reason is RefusalReason.UNKNOWN_KEY and isinstance(last, str) and last in CODE_SUBJECTS:
        guardrail = Guardrail(CODE_SUBJECTS[last])
    return Refusal(path_of(document, loc), reason, guardrail)


def validate[M: DocumentModel | LintDocumentModel](
    model: type[M], document: str, data: Plain
) -> M | list[Refusal]:
    """``data`` as ``model``, or every schema error with its path (guardrail G1: unknown
    is an error, never ignored). ``model`` is one of the two strict document bases: this
    module's, or the ``lint`` domain's contract base, which has the same configuration key
    for key (``tests/test_lint_config.py``). The cast is the bound's: mypy reads
    ``type[M]``'s classmethod through the union, and ``model`` is ``M`` itself."""
    try:
        return cast("M", model.model_validate_json(json.dumps(data), strict=True))
    except ValidationError as error:
        return [_refusal(document, detail) for detail in error.errors(include_url=False)]
