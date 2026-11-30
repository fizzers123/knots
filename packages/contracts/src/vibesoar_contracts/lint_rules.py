"""The documents of the configuration domain ``lint`` (AN-074): a bank's own lint rules.

``config/lint/rules.yaml`` holds the rules, ``config/lint/tests/*.yaml`` the bank's suite.
The rule language is closed: five kinds, each with its own fields. A rule has an id
``BL-<n>``, a severity, a title, the three-part message (what is wrong, what to write
instead, the path of a good example) and a bad and a good example. Nothing here can name,
disable, waive or lower a KNOTS rule (``KL-<n>``): there is no key for it, and unknown keys
are refused. What a value may mean beyond its shape (a ``BL-`` id, a bounded pattern, an
example that finds its rule) is the guardrails' (``vibesoar_policy.config.lint``, LNT1 to
LNT6), so a refusal names a reason code.

The documents are strict: camelCase keys only (the snake_case spelling of a key is
refused), JSON types in strict mode, immutable, whitespace kept as written (a pattern is
matched as it is written).
"""

from enum import StrEnum
from typing import Annotated, Final, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)
from pydantic.alias_generators import to_camel
from pydantic_core import PydanticCustomError

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.ids import SLUG_PATTERN, ActionId

LINT_SCHEMA_VERSION: Final = 1
MAX_BANK_RULES: Final = 200
MAX_MATCHER_ITEMS: Final = 50
MAX_EXAMPLE_CELLS: Final = 8
MAX_EXAMPLE_CELL_CHARS: Final = 8192
MAX_PATTERN_CHARS: Final = 256
MAX_SUITE_CASES: Final = 200
SNAKE_CASE_KEY: Final = "snake_case_key"
"""The error type of a snake_case key, the same as the other domains' documents."""


class LintDocumentModel(BaseModel):
    """camelCase keys only, unknown keys refused, strict values, immutable: the same
    configuration as ``vibesoar_policy.config.schema.DocumentModel``, key for key (a test
    there keeps them equal), so ``schema.validate`` reads both alike."""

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


class LintSeverity(StrEnum):
    """``blocking`` refuses promotion to PROD until an audited waiver lifts the finding (the
    same path as a KNOTS blocking rule); ``warning`` is shown and never blocks."""

    BLOCKING = "blocking"
    WARNING = "warning"


class LintContentKind(StrEnum):
    """The content a bank rule reads (``knots.lint.ContentKind``)."""

    NOTEBOOK = "notebook"
    LEGACY_FLOW = "legacy_flow"
    ACTION_SCRIPT = "action_script"
    PLAYBOOK = "playbook"
    DETECTION_RULE = "detection_rule"
    """No bank rule kind reads a detection rule yet (LNT7 refuses it); the KNOTS rules do."""


class BankRuleKind(StrEnum):
    """The closed set of kinds a bank rule can be."""

    FORBIDDEN_IMPORT = "forbidden_import"
    FORBIDDEN_CALL = "forbidden_call"
    FORBIDDEN_LITERAL = "forbidden_literal"
    REQUIRED_METADATA = "required_metadata"
    PLAYBOOK_ACTION = "playbook_action"


RuleId = Annotated[str, StringConstraints(pattern=r"^[A-Z]{1,4}-[0-9]{1,5}$")]
"""The shape of a rule id; only ``BL-<n>`` passes the guardrail LNT1."""
Title = Annotated[str, StringConstraints(min_length=3, max_length=120)]
Text = Annotated[str, StringConstraints(min_length=10, max_length=600)]
Why = Annotated[str, StringConstraints(min_length=10, max_length=1200)]
Origin = Annotated[str, StringConstraints(min_length=3, max_length=200)]
ExamplePath = Annotated[str, StringConstraints(min_length=3, max_length=200)]
"""A path in the bank's content repository; its form is the guardrail LNT6's."""
ModuleName = Annotated[
    str,
    StringConstraints(
        max_length=100, pattern=r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$"
    ),
]
MetadataField = Annotated[
    str,
    StringConstraints(
        max_length=100, pattern=r"^[a-z][A-Za-z0-9]{0,40}(\.[a-z][A-Za-z0-9]{0,40}){0,3}$"
    ),
]
"""A key of ``metadata.knots``, dotted for a nested one (``owner``, ``review.team``)."""
Pattern = Annotated[str, StringConstraints(min_length=1, max_length=MAX_PATTERN_CHARS)]
"""A bounded pattern; its dialect is the guardrail LNT4's (``knots.lint.bounded_pattern``)."""
Stem = Annotated[str, StringConstraints(pattern=SLUG_PATTERN)]
Cell = Annotated[str, StringConstraints(max_length=MAX_EXAMPLE_CELL_CHARS)]


class LintActionFacts(LintDocumentModel):
    """What a playbook example states of a catalog action (the connector SDK's action kind
    in sync and promotion): its risk class and whether it has a dry run."""

    risk: RiskClass
    supports_dry_run: bool


class LintExample(LintDocumentModel):
    """A piece of content as a rule's example or a suite case reads it: code cells and
    ``metadata.knots`` of a notebook (with its file stem), a script's text as its cells, or
    a playbook's YAML text as its one cell with the facts of the actions it runs."""

    kind: LintContentKind
    cells: list[Cell] = Field(min_length=1, max_length=MAX_EXAMPLE_CELLS)
    knots: dict[str, JsonValue] | None = None
    stem: Stem | None = None
    actions: dict[ActionId, LintActionFacts] | None = Field(default=None, max_length=50)

    @model_validator(mode="after")
    def _metadata_of_its_kind(self) -> Self:
        notebook = self.kind in (LintContentKind.NOTEBOOK, LintContentKind.LEGACY_FLOW)
        if not notebook and (self.knots is not None or self.stem is not None):
            msg = "only a notebook has metadata and a stem"
            raise ValueError(msg)
        if self.kind is not LintContentKind.PLAYBOOK and self.actions is not None:
            msg = "only a playbook example states the facts of its actions"
            raise ValueError(msg)
        if self.kind is LintContentKind.PLAYBOOK and len(self.cells) != 1:
            msg = "a playbook example is one YAML text"
            raise ValueError(msg)
        return self


class BankRuleBase(LintDocumentModel):
    id: RuleId
    severity: LintSeverity
    title: Title
    applies_to: list[LintContentKind] = Field(min_length=1, max_length=3)
    message: Text
    """What is wrong. A fixed text: a finding never quotes the content."""
    fix: Text
    """What to write instead."""
    example: ExamplePath
    """The path of a good example in the bank's content repository."""
    why: Why
    origin: Origin
    """Where the rule came from: a review, an incident, a policy (never a person's name)."""
    bad: LintExample
    good: LintExample
    """The paved road: no finding at all, KNOTS's or the bank's (LNT5)."""


class ForbiddenImportRule(BankRuleBase):
    """An import of one of ``modules`` or of a module below one."""

    kind: Literal[BankRuleKind.FORBIDDEN_IMPORT]
    modules: list[ModuleName] = Field(min_length=1, max_length=MAX_MATCHER_ITEMS)


class ForbiddenCallRule(BankRuleBase):
    """A call of, or a reference to, one of ``calls`` (a dotted name after the imports are
    resolved, ``subprocess.run``; a module name covers everything below it)."""

    kind: Literal[BankRuleKind.FORBIDDEN_CALL]
    calls: list[ModuleName] = Field(min_length=1, max_length=MAX_MATCHER_ITEMS)


class ForbiddenLiteralRule(BankRuleBase):
    """A string literal of the code that ``pattern`` finds (anywhere in it)."""

    kind: Literal[BankRuleKind.FORBIDDEN_LITERAL]
    pattern: Pattern
    ignore_case: bool = False


class RequiredMetadataRule(BankRuleBase):
    """``metadata.knots.<field>`` of a notebook, or the top-level ``<field>`` of a
    playbook, is missing or empty."""

    kind: Literal[BankRuleKind.REQUIRED_METADATA]
    field: MetadataField


class PlaybookRequirement(StrEnum):
    APPROVAL = "approval"
    """An approval step runs before the action on every path of the playbook."""
    DRY_RUN = "dry_run"
    """The action has a dry run, so the preview every run starts with shows what it
    would do (NFR-16)."""


class PlaybookActionRule(BankRuleBase):
    """An action step of a playbook that runs one of ``actions`` (an action id, or a
    capability prefix such as ``pam``) without each of ``requires``."""

    kind: Literal[BankRuleKind.PLAYBOOK_ACTION]
    actions: list[ModuleName] = Field(min_length=1, max_length=MAX_MATCHER_ITEMS)
    requires: list[PlaybookRequirement] = Field(min_length=1, max_length=2)


BankRule = Annotated[
    ForbiddenImportRule
    | ForbiddenCallRule
    | ForbiddenLiteralRule
    | RequiredMetadataRule
    | PlaybookActionRule,
    Field(discriminator="kind"),
]


class LintRulesDocument(LintDocumentModel):
    """``config/lint/rules.yaml``."""

    schema_version: int
    rules: list[BankRule] = Field(default_factory=list, max_length=MAX_BANK_RULES)


class LintCaseExpect(LintDocumentModel):
    """The bank rules the case finds, and the ones it must not find."""

    findings: list[RuleId] = Field(default_factory=list, max_length=MAX_MATCHER_ITEMS)
    absent: list[RuleId] = Field(default_factory=list, max_length=MAX_MATCHER_ITEMS)

    @model_validator(mode="after")
    def _expects_something(self) -> Self:
        if not self.findings and not self.absent:
            msg = "a case expects a finding or the absence of one"
            raise ValueError(msg)
        if set(self.findings) & set(self.absent):
            msg = "a rule is expected and absent at once"
            raise ValueError(msg)
        return self


class LintCase(LintDocumentModel):
    id: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$")]
    why: Why | None = None
    pinned: bool = False
    content: LintExample
    expect: LintCaseExpect


class LintSuiteDocument(LintDocumentModel):
    """``config/lint/tests/<suite>.yaml``: the bank's facts about its rules."""

    suite: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
    why: Why
    cases: list[LintCase] = Field(min_length=1, max_length=MAX_SUITE_CASES)


__all__ = [
    "LINT_SCHEMA_VERSION",
    "MAX_BANK_RULES",
    "MAX_PATTERN_CHARS",
    "BankRule",
    "BankRuleBase",
    "BankRuleKind",
    "ForbiddenCallRule",
    "ForbiddenImportRule",
    "ForbiddenLiteralRule",
    "LintActionFacts",
    "LintCase",
    "LintCaseExpect",
    "LintContentKind",
    "LintDocumentModel",
    "LintExample",
    "LintRulesDocument",
    "LintSeverity",
    "LintSuiteDocument",
    "PlaybookActionRule",
    "PlaybookRequirement",
    "RequiredMetadataRule",
]
