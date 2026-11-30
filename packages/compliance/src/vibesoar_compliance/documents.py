"""The YAML document formats. Each wraps a contract model and adds what only KNOTS needs.

- ``RegimeDocument``: one reporting regime (``regime`` is ``vibesoar_contracts``'
  ``ReportingRegime``) plus where it applies, its business-day calendar, the signals
  that suggest each criterion and the legal ceiling of its statutory rules.
- ``FrameworkDocument``: one control framework (``framework`` is ``ControlFramework``)
  plus legal references per control and the definition of every evidence query.

Unknown keys are rejected everywhere, so a typo in the data fails loudly at load time.
"""

from datetime import date, time
from enum import StrEnum
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from pydantic.alias_generators import to_camel

from vibesoar_contracts.breaches import BreachSignal
from vibesoar_contracts.compliance import ControlFramework, DeadlineOffset, ReportingRegime
from vibesoar_contracts.enums import TicketType
from vibesoar_contracts.ids import Slug

SCHEMA_VERSION = 1


class DocumentModel(BaseModel):
    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
    )


class Signal(StrEnum):
    """Facts KNOTS derives from a ticket and its entity graph (see ``signals.py``)."""

    INCIDENT = "incident"
    PRIORITY_HIGH = "priority_high"
    """Priority high or critical."""
    PRIORITY_CRITICAL = "priority_critical"
    MALWARE_EXECUTED = "malware_executed"
    C2_COMMUNICATION = "c2_communication"
    CREDENTIAL_THEFT = "credential_theft"
    PHISHING = "phishing"
    VULNERABILITY_EXPLOITED = "vulnerability_exploited"
    CRITICAL_ASSET_AFFECTED = "critical_asset_affected"
    CID_AFFECTED = "cid_affected"
    """Client identifying data is involved (ticket or entity classified ``cid``)."""
    EU_ENTITY_AFFECTED = "eu_entity_affected"
    """An entity carries ``jurisdiction: eu`` (for example the EU subsidiary's systems)."""
    CONTAINED = "contained"


SIGNAL_NAMES: frozenset[str] = frozenset(
    {*(s.value for s in Signal), *(s.value for s in BreachSignal)}
)
"""Every signal a criterion may name: the graph's (:class:`Signal`) and those a breach
assessment gives (``BreachSignal``, ADR 0028 PD2 and PD5; ``signals.breach_signals``)."""


def _no_ceilings(value: dict[str, DeadlineOffset]) -> bool:
    return not value


type Weekday = Literal[1, 2, 3, 4, 5, 6, 7]


def _weekend() -> list[Weekday]:
    return [6, 7]


class AtLeast(DocumentModel):
    count: int = Field(ge=1)
    of: list[str] = Field(min_length=1)

    @model_validator(mode="after")
    def _reachable(self) -> "AtLeast":
        if self.count > len(set(self.of)):
            msg = f"atLeast {self.count} of {len(set(self.of))} items can never hold"
            raise ValueError(msg)
        return self


class Rule(DocumentModel):
    """All given parts must hold: every ``allOf``, one of ``anyOf``, ``atLeast.count``."""

    all_of: list[str] = Field(default_factory=list)
    any_of: list[str] = Field(default_factory=list)
    at_least: AtLeast | None = None

    @model_validator(mode="after")
    def _not_empty(self) -> "Rule":
        if not (self.all_of or self.any_of or self.at_least):
            msg = "a rule needs allOf, anyOf or atLeast"
            raise ValueError(msg)
        return self

    def names(self) -> set[str]:
        return {*self.all_of, *self.any_of, *(self.at_least.of if self.at_least else [])}

    def holds(self, present: set[str]) -> bool:
        if not all(name in present for name in self.all_of):
            return False
        if self.any_of and not any(name in present for name in self.any_of):
            return False
        return self.at_least is None or (
            len(present & set(self.at_least.of)) >= self.at_least.count
        )


class Calendar(DocumentModel):
    """Business days of the authority, used by rules with ``extendOverWeekends``.

    A due time on a weekend day or holiday moves to the next business day, at
    ``extendUntil`` local time when given, else at the same local time of day.
    """

    timezone: str = "UTC"
    weekend_days: list[Weekday] = Field(
        default_factory=_weekend, description="ISO weekdays, 6 = Saturday, 7 = Sunday."
    )
    holidays: list[date] = Field(default_factory=list)
    extend_until: time | None = None

    @field_validator("extend_until", mode="before")
    @classmethod
    def _quoted_time(cls, value: object) -> object:
        """Unquoted 12:00 is the integer 720 in YAML 1.1; never read it as 00:12. A string is
        read here, so the strict validation of the configuration domain (FT-050) accepts the
        same text as the file loader; anything else is left to pydantic."""
        if value is not None and not isinstance(value, str | time):
            msg = 'extendUntil must be a quoted time such as "12:00"'
            raise ValueError(msg)
        if isinstance(value, str):
            try:
                return time.fromisoformat(value.strip())
            except ValueError:
                return value
        return value

    @field_validator("timezone")
    @classmethod
    def _known_zone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError):
            msg = f"unknown time zone {value!r}"
            raise ValueError(msg) from None
        return value

    @model_validator(mode="after")
    def _has_business_days(self) -> "Calendar":
        if len(set(self.weekend_days)) >= len(range(1, 8)):
            msg = "a calendar needs at least one business day"
            raise ValueError(msg)
        return self

    @property
    def zone(self) -> ZoneInfo:
        return ZoneInfo(self.timezone)


class RegimeDocument(DocumentModel):
    schema_version: Literal[1]
    validated: bool = Field(
        description="True only after compliance signed off this data for production use."
    )
    source: str = Field(min_length=1, max_length=500, description="Legal source of the regime.")
    channel: str = Field(
        default="", max_length=300, description="Where a person submits, outside KNOTS."
    )
    ticket_types: list[TicketType] = Field(min_length=1)
    calendar: Calendar = Field(default_factory=Calendar)
    criteria_signals: dict[Slug, Rule] = Field(default_factory=dict)
    """Which signals suggest a criterion. Criteria without an entry need a person."""
    suggest_applies: Rule | None = None
    """Which criteria suggest the regime applies. Default: any criterion met."""
    notes: dict[Slug, str] = Field(default_factory=dict)
    """Per deadline rule: how the data reads the legal text, for the reviewer."""
    statutory_ceilings: dict[Slug, DeadlineOffset] = Field(
        default_factory=dict,
        exclude_if=_no_ceilings,
        description="Per rule: the longest time its legal source allows, from an anchor "
        "(CMP7). Left out of the stored value when empty, so the regimes that state none "
        "compile byte for byte as before.",
    )
    """GDPR Art. 33(1)'s 72 hours from awareness, for example. A rule is within its
    ceiling when one of its offsets runs from the same anchor for no longer (CMP7)."""
    regime: ReportingRegime

    @model_validator(mode="after")
    def _references(self) -> "RegimeDocument":
        criteria = {c.id for c in self.regime.criteria}
        rules = {d.id for d in self.regime.deadlines}
        signals = SIGNAL_NAMES
        for criterion, rule in self.criteria_signals.items():
            if criterion not in criteria:
                msg = f"criteriaSignals names unknown criterion {criterion}"
                raise ValueError(msg)
            unknown = rule.names() - signals
            if unknown:
                msg = f"criterion {criterion} uses unknown signals {sorted(unknown)}"
                raise ValueError(msg)
        if self.suggest_applies is not None:
            unknown = self.suggest_applies.names() - criteria
            if unknown:
                msg = f"suggestApplies uses unknown criteria {sorted(unknown)}"
                raise ValueError(msg)
        for rule_id in self.notes:
            if rule_id not in rules:
                msg = f"notes name unknown deadline rule {rule_id}"
                raise ValueError(msg)
        for rule_id in self.statutory_ceilings:
            if rule_id not in rules:
                msg = f"statutoryCeilings name unknown deadline rule {rule_id}"
                raise ValueError(msg)
        return self

    @property
    def id(self) -> str:
        return self.regime.id

    def criteria_ids(self) -> set[str]:
        return {c.id for c in self.regime.criteria}

    def rule_ids(self) -> list[str]:
        return [d.id for d in self.regime.deadlines]


class EvidenceQuery(DocumentModel):
    """A query the evidence view runs against KNOTS' own records."""

    id: Slug
    title: str = Field(min_length=1, max_length=200)
    ticket_types: list[TicketType] = Field(default_factory=list)
    states: list[Slug] = Field(default_factory=list)
    window_days: int = Field(default=90, ge=1, le=3650)
    description: str = Field(default="", max_length=1000)


class FrameworkDocument(DocumentModel):
    schema_version: Literal[1]
    validated: bool
    source: str = Field(min_length=1, max_length=500)
    references: dict[str, str] = Field(default_factory=dict)
    """Legal reference per control id, for example ``Art. 21(2)(b)``."""
    evidence_queries: list[EvidenceQuery] = Field(default_factory=list)
    framework: ControlFramework

    @model_validator(mode="after")
    def _references(self) -> "FrameworkDocument":
        control_ids = [c.id for c in self.framework.controls]
        if len(set(control_ids)) != len(control_ids):
            msg = "control ids must be unique"
            raise ValueError(msg)
        query_ids = [q.id for q in self.evidence_queries]
        if len(set(query_ids)) != len(query_ids):
            msg = "evidence query ids must be unique"
            raise ValueError(msg)
        for control_id in self.references:
            if control_id not in control_ids:
                msg = f"references name unknown control {control_id}"
                raise ValueError(msg)
        for control in self.framework.controls:
            missing = set(control.evidence_queries) - set(query_ids)
            if missing:
                msg = f"control {control.id} uses undefined evidence queries {sorted(missing)}"
                raise ValueError(msg)
            if not control.out_of_scope and not control.capabilities:
                msg = f"control {control.id} is in scope but maps to no capability"
                raise ValueError(msg)
        return self

    @property
    def id(self) -> str:
        return self.framework.id
