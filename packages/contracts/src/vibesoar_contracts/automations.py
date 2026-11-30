"""Automations: "when this happens, run that playbook", switched on and off (KNOTS).

``playbookId`` names a VS-022 response playbook (``vibesoar_contracts.playbooks``); its
actions pass the action engine as usual.

Switching a rule on or off is audited. Enabling a rule whose playbook runs actions of risk
``medium`` or higher needs a second person (four-eyes): the first ``enableAutomationRule``
records the request and the rule stays off; the same call by another person switches it
on.
"""

from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import RiskClass, TicketType
from vibesoar_contracts.ids import Slug, TicketId, UserId, Uuid
from vibesoar_contracts.signals import SignalKind

MAX_CONDITIONS = 20
FOUR_EYES_RISK = frozenset({RiskClass.MEDIUM, RiskClass.HIGH, RiskClass.CRITICAL})
"""Risk classes for which enabling an automation needs a second person."""


class AutomationTriggerKind(StrEnum):
    SIGNAL_RECEIVED = "signal_received"
    TICKET_CREATED = "ticket_created"
    STATE_CHANGED = "state_changed"


class AutomationConditionField(StrEnum):
    """The fields a condition may test. Titles and descriptions are not among them."""

    SOURCE_ID = "sourceId"
    SEVERITY = "severity"
    TICKET_TYPE = "ticketType"
    PRIORITY = "priority"
    CLASSIFICATION = "classification"
    ASSIGNMENT_GROUP_ID = "assignmentGroupId"
    ENTITY_KIND = "entityKind"


class AutomationRunStatus(StrEnum):
    STARTED = "started"
    """The playbook run was started; follow it with ``playbookRunId``."""
    SKIPPED = "skipped"
    """A condition did not hold, or the rule was off."""
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class AutomationConditionOperator(StrEnum):
    EQUALS = "equals"
    NOT_EQUALS = "not_equals"
    IN = "in"


class AutomationTrigger(ContractModel):
    kind: AutomationTriggerKind
    signal_kind: SignalKind | None = Field(default=None, description="For signal_received.")
    ticket_types: list[TicketType] = Field(
        default_factory=list, description="For ticket triggers; empty for every type."
    )
    to_state: Slug | None = Field(default=None, description="For state_changed.")

    @model_validator(mode="after")
    def _shape(self) -> "AutomationTrigger":
        is_signal = self.kind is AutomationTriggerKind.SIGNAL_RECEIVED
        if is_signal != (self.signal_kind is not None):
            msg = "signal_kind is set exactly for signal_received"
            raise ValueError(msg)
        if is_signal and self.ticket_types:
            msg = "a signal trigger has no ticket types"
            raise ValueError(msg)
        if (self.kind is AutomationTriggerKind.STATE_CHANGED) != (self.to_state is not None):
            msg = "to_state is set exactly for state_changed"
            raise ValueError(msg)
        return self


class AutomationCondition(ContractModel):
    field: AutomationConditionField
    op: AutomationConditionOperator
    value: str | list[str] = Field(description="A list for ``in``, a single value otherwise.")

    @model_validator(mode="after")
    def _value(self) -> "AutomationCondition":
        if (self.op is AutomationConditionOperator.IN) != isinstance(self.value, list):
            msg = "operator in takes a list, the others a single value"
            raise ValueError(msg)
        values = self.value if isinstance(self.value, list) else [self.value]
        if not values or len(values) > 50 or any(not 1 <= len(v) <= 100 for v in values):
            msg = "between 1 and 50 values of 1 to 100 characters"
            raise ValueError(msg)
        return self


class AutomationRule(ContractModel):
    id: Slug
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    trigger: AutomationTrigger
    conditions: list[AutomationCondition] = Field(default_factory=list, max_length=MAX_CONDITIONS)
    playbook_id: Slug
    enabled: bool
    requires_approval: bool = Field(
        description="Enabling needs a second person: the playbook runs actions of risk "
        "medium or higher."
    )
    max_risk_class: RiskClass | None = Field(
        default=None,
        description="Highest risk of the actions the playbook may run; absent if it runs none.",
    )
    enable_requested_by: UserId | None = Field(
        default=None, description="Who asked to enable a rule that requires approval."
    )
    enable_requested_at: AwareDatetime | None = None
    enabled_by: UserId | None = Field(
        default=None, description="Who switched it on; the second person if it needs approval."
    )
    enabled_at: AwareDatetime | None = None
    updated_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> "AutomationRule":
        if (self.enable_requested_by is None) != (self.enable_requested_at is None):
            msg = "enable_requested_by and enable_requested_at are set together"
            raise ValueError(msg)
        if self.enabled != (self.enabled_by is not None) or (self.enabled_by is None) != (
            self.enabled_at is None
        ):
            msg = "enabled_by and enabled_at are set exactly when the rule is enabled"
            raise ValueError(msg)
        if self.max_risk_class in FOUR_EYES_RISK and not self.requires_approval:
            msg = "a playbook with actions of risk medium or higher requires approval"
            raise ValueError(msg)
        if not self.requires_approval and self.enable_requested_by is not None:
            msg = "only a rule that requires approval records an enable request"
            raise ValueError(msg)
        if self.requires_approval and self.enabled:
            if self.enable_requested_by is None:
                msg = "a rule that requires approval is enabled after a request"
                raise ValueError(msg)
            if self.enable_requested_by == self.enabled_by:
                msg = "the person who asked to enable the rule cannot also approve it"
                raise ValueError(msg)
        return self


class AutomationToggle(ContractModel):
    """Body of enable and disable: the reason, kept in the audit trail."""

    reason: str = Field(min_length=1, max_length=2000)


class AutomationRun(ContractModel):
    """One firing of a rule and its outcome."""

    id: Uuid
    rule_id: Slug
    triggered_at: AwareDatetime
    trigger_ref: str = Field(
        min_length=1, max_length=128, description="The signal or ticket that fired the rule."
    )
    ticket_id: TicketId | None = None
    playbook_run_id: Uuid | None = Field(
        default=None, description="The VS-022 playbook run the rule started."
    )
    status: AutomationRunStatus
    message: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def _started(self) -> "AutomationRun":
        if self.status is not AutomationRunStatus.SKIPPED and self.playbook_run_id is None:
            msg = "a run that was not skipped started a playbook run"
            raise ValueError(msg)
        if self.playbook_run_id is not None and self.ticket_id is None:
            msg = "a playbook run belongs to a ticket"
            raise ValueError(msg)
        return self
