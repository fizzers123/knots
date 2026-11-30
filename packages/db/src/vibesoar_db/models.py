"""SQLAlchemy models for every entity in section 4, plus outbox, audit log and secret refs.

Value sets come from ``vibesoar_contracts.enums`` and are stored as text with a CHECK
constraint, so a new value needs a migration but never a type change.
"""

from datetime import date, datetime
from decimal import Decimal
from enum import StrEnum
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    Numeric,
    Sequence,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, INET, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from vibesoar_contracts.activity import (
    MAX_STORED_ATTACHMENT_BYTES,
    AttachmentKind,
    AttachmentMediaType,
    AttachmentScanStatus,
)
from vibesoar_contracts.automations import AutomationRunStatus
from vibesoar_contracts.config import (
    AccessTestEnvironment,
    AccessTestRunStatus,
    ConfigActivationKind,
    ConfigCheckKind,
    ConfigDomainId,
    ConfigLoadRefusal,
    ConfigLoadStatus,
    ConfigProcessKind,
    ConfigVersionOrigin,
    ConfigVersionStatus,
    RestorePrevious,
    ShadowEvaluationStatus,
)
from vibesoar_contracts.connector_content import (
    ConnectorActivationKind,
    ConnectorCheckKind,
    ConnectorLoadRefusal,
    ConnectorLoadStatus,
    ConnectorProcessKind,
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorTestEnvironment,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.content_tests import (
    CanaryRunStatus,
    CanaryTrigger,
    ScenarioEnvironment,
    ScenarioRunStatus,
    ShadowRunStatus,
)
from vibesoar_contracts.decisions import DecisionStatus, FallbackReason
from vibesoar_contracts.enums import (
    AccessEndReason,
    AccessMethod,
    AccessSessionStatus,
    ActionRunStatus,
    ActivityKind,
    ActivityVisibility,
    ApprovalDecision,
    ApprovalSubjectType,
    Capability,
    Classification,
    ConnectorImplementation,
    ContextSectionKind,
    ContextStatus,
    EdgeKind,
    EntityKind,
    Priority,
    RiskClass,
    Role,
    Step,
    TicketType,
    Topic,
)
from vibesoar_contracts.flows import (
    DecisionPoint,
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
)
from vibesoar_contracts.flows import RunEnvironment as FlowRunEnvironment
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_contracts.layers import (
    BronzeOutcome,
    BronzeStep,
    ConformanceEnvironment,
    LayerBackendActivationKind,
    PayloadDropped,
    ReprocessReason,
    ReprocessStatus,
)
from vibesoar_contracts.notebooks import CapabilitySwitchMode, EquivalenceRunStatus, NotebookKind
from vibesoar_contracts.portal import SecurityReportOutcome
from vibesoar_contracts.roles import RoleActivationEndReason, RoleActivationReason
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import (
    SuppressionMatchOutcome,
    SuppressionOutcome,
    SuppressionReviewReason,
    SuppressionReviewTrigger,
    SuppressionState,
    SuppressionWidth,
)
from vibesoar_contracts.tags import TagColor, TagKind
from vibesoar_contracts.ticket_details import ApplicabilityStatus, FindingSource

type JsonObject = dict[str, object]

NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

NOW = text("now()")
NEW_UUID = text("gen_random_uuid()")
JUSTIFICATION_SQL = (
    "char_length(justification) BETWEEN 20 AND 2000 "
    "AND justification = btrim(justification) "
    "AND justification !~ '[\\x01-\\x1f\\x7f-\\x9f]'"
)
"""A justification (migration 0022, BD-001): trimmed plain text, 20 to 2000 characters, no
control character, as ``vibesoar_contracts.config.Justification``."""
EMPTY_OBJECT = text("'{}'::jsonb")
EMPTY_ARRAY = text("'{}'")
EMPTY_JSON_ARRAY = text("'[]'::jsonb")


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    type_annotation_map = {  # noqa: RUF012 SQLAlchemy reads it as a plain class attribute
        datetime: DateTime(timezone=True),
        JsonObject: JSONB,
    }


ticket_number_seq = Sequence("ticket_number_seq", start=50000, metadata=Base.metadata)
"""Numbers for new ticket IDs. Seeded demo tickets use numbers below the start."""

START_TICKET_NUMBERS_AT = text("SELECT ticket_numbers_start_at(:next)")
"""The next ticket ID gets number ``:next`` (migration 0014, LIVE L5). For the seed, as the
owner: refuses a number at or below an existing ticket's, so IDs never collide; the
sequence may move back only over numbers no ticket uses."""


def enum(enum_cls: type[StrEnum], name: str) -> Enum:
    """Text column limited to the values of ``enum_cls`` by a named CHECK constraint."""
    return Enum(
        enum_cls,
        name=name,
        native_enum=False,
        create_constraint=True,
        length=40,
        values_callable=lambda members: [m.value for m in members],
        validate_strings=True,
    )


def created_at() -> Mapped[datetime]:
    return mapped_column(server_default=NOW)


ROLE_VALUES = ", ".join(f"'{r.value}'" for r in Role)
POLICY_VERSION_PATTERN = "^[a-z0-9][a-z0-9:@._-]{0,63}$"
"""``policyVersion`` as stored on tickets and action runs: ``code`` or a version id."""


class User(Base):
    """Directory cache of people known to KNOTS. Identity stays in the IdP."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(f"roles <@ ARRAY[{ROLE_VALUES}]::varchar[]", name="roles_known"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(200))
    roles: Mapped[list[str]] = mapped_column(ARRAY(String(40)), server_default=EMPTY_ARRAY)
    active: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    manager_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id"), index=True, comment="Line manager (directory), KNOTS D4."
    )
    created_at: Mapped[datetime] = created_at()
    roles_synced_at: Mapped[datetime | None] = mapped_column(
        comment="When roles were last set from a validated ID token (LV-040 RR-3)."
    )
    """``NULL``: the directory or the demo seed wrote ``roles``, never the IdP."""
    clearance: Mapped[Classification | None] = mapped_column(enum(Classification, "user_clearance"))
    """The IdP clearance claim of the latest validated ID token (CF-001); ``NULL``: never
    synced. The session's own cap comes from its token, never from this column."""
    group_ids: Mapped[list[str]] = mapped_column(ARRAY(String(64)), server_default=EMPTY_ARRAY)
    """The IdP groups of the latest validated ID token (C12), for the impact report."""
    groups_synced_at: Mapped[datetime | None] = mapped_column()
    """When ``clearance`` and ``group_ids`` were last set from a validated ID token."""


class AssignmentGroup(Base):
    __tablename__ = "assignment_groups"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    capability: Mapped[Capability] = mapped_column(enum(Capability, "capability"))
    topic: Mapped[Topic] = mapped_column(
        enum(Topic, "topic"), comment="What the team works on (ADR 0020 U4, migration 0025)."
    )
    """Data per team (``AssignmentGroup.topic``). An insert that names no topic gets the
    default of its capability from the trigger ``assignment_groups_default_topic`` (the
    backfill rule of 0025); ``exposure`` is only ever set explicitly."""


class GroupMember(Base):
    __tablename__ = "group_members"

    group_id: Mapped[str] = mapped_column(
        ForeignKey("assignment_groups.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True
    )


class StepProvider(Base):
    __tablename__ = "step_providers"

    capability: Mapped[Capability] = mapped_column(enum(Capability, "capability"), primary_key=True)
    step: Mapped[Step] = mapped_column(enum(Step, "step"), primary_key=True)
    provider: Mapped[str] = mapped_column(String(64))


class SlaPolicy(Base):
    __tablename__ = "sla_policies"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    priority: Mapped[Priority] = mapped_column(enum(Priority, "priority"))
    targets: Mapped[JsonObject] = mapped_column(server_default=EMPTY_OBJECT)


class Ticket(Base):
    """A work item. The keyset pagination indexes pair every sort key with the id as tie
    breaker (KN-011)."""

    __tablename__ = "tickets"
    __table_args__ = (
        Index("ix_tickets_queue", "assignment_group_id", "state", "priority", "created_at"),
        Index("ix_tickets_assignee_state", "assignee_id", "state"),
        CheckConstraint("parent_id IS NULL OR parent_id <> id", name="not_own_parent"),
        CheckConstraint(
            "cardinality(cid_fields) = 0 OR classification = 'cid'", name="cid_fields_need_cid"
        ),
        CheckConstraint(
            "closed_at IS NULL OR closed_at >= created_at", name="closed_after_created"
        ),
        CheckConstraint(
            "report_outcome IS NULL OR type = 'security_report'", name="report_outcome_type"
        ),
        CheckConstraint(
            f"policy_version ~ '{POLICY_VERSION_PATTERN}'", name="policy_version_format"
        ),
        CheckConstraint(
            "type <> 'data_breach' OR discovered_at IS NOT NULL", name="breach_discovered"
        ),
        Index("ix_tickets_created_at_id", "created_at", "id"),
        Index("ix_tickets_updated_at_id", "updated_at", "id"),
        Index("ix_tickets_due_at_id", "due_at", "id"),
        Index("ix_tickets_state_id", "state", "id"),
        Index("ix_tickets_priority_rank_id", text("priority_rank(priority::text)"), "id"),
        Index("ix_tickets_closed_at", "closed_at"),
        Index("ix_tickets_type", "type"),
        Index("ix_tickets_source", "source"),
        Index("ix_tickets_requester_id", "requester_id"),
        Index("ix_tickets_created_by", "created_by"),
        Index("ix_tickets_requested_for_id", "requested_for_id"),
        Index(
            "ix_tickets_title_trgm",
            "title",
            postgresql_using="gin",
            postgresql_ops={"title": "gin_trgm_ops"},
        ),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    type: Mapped[TicketType] = mapped_column(enum(TicketType, "ticket_type"))
    title: Mapped[str] = mapped_column(String(300))
    description_md: Mapped[str] = mapped_column(Text, server_default="")
    state: Mapped[str] = mapped_column(String(64))
    priority: Mapped[Priority] = mapped_column(enum(Priority, "priority"))
    classification: Mapped[Classification] = mapped_column(enum(Classification, "classification"))
    cid_fields: Mapped[list[str]] = mapped_column(ARRAY(String(64)), server_default=EMPTY_ARRAY)
    assignment_group_id: Mapped[str] = mapped_column(ForeignKey("assignment_groups.id"))
    assignee_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    requester_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    parent_id: Mapped[str | None] = mapped_column(ForeignKey("tickets.id"), index=True)
    sla_policy_id: Mapped[str | None] = mapped_column(ForeignKey("sla_policies.id"))
    discovered_at: Mapped[datetime | None] = mapped_column(
        comment="Anchor for reporting clocks (NFR-13)."
    )
    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime | None] = mapped_column()
    """Set by the trigger ``tickets_track_changes`` (0011) unless the writer sets it."""
    closed_at: Mapped[datetime | None] = mapped_column(
        comment="Maintained by tickets_track_changes from the workflow's closed states."
    )
    due_at: Mapped[datetime | None] = mapped_column()
    source: Mapped[str | None] = mapped_column(String(64), comment="Connector id or portal.")
    requested_for_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id"), comment="The person a portal request is for (named on it)."
    )
    outcome_text: Mapped[str | None] = mapped_column(
        String(500), comment="Plain-language outcome the requester reads."
    )
    report_outcome: Mapped[SecurityReportOutcome | None] = mapped_column(
        enum(SecurityReportOutcome, "security_report_outcome")
    )
    policy_version: Mapped[str | None] = mapped_column(String(64))
    """The RBAC version in force when the item entered ``waiting_for_approval`` (CF-T13)."""


class TicketDiscoveredCorrection(Base):
    """A later change of a breach's ``discovered_at`` (AN-010, ADR 0028 PD1, migration
    0048): the time before and after, the reason and who corrected it. Append-only (a
    trigger refuses every update and delete); the trigger
    ``tickets_breach_discovered_correction`` refuses to move the ``discovered_at`` of a
    ``data_breach`` unless the same transaction recorded exactly this row. Row level
    security: visible when the ticket is; inserted only for a ``data_breach``."""

    __tablename__ = "ticket_discovered_corrections"
    __table_args__ = (
        Index("ix_ticket_discovered_corrections_ticket_id", "ticket_id"),
        CheckConstraint(
            "char_length(reason) BETWEEN 20 AND 500 AND reason = btrim(reason) "
            "AND reason !~ '[\\x01-\\x1f\\x7f-\\x9f]'",
            name="reason_plain",
        ),
        CheckConstraint("previous_at <> corrected_at", name="a_change"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"))
    previous_at: Mapped[datetime] = mapped_column()
    corrected_at: Mapped[datetime] = mapped_column()
    reason: Mapped[str] = mapped_column(String(500))
    corrected_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = created_at()


class TicketWatcher(Base):
    """Who follows a ticket. Row level security: visible when the ticket is (0011)."""

    __tablename__ = "ticket_watchers"

    ticket_id: Mapped[str] = mapped_column(
        ForeignKey("tickets.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    created_at: Mapped[datetime] = created_at()


class TicketService(Base):
    """Affected services of a ticket. Row level security: visible when the ticket is."""

    __tablename__ = "ticket_services"

    ticket_id: Mapped[str] = mapped_column(
        ForeignKey("tickets.id", ondelete="CASCADE"), primary_key=True
    )
    service_id: Mapped[str] = mapped_column(ForeignKey("services.id"), primary_key=True, index=True)


class Tag(Base):
    """The tag catalog (LIVE L12). No business data. Row level security (not forced, so
    the owner writes the system tags in migration 0014): everyone reads, ``app_rw``
    inserts and updates team tags only and never deletes one."""

    __tablename__ = "tags"
    __table_args__ = (
        CheckConstraint("id ~ '^[a-z][a-z0-9_-]{1,63}$'", name="id_slug"),
        CheckConstraint("kind <> 'system' OR active", name="system_active"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    label: Mapped[str] = mapped_column(String(60))
    description: Mapped[str] = mapped_column(String(300), server_default="")
    kind: Mapped[TagKind] = mapped_column(enum(TagKind, "tag_kind"))
    color: Mapped[TagColor] = mapped_column(enum(TagColor, "tag_color"), server_default="neutral")
    active: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = created_at()
    updated_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    updated_at: Mapped[datetime] = mapped_column(server_default=NOW)


class TicketTag(Base):
    """A tag on a work item. Forced RLS: visible and writable when the ticket is; a system
    tag is added or removed only in system scope, a team tag only while it is active. Rows
    are inserted and deleted, never updated (0014)."""

    __tablename__ = "ticket_tags"
    __table_args__ = (Index("ix_ticket_tags_tag_id_ticket_id", "tag_id", "ticket_id"),)

    ticket_id: Mapped[str] = mapped_column(
        ForeignKey("tickets.id", ondelete="CASCADE"), primary_key=True
    )
    tag_id: Mapped[str] = mapped_column(ForeignKey("tags.id"), primary_key=True)
    added_by: Mapped[str | None] = mapped_column(
        ForeignKey("users.id"), comment="Absent when KNOTS tagged it (system tags)."
    )
    added_at: Mapped[datetime] = mapped_column(server_default=NOW)


class FindingDetailsRow(Base):
    """``FindingDetails`` (KN-016). Row level security: visible when the ticket is."""

    __tablename__ = "finding_details"
    __table_args__ = (
        CheckConstraint(
            "(source = 'regulator') = (authority IS NOT NULL)", name="authority_for_regulator"
        ),
        CheckConstraint("jsonb_typeof(evidence_refs) = 'array'", name="evidence_refs_array"),
    )

    ticket_id: Mapped[str] = mapped_column(
        ForeignKey("tickets.id", ondelete="CASCADE"), primary_key=True
    )
    source: Mapped[FindingSource] = mapped_column(enum(FindingSource, "finding_source"))
    authority: Mapped[str | None] = mapped_column(String(50))
    reference: Mapped[str] = mapped_column(String(100))
    remediation_owner_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    due_at: Mapped[datetime] = mapped_column()
    evidence_refs: Mapped[list[JsonObject]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)


class ExceptionDetailsRow(Base):
    """``ExceptionDetails`` (KN-016). Row level security: visible when the ticket is."""

    __tablename__ = "exception_details"
    __table_args__ = (
        CheckConstraint(
            "expires_at > coalesce(approved_at, requested_at) AND expires_at <= "
            "((coalesce(approved_at, requested_at) AT TIME ZONE 'UTC') + interval '12 months') "
            "AT TIME ZONE 'UTC'",
            name="at_most_12_months",
        ),
        CheckConstraint("reminder_at = expires_at - interval '720 hours'", name="reminder_30_days"),
        CheckConstraint(
            "approved_at IS NULL OR approved_at >= requested_at", name="approved_after_request"
        ),
        CheckConstraint(
            "jsonb_typeof(compensating_controls) = 'array' "
            "AND jsonb_array_length(compensating_controls) >= 1",
            name="compensating_controls_present",
        ),
        CheckConstraint(
            "jsonb_typeof(covered_ticket_ids) = 'array' "
            "AND NOT covered_ticket_ids @> jsonb_build_array(ticket_id)",
            name="covered_ticket_ids_valid",
        ),
        Index("ix_exception_details_expires_at", "expires_at"),
        Index("ix_exception_details_reminder_at", "reminder_at"),
    )

    ticket_id: Mapped[str] = mapped_column(
        ForeignKey("tickets.id", ondelete="CASCADE"), primary_key=True
    )
    risk_owner_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    risk_statement: Mapped[str] = mapped_column(String(2000))
    compensating_controls: Mapped[list[JsonObject]] = mapped_column(JSONB)
    requested_at: Mapped[datetime] = mapped_column()
    approved_at: Mapped[datetime | None] = mapped_column()
    expires_at: Mapped[datetime] = mapped_column()
    reminder_at: Mapped[datetime] = mapped_column()
    covered_ticket_ids: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)


class AdvisoryApplicabilityRow(Base):
    """``AdvisoryApplicability`` (KN-016). Row level security: visible when the ticket is."""

    __tablename__ = "advisory_applicability"
    __table_args__ = (
        CheckConstraint(
            "jsonb_typeof(criteria) = 'array' AND jsonb_typeof(matched_service_ids) = 'array' "
            "AND jsonb_typeof(matched_host_ids) = 'array'",
            name="lists_are_arrays",
        ),
        CheckConstraint(
            "(status = 'applicable') = (jsonb_array_length(matched_service_ids) > 0 "
            "OR jsonb_array_length(matched_host_ids) > 0)",
            name="matches_iff_applicable",
        ),
    )

    ticket_id: Mapped[str] = mapped_column(
        ForeignKey("tickets.id", ondelete="CASCADE"), primary_key=True
    )
    status: Mapped[ApplicabilityStatus] = mapped_column(
        enum(ApplicabilityStatus, "applicability_status")
    )
    checked_at: Mapped[datetime] = mapped_column()
    criteria: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    matched_service_ids: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    matched_host_ids: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    message: Mapped[str | None] = mapped_column(String(500))


class TicketSlaClock(Base):
    __tablename__ = "ticket_sla_clocks"

    ticket_id: Mapped[str] = mapped_column(
        ForeignKey("tickets.id", ondelete="CASCADE"), primary_key=True
    )
    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    due_at: Mapped[datetime] = mapped_column(index=True)
    met_at: Mapped[datetime | None] = mapped_column()
    breached: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))


class ContextSection(Base):
    __tablename__ = "context_sections"
    __table_args__ = (
        Index("ix_context_sections_bronze_refs", "bronze_refs", postgresql_using="gin"),
    )

    ticket_id: Mapped[str] = mapped_column(
        ForeignKey("tickets.id", ondelete="CASCADE"), primary_key=True
    )
    kind: Mapped[ContextSectionKind] = mapped_column(
        enum(ContextSectionKind, "context_section_kind"), primary_key=True
    )
    status: Mapped[ContextStatus] = mapped_column(enum(ContextStatus, "context_status"))
    source: Mapped[str | None] = mapped_column(String(64))
    fetched_at: Mapped[datetime | None] = mapped_column()
    message: Mapped[str | None] = mapped_column(String(500))
    data: Mapped[JsonObject] = mapped_column(server_default=EMPTY_OBJECT)
    connector_version: Mapped[int | None] = mapped_column(Integer)
    """The connector definition version asked (migration 0021, lineage); ``NULL``: code."""
    bronze_refs: Mapped[list[UUID]] = mapped_column(ARRAY(Uuid()), server_default=EMPTY_ARRAY)
    """The sealed Bronze items a requests notebook answered the section from (ND8,
    migration 0028, lineage): at most 64 ids, empty without a notebook."""


class Entity(Base):
    __tablename__ = "entities"
    __table_args__ = (
        Index(
            "ix_entities_display_name_trgm",
            "display_name",
            postgresql_using="gin",
            postgresql_ops={"display_name": "gin_trgm_ops"},
        ),
    )

    id: Mapped[str] = mapped_column(String(256), primary_key=True)
    kind: Mapped[EntityKind] = mapped_column(enum(EntityKind, "entity_kind"), index=True)
    display_name: Mapped[str] = mapped_column(String(300))
    attributes: Mapped[JsonObject] = mapped_column(server_default=EMPTY_OBJECT)
    sources: Mapped[list[str]] = mapped_column(ARRAY(String(64)), server_default=EMPTY_ARRAY)
    updated_at: Mapped[datetime] = mapped_column(server_default=NOW)


class EntityAlias(Base):
    """Identity resolution: every known name of an entity points to its one node."""

    __tablename__ = "entity_aliases"

    alias: Mapped[str] = mapped_column(String(256), primary_key=True)
    entity_id: Mapped[str] = mapped_column(
        ForeignKey("entities.id", ondelete="CASCADE"), index=True
    )
    source: Mapped[str | None] = mapped_column(String(64))


class Edge(Base):
    __tablename__ = "edges"
    __table_args__ = (
        UniqueConstraint("from_id", "to_id", "kind"),
        Index("ix_edges_from_kind", "from_id", "kind"),
        Index("ix_edges_to_kind", "to_id", "kind"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    from_id: Mapped[str] = mapped_column(ForeignKey("entities.id", ondelete="CASCADE"))
    to_id: Mapped[str] = mapped_column(ForeignKey("entities.id", ondelete="CASCADE"))
    kind: Mapped[EdgeKind] = mapped_column(enum(EdgeKind, "edge_kind"))
    sources: Mapped[list[str]] = mapped_column(ARRAY(String(64)), server_default=EMPTY_ARRAY)


class Provenance(Base):
    __tablename__ = "provenance"

    object_id: Mapped[str] = mapped_column(
        ForeignKey("entities.id", ondelete="CASCADE"), primary_key=True
    )
    request_ticket_id: Mapped[str | None] = mapped_column(ForeignKey("tickets.id"), index=True)
    business_owner_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    technical_owner_group_id: Mapped[str | None] = mapped_column(ForeignKey("assignment_groups.id"))
    reason: Mapped[str] = mapped_column(String(2000), server_default="")
    next_review_at: Mapped[datetime | None] = mapped_column(index=True)


class Approval(Base):
    __tablename__ = "approvals"
    __table_args__ = (
        CheckConstraint("approver_id IS NULL OR approver_id <> requested_by", name="four_eyes"),
        CheckConstraint(
            "(decision IS NULL) = (approver_id IS NULL) "
            "AND (decision IS NULL) = (decided_at IS NULL)",
            name="decided_together",
        ),
        CheckConstraint("step >= 1", name="step_positive"),
        Index("ix_approvals_subject", "subject_type", "subject_id"),
        Index(
            "ix_approvals_pending",
            "approver_group_id",
            postgresql_where=text("decision IS NULL"),
        ),
        CheckConstraint(
            "assigned_to IS NULL OR assigned_to <> requested_by", name="assigned_four_eyes"
        ),
        CheckConstraint(
            "assigned_to IS NULL OR approver_id IS NULL OR approver_id = assigned_to",
            name="decided_by_assignee",
        ),
        Index(
            "ix_approvals_pending_assigned",
            "assigned_to",
            postgresql_where=text("decision IS NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    subject_type: Mapped[ApprovalSubjectType] = mapped_column(
        enum(ApprovalSubjectType, "approval_subject_type")
    )
    subject_id: Mapped[str] = mapped_column(String(64))
    step: Mapped[int] = mapped_column(Integer, server_default=text("1"))
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    approver_group_id: Mapped[str | None] = mapped_column(ForeignKey("assignment_groups.id"))
    approver_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    assigned_to: Mapped[str | None] = mapped_column(
        ForeignKey("users.id"),
        comment="The person routing assigned this step to (line manager, service owner).",
    )
    decision: Mapped[ApprovalDecision | None] = mapped_column(
        enum(ApprovalDecision, "approval_decision")
    )
    note: Mapped[str] = mapped_column(String(2000), server_default="")
    created_at: Mapped[datetime] = created_at()
    decided_at: Mapped[datetime | None] = mapped_column()


class ActivityEntry(Base):
    __tablename__ = "activity_entries"
    __table_args__ = (Index("ix_activity_entries_ticket_time", "ticket_id", "created_at"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"))
    kind: Mapped[ActivityKind] = mapped_column(enum(ActivityKind, "activity_kind"))
    actor_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    via: Mapped[str | None] = mapped_column(String(64))
    text_md: Mapped[str] = mapped_column(Text)
    entity_ref: Mapped[str | None] = mapped_column(String(256))
    event_ref: Mapped[str | None] = mapped_column(String(128))
    classification: Mapped[Classification] = mapped_column(
        enum(Classification, "classification"), server_default="internal"
    )
    contains_cid: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    visibility: Mapped[ActivityVisibility] = mapped_column(
        enum(ActivityVisibility, "activity_visibility"), server_default="internal"
    )
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"))
    created_at: Mapped[datetime] = created_at()
    edited_at: Mapped[datetime | None] = mapped_column()


class ActivityEntryVersion(Base):
    """Earlier text of an edited comment. Append-only and under RLS like activity_entries."""

    __tablename__ = "activity_entry_versions"
    __table_args__ = (UniqueConstraint("entry_id", "version"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    entry_id: Mapped[UUID] = mapped_column(ForeignKey("activity_entries.id"))
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    text_md: Mapped[str] = mapped_column(Text)
    classification: Mapped[Classification] = mapped_column(enum(Classification, "classification"))
    contains_cid: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    edited_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = created_at()


class Notification(Base):
    """In-app notification. Holds references only, never ticket content (NFR-07).

    ``kind = 'mention'`` rows are the record of who was mentioned on a ticket (involvement).
    """

    __tablename__ = "notifications"
    __table_args__ = (
        Index("ix_notifications_unread", "user_id", postgresql_where=text("read_at IS NULL")),
        Index("ix_notifications_user_kind_ticket", "user_id", "kind", "ticket_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(40))
    ticket_id: Mapped[str | None] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"))
    actor_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = created_at()
    read_at: Mapped[datetime | None] = mapped_column()


class ActionRun(Base):
    __tablename__ = "action_runs"
    __table_args__ = (
        CheckConstraint("approved_by IS NULL OR approved_by <> requested_by", name="four_eyes"),
        Index("ix_action_runs_ticket_time", "ticket_id", "created_at"),
        CheckConstraint(
            f"policy_version ~ '{POLICY_VERSION_PATTERN}'", name="policy_version_format"
        ),
        CheckConstraint(
            "(planned_connector_version IS NULL OR planned_connector_version >= 1) "
            "AND (connector_version IS NULL OR connector_version >= 1)",
            name="connector_versions_positive",
        ),
        CheckConstraint("content_sha256 ~ '^[0-9a-f]{64}$'", name="content_sha256_hex"),
        CheckConstraint(
            "(connector_version IS NULL) = (content_sha256 IS NULL) "
            "AND (connector_version IS NULL OR implementation IS NOT NULL)",
            name="executed_version_recorded",
        ),
        CheckConstraint(
            "(planned_connector_chain IS NULL OR planned_connector_version IS NOT NULL) "
            "AND (connector_chain IS NULL OR connector_version IS NOT NULL)",
            name="chains_name_their_versions",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    action_id: Mapped[str] = mapped_column(String(64))
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"))
    params: Mapped[JsonObject] = mapped_column(server_default=EMPTY_OBJECT)
    dry_run: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    targets: Mapped[list[str]] = mapped_column(ARRAY(String(256)), server_default=EMPTY_ARRAY)
    status: Mapped[ActionRunStatus] = mapped_column(enum(ActionRunStatus, "action_run_status"))
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    approved_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True)
    result: Mapped[JsonObject | None] = mapped_column()
    created_at: Mapped[datetime] = created_at()
    finished_at: Mapped[datetime | None] = mapped_column()
    policy_version: Mapped[str | None] = mapped_column(String(64))
    """The RBAC version in force when the run was submitted for approval (CF-T13)."""
    planned_connector_version: Mapped[int | None] = mapped_column(Integer)
    """The connector definition version at request and approval (CN-001, CG16)."""
    connector_version: Mapped[int | None] = mapped_column(Integer)
    """The connector definition version that executed the run; ``NULL``: code."""
    implementation: Mapped[ConnectorImplementation | None] = mapped_column(
        enum(ConnectorImplementation, "connector_implementation")
    )
    content_sha256: Mapped[str | None] = mapped_column(String(64))
    """The content hash of the executing version (CG16); ``NULL``: code."""
    planned_connector_chain: Mapped[str | None] = mapped_column(String(64))
    """The ``connector_versions`` chain of ``planned_connector_version`` (NB-050b): the
    connector id, or ``<capability>--act-<source>-<action>`` for an Act notebook."""
    connector_chain: Mapped[str | None] = mapped_column(String(64))
    """The ``connector_versions`` chain of ``connector_version`` (NB-050b)."""


class CtiSightingPost(Base):
    """A sighting run's accepted publish POST and the status id it answered (migration 0052,
    AN-034): a retry follows that status and never posts again. Forced RLS: system scope
    only, insert and read."""

    __tablename__ = "cti_sighting_posts"
    __table_args__ = (
        CheckConstraint("status_id ~ '^[A-Za-z0-9._~-]{1,128}$'", name="status_id_segment"),
    )

    run_id: Mapped[UUID] = mapped_column(
        ForeignKey("action_runs.id", ondelete="CASCADE"), primary_key=True
    )
    status_id: Mapped[str] = mapped_column(String(128))
    posted_at: Mapped[datetime] = mapped_column(server_default=NOW)


class CtiRead(Base):
    """The latest read of each collection of each ``taxii-cti`` instance (migration 0060,
    AN-050): the counts of its ``cti.ingested`` record (objects read, accepted, context,
    refused per reason code) and, for a read that failed part-way, its code. ``read_id`` is
    the record's outbox ``event_id``. A row is replaced only by a read that finished later.
    Ids, counts, codes and times only; forced RLS, system scope."""

    __tablename__ = "cti_reads"
    __table_args__ = (
        CheckConstraint("instance_id ~ '^[a-z][a-z0-9_-]{1,63}$'", name="instance"),
        CheckConstraint("collection_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'", name="collection"),
        CheckConstraint("read >= 0 AND accepted >= 0 AND context >= 0", name="counts"),
        CheckConstraint("jsonb_typeof(refused) = 'object'", name="refused_object"),
        CheckConstraint("failed IS NULL OR failed ~ '^[a-z][a-z0-9_]{0,59}$'", name="failed_code"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    collection_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    read_id: Mapped[UUID] = mapped_column()
    finished_at: Mapped[datetime] = mapped_column()
    read: Mapped[int] = mapped_column(Integer)
    accepted: Mapped[int] = mapped_column(Integer)
    context: Mapped[int] = mapped_column(Integer)
    refused: Mapped[JsonObject] = mapped_column(server_default=EMPTY_OBJECT)
    failed: Mapped[str | None] = mapped_column(String(60))
    updated_at: Mapped[datetime] = mapped_column(server_default=NOW)


class AccessSession(Base):
    __tablename__ = "access_sessions"
    __table_args__ = (
        Index("ix_access_sessions_open", "ticket_id", postgresql_where=text("ended_at IS NULL")),
        Index("ix_access_sessions_expiry", "expires_at", postgresql_where=text("ended_at IS NULL")),
        Index(
            "ix_access_sessions_review_pending",
            "ticket_id",
            postgresql_where=text("review_required AND reviewed_by IS NULL"),
        ),
        CheckConstraint(
            "reviewed_by IS NULL OR reviewed_by <> requested_by", name="review_four_eyes"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"))
    target_entity_id: Mapped[str] = mapped_column(ForeignKey("entities.id"))
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    role: Mapped[str] = mapped_column(String(64))
    pam_provider: Mapped[str] = mapped_column(String(64))
    account: Mapped[str] = mapped_column(String(128))
    method: Mapped[AccessMethod] = mapped_column(enum(AccessMethod, "access_method"))
    status: Mapped[AccessSessionStatus] = mapped_column(
        enum(AccessSessionStatus, "access_session_status")
    )
    started_at: Mapped[datetime | None] = mapped_column()
    expires_at: Mapped[datetime | None] = mapped_column()
    ended_at: Mapped[datetime | None] = mapped_column()
    end_reason: Mapped[AccessEndReason | None] = mapped_column(
        enum(AccessEndReason, "access_end_reason")
    )
    recording_ref: Mapped[str | None] = mapped_column(String(256))
    review_required: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    reviewed_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    reviewed_at: Mapped[datetime | None] = mapped_column()
    created_at: Mapped[datetime] = created_at()


class RoleActivation(Base):
    """A person's activation of an eligible role for a time box, per KNOTS session (LV-040,
    migration 0016).

    ``app_rw`` inserts rows and may only close an open one (``ended_at``, ``end_reason``);
    a trigger refuses every other change, and nobody but the owner deletes (NFR-06). At
    most one open row per session and role. The time box (8 h at most, never starting or
    ending in the future, ``expired`` exactly at the expiry) holds in the database too.
    No foreign key to ``users``: a person who signs in before the directory sync still
    gets their default role.
    """

    __tablename__ = "role_activations"
    __table_args__ = (
        Index(
            "ix_role_activations_open_role",
            "session_id",
            "role",
            unique=True,
            postgresql_where=text("ended_at IS NULL"),
        ),
        Index("ix_role_activations_user_started", "user_id", "started_at"),
        Index("ix_role_activations_due", "expires_at", postgresql_where=text("ended_at IS NULL")),
        CheckConstraint(f"role IN ({ROLE_VALUES})", name="role_known"),
        CheckConstraint("expires_at > started_at", name="expires_after_start"),
        CheckConstraint("(ended_at IS NULL) = (end_reason IS NULL)", name="ended_with_reason"),
        CheckConstraint("ended_at IS NULL OR ended_at >= started_at", name="ended_after_start"),
        CheckConstraint("expires_at - started_at <= interval '8 hours'", name="time_box_max"),
        CheckConstraint("ended_at IS NULL OR ended_at <= expires_at", name="ended_by_expiry"),
        CheckConstraint(
            "end_reason IS DISTINCT FROM 'expired' OR ended_at = expires_at",
            name="expired_at_expiry",
        ),
        CheckConstraint(
            "(reason = 'requested') = (justification IS NOT NULL)", name="justified_if_requested"
        ),
        CheckConstraint("char_length(justification) <= 200", name="justification_length"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    user_id: Mapped[str] = mapped_column(String(64))
    role: Mapped[str] = mapped_column(String(40))
    session_id: Mapped[UUID] = mapped_column()
    reason: Mapped[RoleActivationReason] = mapped_column(
        enum(RoleActivationReason, "role_activation_reason")
    )
    started_at: Mapped[datetime] = mapped_column()
    expires_at: Mapped[datetime] = mapped_column()
    ended_at: Mapped[datetime | None] = mapped_column()
    end_reason: Mapped[RoleActivationEndReason | None] = mapped_column(
        enum(RoleActivationEndReason, "role_activation_end_reason")
    )
    justification: Mapped[str | None] = mapped_column(String(200))
    ticket_id: Mapped[str | None] = mapped_column(String(32))


class Service(Base):
    """A business application from the CMDB (``AA-<4 digits>``). Inventory metadata, no RLS."""

    __tablename__ = "services"
    __table_args__ = (CheckConstraint("id ~ '^AA-[0-9]{4}$'", name="id_format"),)

    id: Mapped[str] = mapped_column(String(7), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(String(2000), server_default="")
    criticality: Mapped[ServiceCriticality] = mapped_column(
        enum(ServiceCriticality, "service_criticality")
    )
    data_classification: Mapped[Classification] = mapped_column(
        enum(Classification, "classification")
    )
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    business_unit: Mapped[str] = mapped_column(String(100))
    source: Mapped[str] = mapped_column(String(64), server_default="servicenow-cmdb")
    synced_at: Mapped[datetime | None] = mapped_column(comment="Last sync from the CMDB.")


class ServiceInstance(Base):
    """One environment of a service (``AT-<4 digits>``). Inventory metadata, no RLS."""

    __tablename__ = "service_instances"
    __table_args__ = (CheckConstraint("id ~ '^AT-[0-9]{4}$'", name="id_format"),)

    id: Mapped[str] = mapped_column(String(7), primary_key=True)
    service_id: Mapped[str] = mapped_column(
        ForeignKey("services.id", ondelete="CASCADE"), index=True
    )
    environment: Mapped[Environment] = mapped_column(enum(Environment, "environment"))
    name: Mapped[str] = mapped_column(String(200))
    synced_at: Mapped[datetime | None] = mapped_column()


class Signal(Base):
    """One item from a source (ADR 0013). Forced RLS: linked signals follow their ticket,
    unlinked ones need system scope or ``vibesoar.unlinked_signals``; counts for everyone
    else only through ``signal_stats()``."""

    __tablename__ = "signals"
    __table_args__ = (
        UniqueConstraint("source_id", "external_id"),
        CheckConstraint(
            "disposition <> 'correlated' OR ticket_id IS NOT NULL", name="correlated_has_ticket"
        ),
        CheckConstraint("disposition <> 'new' OR ticket_id IS NULL", name="new_has_no_ticket"),
        CheckConstraint("jsonb_typeof(entity_refs) = 'array'", name="entity_refs_array"),
        Index("ix_signals_source_received", "source_id", "received_at"),
        Index("ix_signals_received_at", "received_at"),
        Index("ix_signals_ticket_id", "ticket_id"),
        Index(
            "ix_signals_unlinked",
            "received_at",
            postgresql_where=text("ticket_id IS NULL"),
        ),
        Index("ix_signals_testing", "received_at", postgresql_where=text("testing")),
        CheckConstraint(
            "integrity_reason IS NULL OR integrity_reason IN ('canary_impersonation')",
            name="integrity_reason_known",
        ),
        CheckConstraint("NOT (testing AND integrity_reason IS NOT NULL)", name="testing_is_clean"),
        Index(
            "ix_signals_entity_refs",
            "entity_refs",
            postgresql_using="gin",
            postgresql_ops={"entity_refs": "jsonb_path_ops"},
        ),
        Index(
            "ix_signals_suppression_id",
            "suppression_id",
            postgresql_where=text("suppression_id IS NOT NULL"),
        ),
        CheckConstraint(
            "suppression_id IS NULL OR disposition = 'suppressed' "
            "OR (disposition = 'correlated' AND ticket_id IS NOT NULL)",
            name="suppression_disposition",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    source_id: Mapped[str] = mapped_column(String(64))
    external_id: Mapped[str] = mapped_column(String(200))
    kind: Mapped[SignalKind] = mapped_column(enum(SignalKind, "signal_kind"))
    severity: Mapped[SignalSeverity] = mapped_column(enum(SignalSeverity, "signal_severity"))
    title: Mapped[str] = mapped_column(String(300))
    observed_at: Mapped[datetime] = mapped_column()
    received_at: Mapped[datetime] = mapped_column(server_default=NOW)
    entity_refs: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    ticket_id: Mapped[str | None] = mapped_column(ForeignKey("tickets.id"))
    disposition: Mapped[SignalDisposition] = mapped_column(
        enum(SignalDisposition, "signal_disposition")
    )
    classification: Mapped[Classification] = mapped_column(
        enum(Classification, "classification"), server_default="internal"
    )
    testing: Mapped[bool] = mapped_column(
        Boolean,
        server_default=text("false"),
        comment="Canary or scenario signal (LIVE L9); left out of signal_stats().",
    )
    integrity_reason: Mapped[str | None] = mapped_column(
        String(40),
        comment="Possible tampering (migration 0015): canary_impersonation, a real signal "
        "that looks like a canary without a canary run that registered it.",
    )
    suppression_id: Mapped[str | None] = mapped_column(
        ForeignKey("suppressions.id"),
        comment="The SOC suppression that hid it, or lowered the priority of the work item it "
        "opened (migration 0042, FT-030).",
    )


suppression_number_seq = Sequence("suppression_number_seq", start=1, metadata=Base.metadata)
"""Numbers of ``SUP-<n>`` (migration 0042)."""
suppression_revision_seq = Sequence("suppression_revision_seq", start=1, metadata=Base.metadata)
"""Moves on every insert and update of ``suppressions``: the worker's matching cache
reloads when ``max(revision_seq)`` moves (ADR 0025 S2)."""


class Suppression(Base):
    """A suppression the SOC set within the ``detection`` guardrails (migration 0042, FT-030,
    ADR 0025). Forced RLS following the creating ticket; the state machine and the
    immutable scope are a trigger; never deleted."""

    __tablename__ = "suppressions"
    __table_args__ = (
        Index("ix_suppressions_ticket_id", "ticket_id"),
        Index("ix_suppressions_source_id_state", "source_id", "state"),
        CheckConstraint("id ~ '^SUP-[1-9][0-9]{0,8}$'", name="id_format"),
        CheckConstraint("revision >= 1 AND renewals >= 0", name="counts_positive"),
        CheckConstraint(
            "starts_at IS NULL OR (expires_at > starts_at "
            "AND expires_at <= starts_at + interval '90 days')",
            name="expiry_bounded",
        ),
        CheckConstraint("state <> 'active' OR starts_at IS NOT NULL", name="active_has_started"),
        CheckConstraint(
            "jsonb_typeof(kinds) = 'array' AND jsonb_array_length(kinds) >= 1 "
            "AND NOT kinds ?| array['reported_mail', 'portal_report']",
            name="kinds_suppressible",
        ),
        CheckConstraint(
            "jsonb_typeof(severities) = 'array' AND jsonb_array_length(severities) >= 1 "
            "AND NOT severities ?| array['high', 'critical']",
            name="severities_suppressible",
        ),
        CheckConstraint(
            "coalesce(detection_category, detection_title, detection_title_prefix, "
            "detection_rule_id) IS NOT NULL",
            name="detection_key",
        ),
        CheckConstraint(
            "jsonb_typeof(entity_ids) = 'array' "
            "AND (jsonb_array_length(entity_ids) = 0 OR service_id IS NULL)",
            name="entities_or_service",
        ),
        CheckConstraint("classification <> 'cid'", name="never_cid"),
        CheckConstraint(
            "char_length(reason) BETWEEN 20 AND 500 AND reason = btrim(reason) "
            "AND reason !~ '[\\x01-\\x1f\\x7f]'",
            name="reason_plain",
        ),
        CheckConstraint(
            "(state = 'suspended') = (review_reason IS NOT NULL)", name="review_reason_suspended"
        ),
        CheckConstraint(
            "pending_revision IS NULL OR (pending_revision > revision "
            "AND state IN ('active', 'suspended'))",
            name="pending_revision_next",
        ),
        CheckConstraint(
            "review_note IS NULL OR (char_length(review_note) BETWEEN 20 AND 500 "
            "AND review_note = btrim(review_note) AND review_note !~ '[\\x01-\\x1f\\x7f]' "
            "AND reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL)",
            name="review_note_plain",
        ),
    )

    id: Mapped[str] = mapped_column(String(20), primary_key=True)
    revision: Mapped[int] = mapped_column(Integer, server_default=text("1"))
    state: Mapped[SuppressionState] = mapped_column(enum(SuppressionState, "suppression_state"))
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"))
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(server_default=NOW)
    source_id: Mapped[str] = mapped_column(String(64))
    kinds: Mapped[list[str]] = mapped_column(JSONB)
    severities: Mapped[list[str]] = mapped_column(JSONB)
    detection_category: Mapped[str | None] = mapped_column(String(64))
    detection_title: Mapped[str | None] = mapped_column(String(300))
    detection_title_prefix: Mapped[str | None] = mapped_column(String(300))
    detection_rule_id: Mapped[str | None] = mapped_column(String(64))
    entity_ids: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    service_id: Mapped[str | None] = mapped_column(String(7))
    width: Mapped[SuppressionWidth] = mapped_column(enum(SuppressionWidth, "suppression_width"))
    outcome: Mapped[SuppressionOutcome] = mapped_column(
        enum(SuppressionOutcome, "suppression_outcome")
    )
    reason: Mapped[str] = mapped_column(String(500))
    starts_at: Mapped[datetime | None] = mapped_column()
    expires_at: Mapped[datetime] = mapped_column()
    renewals: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    classification: Mapped[Classification] = mapped_column(enum(Classification, "classification"))
    guardrails_version: Mapped[str] = mapped_column(String(40))
    review_reason: Mapped[SuppressionReviewReason | None] = mapped_column(
        enum(SuppressionReviewReason, "suppression_review_reason")
    )
    ended_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    ended_at: Mapped[datetime | None] = mapped_column()
    end_reason: Mapped[str | None] = mapped_column(String(500))
    revision_seq: Mapped[int] = mapped_column(
        BigInteger, server_default=text("nextval('suppression_revision_seq')")
    )
    pending_revision: Mapped[int | None] = mapped_column(
        Integer,
        comment="The renewal that waits for its approvals (above revision), FT-030 step 2b.",
    )
    reminded_expires_at: Mapped[datetime | None] = mapped_column(
        comment="The expiry the three-day reminder was sent for."
    )
    reviewed_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    reviewed_at: Mapped[datetime | None] = mapped_column()
    review_note: Mapped[str | None] = mapped_column(String(500))
    """The last review's note (plain text, never logged, never in a notification)."""


class SuppressionRevision(Base):
    """One revision of a suppression's scope (migration 0042): insert-only. Approvals bind
    to the revision and its scope hash (ADR 0025 S5)."""

    __tablename__ = "suppression_revisions"
    __table_args__ = (
        CheckConstraint("revision >= 1", name="revision_positive"),
        CheckConstraint("scope_sha256 ~ '^[0-9a-f]{64}$'", name="scope_sha256_hex"),
        CheckConstraint(
            "preview_sha256 IS NULL OR preview_sha256 ~ '^[0-9a-f]{64}$'",
            name="preview_sha256_hex",
        ),
        CheckConstraint("jsonb_typeof(scope) = 'object'", name="scope_object"),
        CheckConstraint(
            "jsonb_typeof(approval_steps) = 'array' AND approval_steps ? 'peer' "
            'AND approval_steps <@ \'["peer", "soc_lead"]\'::jsonb',
            name="approval_steps_known",
        ),
        CheckConstraint("jsonb_typeof(requester_roles) = 'array'", name="requester_roles_array"),
    )

    suppression_id: Mapped[str] = mapped_column(ForeignKey("suppressions.id"), primary_key=True)
    revision: Mapped[int] = mapped_column(Integer, primary_key=True)
    scope: Mapped[JsonObject] = mapped_column()
    scope_sha256: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[SuppressionOutcome] = mapped_column(
        enum(SuppressionOutcome, "suppression_outcome")
    )
    expires_at: Mapped[datetime] = mapped_column()
    preview: Mapped[JsonObject | None] = mapped_column()
    preview_sha256: Mapped[str | None] = mapped_column(String(64))
    guardrails_version: Mapped[str] = mapped_column(String(40))
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    requested_at: Mapped[datetime] = mapped_column(server_default=NOW)
    approval_steps: Mapped[list[str]] = mapped_column(
        JSONB, server_default=text("'[\"peer\"]'::jsonb")
    )
    """The steps the revision needed under the guardrails in force at its request (0044)."""
    requester_roles: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    """The roles its requester worked in at the request (0044)."""


class SuppressionMatch(Base):
    """One signal a suppression matched, and what it did (migration 0042, ADR 0025 S4):
    insert-only. ``signal_id`` has no foreign key: the signal may be purged after 90 days,
    and the row stays as the creating ticket's evidence. Forced RLS following the creating
    ticket, capped by the row's classification."""

    __tablename__ = "suppression_matches"
    __table_args__ = (
        Index("ix_suppression_matches_suppression_id_matched_at", "suppression_id", "matched_at"),
        Index("ix_suppression_matches_matched_at", "matched_at"),
        Index(
            "ix_suppression_matches_entity_ids",
            "entity_ids",
            postgresql_using="gin",
            postgresql_ops={"entity_ids": "jsonb_path_ops"},
        ),
        CheckConstraint("jsonb_typeof(entity_ids) = 'array'", name="entity_ids_array"),
        CheckConstraint(
            "outcome <> 'joined_open_case' OR ticket_id IS NOT NULL",
            name="joined_has_ticket",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    suppression_id: Mapped[str] = mapped_column(ForeignKey("suppressions.id"))
    revision: Mapped[int] = mapped_column(Integer)
    signal_id: Mapped[UUID | None] = mapped_column()
    source_id: Mapped[str] = mapped_column(String(64))
    external_id: Mapped[str] = mapped_column(String(200))
    kind: Mapped[SignalKind] = mapped_column(enum(SignalKind, "signal_kind"))
    severity: Mapped[SignalSeverity] = mapped_column(enum(SignalSeverity, "signal_severity"))
    observed_at: Mapped[datetime] = mapped_column()
    matched_at: Mapped[datetime] = mapped_column(server_default=NOW)
    entity_ids: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    classification: Mapped[Classification] = mapped_column(enum(Classification, "classification"))
    outcome: Mapped[SuppressionMatchOutcome] = mapped_column(
        enum(SuppressionMatchOutcome, "suppression_match_outcome")
    )
    ticket_id: Mapped[str | None] = mapped_column(String(64))
    """The work item it joined, or the one it opened at a lower priority."""


class SuppressionMatchDay(Base):
    """One suppression's matches of one UTC day, noted once by the sweep with the SHA-256 of
    the day's sorted match ids (migration 0044, ADR 0025 S4): insert-only, RLS following the
    suppression."""

    __tablename__ = "suppression_match_days"
    __table_args__ = (
        CheckConstraint(
            "suppressed >= 0 AND downgraded >= 0 AND joined_open_case >= 0 "
            "AND canary_not_suppressed >= 0 "
            "AND suppressed + downgraded + joined_open_case + canary_not_suppressed >= 1",
            name="counts",
        ),
        CheckConstraint("digest_sha256 ~ '^[0-9a-f]{64}$'", name="digest_sha256_hex"),
        CheckConstraint("last_match_at >= first_match_at", name="last_after_first"),
    )

    suppression_id: Mapped[str] = mapped_column(ForeignKey("suppressions.id"), primary_key=True)
    day: Mapped[date] = mapped_column(primary_key=True)
    suppressed: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    downgraded: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    joined_open_case: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    canary_not_suppressed: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    first_match_at: Mapped[datetime] = mapped_column()
    last_match_at: Mapped[datetime] = mapped_column()
    digest_sha256: Mapped[str] = mapped_column(String(64))
    noted_at: Mapped[datetime] = mapped_column(server_default=NOW)


class SuppressionReviewRecord(Base):
    """One review trigger of a suppression (migration 0044, ADR 0025 S4, Q3): unique per
    suppression and trigger reference, so one incident triggers a review once. Insert-only,
    RLS following the suppression."""

    __tablename__ = "suppression_reviews"
    __table_args__ = (
        UniqueConstraint("suppression_id", "trigger_ref"),
        CheckConstraint(
            "trigger <> 'flagged' OR (match_id IS NOT NULL AND triggered_by IS NOT NULL)",
            name="flag_names_match",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    suppression_id: Mapped[str] = mapped_column(ForeignKey("suppressions.id"))
    revision: Mapped[int] = mapped_column(Integer)
    trigger: Mapped[SuppressionReviewTrigger] = mapped_column(
        enum(SuppressionReviewTrigger, "suppression_review_trigger")
    )
    trigger_ref: Mapped[str] = mapped_column(String(80))
    """``ticket:<id>``, ``signal:<uuid>``, ``match:<id>`` or ``volume:<day>``."""
    ticket_id: Mapped[str | None] = mapped_column(String(32))
    """The incident that triggered it, if one did."""
    match_id: Mapped[int | None] = mapped_column(ForeignKey("suppression_matches.id"))
    triggered_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    note: Mapped[str | None] = mapped_column(String(500))
    """The flagging analyst's note, or the reason of a suspend-all (plain text)."""
    triggered_at: Mapped[datetime] = mapped_column(server_default=NOW)


class SignalIntakeCounter(Base):
    """Per source and hour (UTC): items rejected at the boundary and duplicates. Counts
    only, so no RLS. Malformed items are never stored, only counted here."""

    __tablename__ = "signal_intake_counters"
    __table_args__ = (
        CheckConstraint("rejected >= 0 AND duplicates >= 0", name="counts_not_negative"),
    )

    source_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    bucket_start: Mapped[datetime] = mapped_column(primary_key=True)
    rejected: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    duplicates: Mapped[int] = mapped_column(Integer, server_default=text("0"))


class SignalSourceCursor(Base):
    """Where the signal intake continues reading one source (migration 0012): the
    publication time of the last item read and the ids processed at exactly that time.
    Ids and times only, so no RLS."""

    __tablename__ = "signal_source_cursors"
    __table_args__ = (
        CheckConstraint(
            "jsonb_typeof(boundary_ids) = 'array' AND jsonb_array_length(boundary_ids) <= 5000",
            name="boundary_ids_array",
        ),
    )

    source_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    cursor_at: Mapped[datetime] = mapped_column()
    boundary_ids: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    updated_at: Mapped[datetime] = mapped_column(server_default=NOW)


class Flow(Base):
    """A notebook flow (ADR 0011). Platform metadata, no business data, no RLS. The TEST
    and PROD versions are the versions with status ``in_test`` and ``in_prod``."""

    __tablename__ = "flows"
    __table_args__ = (
        CheckConstraint(
            "repository_path ~ '^flows/[a-z0-9][a-z0-9_-]{0,63}/$' OR (notebook_stem IS NOT NULL "
            "AND repository_path IN ('capabilities/' || capability_id || '/' || notebook_stem "
            "|| '.ipynb', 'capabilities/' || capability_id || '/' || notebook_kind::text || '/' "
            "|| notebook_stem || '.ipynb'))",
            name="repository_path",
        ),
        CheckConstraint(
            "(capability_id IS NULL) = (notebook_kind IS NULL) "
            "AND (capability_id IS NULL) = (notebook_stem IS NULL)",
            name="notebook_together",
        ),
        CheckConstraint(
            "notebook_kind IS NULL OR notebook_kind IN ('silver', 'gold', 'decide', 'enrich')",
            name="notebook_kind_of_a_flow",
        ),
        CheckConstraint(
            "notebook_kind IS NULL OR (notebook_kind = 'decide') = (decision_point IS NOT NULL)",
            name="decide_is_a_decision_flow",
        ),
        Index(
            "ix_flows_one_per_notebook",
            "capability_id",
            "notebook_stem",
            unique=True,
            postgresql_where=text("notebook_stem IS NOT NULL"),
        ),
        CheckConstraint(
            "(stage IN ('detect', 'score', 'assess', 'triage')) = (decision_point IS NOT NULL)"
            " AND (decision_point IS NULL OR source_id IS NULL)",
            name="decision_point_of_decision_flows",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    stage: Mapped[FlowStage] = mapped_column(enum(FlowStage, "flow_stage"))
    source_id: Mapped[str | None] = mapped_column(String(64))
    decision_point: Mapped[DecisionPoint | None] = mapped_column(
        enum(DecisionPoint, "decision_point")
    )
    """Decision flows only (migration 0017): the decision it makes (SIMPLE S2)."""
    description: Mapped[str] = mapped_column(String(2000), server_default="")
    repository_path: Mapped[str] = mapped_column(String(160), unique=True)
    """``flows/<id>/``, or the notebook once it is one: ``capabilities/<capability>/<kind>/
    <stem>.ipynb`` (FT-012, migration 0041), or the flat path of before the move."""
    enabled: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime] = mapped_column(server_default=NOW)
    capability_id: Mapped[Capability | None] = mapped_column(enum(Capability, "capability"))
    """The capability whose folder holds the notebook (ND13, migration 0027)."""
    notebook_kind: Mapped[NotebookKind | None] = mapped_column(enum(NotebookKind, "notebook_kind"))
    """A flow kind (``silver``, ``gold``, ``decide``, ``enrich``); Bronze and Act notebooks
    continue connector versions instead."""
    notebook_stem: Mapped[str | None] = mapped_column(String(100))
    """The file name without ``.ipynb``, with the kind's prefix; one flow per notebook."""
    moved_from_path: Mapped[str | None] = mapped_column(String(200))
    """Read only: where the flow's history came from (``flows/<id>/``, ND13)."""


SUFFICIENT_TEST = "test_passed AND tests_run > 0 AND tests_failed = 0 AND coverage_percent >= 100"


class FlowVersion(Base):
    """One git commit of a flow. The database enforces four-eyes on promotion (the author
    never promotes) and the 100 % coverage gate for tested, TEST and PROD versions."""

    __tablename__ = "flow_versions"
    __table_args__ = (
        UniqueConstraint("flow_id", "commit_sha"),
        CheckConstraint("commit_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'", name="commit_sha_hex"),
        CheckConstraint("notebook_sha256 ~ '^[0-9a-f]{64}$'", name="notebook_sha256_hex"),
        CheckConstraint("test_sha256 ~ '^[0-9a-f]{64}$'", name="test_sha256_hex"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint(
            "(test_ran_at IS NULL) = (test_passed IS NULL) "
            "AND (test_ran_at IS NULL) = (tests_run IS NULL) "
            "AND (test_ran_at IS NULL) = (tests_failed IS NULL) "
            "AND (test_ran_at IS NULL) = (coverage_percent IS NULL)",
            name="test_report_together",
        ),
        CheckConstraint(
            "coverage_percent IS NULL OR coverage_percent BETWEEN 0 AND 100",
            name="coverage_range",
        ),
        CheckConstraint(
            "tests_run IS NULL OR (tests_run >= 0 AND tests_failed BETWEEN 0 AND tests_run)",
            name="test_counts",
        ),
        CheckConstraint(
            f"status NOT IN ('tested', 'in_test', 'in_prod', 'degraded') OR ({SUFFICIENT_TEST})",
            name="sufficient_test",
        ),
        CheckConstraint(
            "environment = CASE status WHEN 'in_test' THEN 'TEST' WHEN 'in_prod' THEN 'PROD' "
            "WHEN 'degraded' THEN 'PROD' ELSE 'none' END",
            name="environment_matches_status",
        ),
        CheckConstraint("(deployed_by IS NULL) = (deployed_at IS NULL)", name="deployed_together"),
        CheckConstraint("(promoted_by IS NULL) = (promoted_at IS NULL)", name="promoted_together"),
        CheckConstraint(
            "promoted_by IS NULL OR promoted_by <> author_id", name="promoter_not_author"
        ),
        CheckConstraint(
            "status NOT IN ('in_test', 'in_prod', 'degraded') OR deployed_by IS NOT NULL",
            name="deployed_when_running",
        ),
        CheckConstraint(
            "status NOT IN ('draft', 'tested') OR deployed_by IS NULL",
            name="not_deployed_before_test",
        ),
        CheckConstraint(
            "status NOT IN ('in_prod', 'degraded') OR promoted_by IS NOT NULL",
            name="prod_names_promoter",
        ),
        CheckConstraint(
            "status NOT IN ('draft', 'tested', 'in_test') OR promoted_by IS NULL",
            name="promoted_only_to_prod",
        ),
        CheckConstraint(
            "promoted_by IS NULL OR NOT (promoted_by = ANY (contributor_ids))",
            name="promoter_not_contributor",
        ),
        CheckConstraint(
            "promoted_by IS NULL OR deployed_by IS NULL OR promoted_by <> deployed_by",
            name="promoter_not_deployer",
        ),
        CheckConstraint(
            "(degraded_at IS NULL) = (degraded_canary_run_id IS NULL)", name="degraded_together"
        ),
        CheckConstraint(
            "status <> 'degraded' OR degraded_at IS NOT NULL", name="degraded_names_canary"
        ),
        CheckConstraint(
            "degraded_at IS NULL OR status IN ('degraded', 'retired')", name="degraded_only_after"
        ),
        CheckConstraint("(restored_by IS NULL) = (restored_at IS NULL)", name="restored_together"),
        CheckConstraint(
            "restored_by IS NULL OR promoted_by IS NOT NULL", name="restored_was_promoted"
        ),
        Index(
            "ix_flow_versions_one_in_test",
            "flow_id",
            unique=True,
            postgresql_where=text("status = 'in_test'"),
        ),
        Index(
            "ix_flow_versions_one_in_prod",
            "flow_id",
            unique=True,
            postgresql_where=text("status IN ('in_prod', 'degraded')"),
        ),
    )

    flow_id: Mapped[str] = mapped_column(
        ForeignKey("flows.id", ondelete="CASCADE"), primary_key=True
    )
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    commit_sha: Mapped[str] = mapped_column(String(64))
    branch: Mapped[str] = mapped_column(String(200))
    notebook_sha256: Mapped[str] = mapped_column(String(64))
    test_sha256: Mapped[str] = mapped_column(String(64))
    author_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    committed_at: Mapped[datetime] = mapped_column()
    test_passed: Mapped[bool | None] = mapped_column(Boolean)
    tests_run: Mapped[int | None] = mapped_column(Integer)
    tests_failed: Mapped[int | None] = mapped_column(Integer)
    coverage_percent: Mapped[Decimal | None] = mapped_column(Numeric(5, 2))
    uncovered_lines: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    test_summary: Mapped[str] = mapped_column(Text, server_default="")
    test_ran_at: Mapped[datetime | None] = mapped_column()
    environment: Mapped[FlowEnvironment] = mapped_column(
        enum(FlowEnvironment, "flow_environment"), server_default="none"
    )
    deployed_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    deployed_at: Mapped[datetime | None] = mapped_column()
    promoted_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    promoted_at: Mapped[datetime | None] = mapped_column()
    status: Mapped[FlowVersionStatus] = mapped_column(
        enum(FlowVersionStatus, "flow_version_status")
    )
    created_at: Mapped[datetime] = created_at()
    contributor_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)),
        server_default=text("'{}'::varchar[]"),
        comment="Commit authors since the version in PROD; none of them promotes it.",
    )
    degraded_at: Mapped[datetime | None] = mapped_column(
        comment="A canary failed after the promotion (LIVE L10)."
    )
    degraded_canary_run_id: Mapped[UUID | None] = mapped_column(
        comment="The failing canary run (canary_runs.id); no FK, canary runs reference versions."
    )
    restored_by: Mapped[str | None] = mapped_column(
        ForeignKey("users.id"), comment="Who last rolled PROD back to this version."
    )
    restored_at: Mapped[datetime | None] = mapped_column()
    requests_sha256: Mapped[str | None] = mapped_column(String(64))
    """A notebook version: the canonical declared requests (migration 0027)."""
    manifest_sha256: Mapped[str | None] = mapped_column(String(64))
    """A notebook version: its source's manifest in ``capability.yaml`` at the commit."""


class FlowRun(Base):
    """One run of a flow version: counts, timings and errors, never record contents."""

    __tablename__ = "flow_runs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["flow_id", "version"],
            ["flow_versions.flow_id", "flow_versions.version"],
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "input_count >= 0 AND output_count >= 0 AND rejected_count >= 0",
            name="counts_not_negative",
        ),
        CheckConstraint(
            "(status IN ('succeeded', 'failed', 'timed_out')) = (ended_at IS NOT NULL)",
            name="ended_when_finished",
        ),
        CheckConstraint("ended_at IS NULL OR ended_at >= started_at", name="ended_after_start"),
        CheckConstraint("expires_at - started_at <= interval '8 hours'", name="time_box_max"),
        CheckConstraint("ended_at IS NULL OR ended_at <= expires_at", name="ended_by_expiry"),
        CheckConstraint(
            "end_reason IS DISTINCT FROM 'expired' OR ended_at = expires_at",
            name="expired_at_expiry",
        ),
        Index("ix_flow_runs_flow_env_started", "flow_id", "environment", "started_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    flow_id: Mapped[str] = mapped_column(String(64))
    version: Mapped[int] = mapped_column(Integer)
    environment: Mapped[FlowRunEnvironment] = mapped_column(
        enum(FlowRunEnvironment, "run_environment")
    )
    started_at: Mapped[datetime] = mapped_column()
    ended_at: Mapped[datetime | None] = mapped_column()
    status: Mapped[FlowRunStatus] = mapped_column(enum(FlowRunStatus, "flow_run_status"))
    input_count: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    output_count: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    rejected_count: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    error_summary: Mapped[str | None] = mapped_column(String(500))


class SignalFlowOrigin(Base):
    """Which flow version produced a signal (migration 0013). Ids only, append only."""

    __tablename__ = "signal_flow_origins"
    __table_args__ = (
        ForeignKeyConstraint(
            ["flow_id", "version"],
            ["flow_versions.flow_id", "flow_versions.version"],
            ondelete="CASCADE",
        ),
    )

    signal_id: Mapped[UUID] = mapped_column(primary_key=True)
    flow_id: Mapped[str] = mapped_column(String(64))
    version: Mapped[int] = mapped_column(Integer)
    run_id: Mapped[UUID] = mapped_column()
    created_at: Mapped[datetime] = created_at()
    reprocessed: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    """Stored by a reprocess run (migration 0021, LAYERS L9): shown as late."""


class AutomationRule(Base):
    """ "When this happens, run that playbook". Four-eyes for enabling a rule that requires
    approval is enforced here too: the enabler is never the person who asked."""

    __tablename__ = "automation_rules"
    __table_args__ = (
        CheckConstraint("jsonb_typeof(trigger) = 'object'", name="trigger_object"),
        CheckConstraint("jsonb_typeof(conditions) = 'array'", name="conditions_array"),
        CheckConstraint(
            "(enable_requested_by IS NULL) = (enable_requested_at IS NULL)",
            name="requested_together",
        ),
        CheckConstraint(
            "enabled = (enabled_by IS NOT NULL) AND (enabled_by IS NULL) = (enabled_at IS NULL)",
            name="enabled_together",
        ),
        CheckConstraint(
            "max_risk_class IS NULL OR max_risk_class = 'low' OR requires_approval",
            name="risky_requires_approval",
        ),
        CheckConstraint(
            "requires_approval OR enable_requested_by IS NULL", name="request_only_if_required"
        ),
        CheckConstraint(
            "NOT (requires_approval AND enabled) OR (enable_requested_by IS NOT NULL "
            "AND enabled_by <> enable_requested_by)",
            name="enable_four_eyes",
        ),
        CheckConstraint("jsonb_typeof(input_bindings) = 'object'", name="input_bindings_object"),
        CheckConstraint(
            "requires_approval = (max_risk_class IS NOT NULL AND max_risk_class <> 'low')",
            name="tie_approval_to_risk",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(String(2000), server_default="")
    trigger: Mapped[JsonObject] = mapped_column()
    conditions: Mapped[list[JsonObject]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    playbook_id: Mapped[str] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    requires_approval: Mapped[bool] = mapped_column(Boolean)
    max_risk_class: Mapped[RiskClass | None] = mapped_column(enum(RiskClass, "risk_class"))
    enable_requested_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    enable_requested_at: Mapped[datetime | None] = mapped_column()
    enabled_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    enabled_at: Mapped[datetime | None] = mapped_column()
    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime] = mapped_column(server_default=NOW)
    input_bindings: Mapped[JsonObject] = mapped_column(
        server_default=EMPTY_OBJECT, comment="Playbook input name to the entity kind that fills it."
    )


class AutomationRun(Base):
    """One firing of a rule. Forced RLS: runs on a ticket are visible when the ticket is."""

    __tablename__ = "automation_runs"
    __table_args__ = (
        CheckConstraint(
            "status = 'skipped' OR playbook_run_id IS NOT NULL", name="started_a_playbook"
        ),
        CheckConstraint(
            "playbook_run_id IS NULL OR ticket_id IS NOT NULL", name="playbook_run_has_ticket"
        ),
        Index("ix_automation_runs_rule_time", "rule_id", "triggered_at"),
        Index("ix_automation_runs_ticket_id", "ticket_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    rule_id: Mapped[str] = mapped_column(ForeignKey("automation_rules.id", ondelete="CASCADE"))
    triggered_at: Mapped[datetime] = mapped_column()
    trigger_ref: Mapped[str] = mapped_column(String(128))
    ticket_id: Mapped[str | None] = mapped_column(ForeignKey("tickets.id"))
    playbook_run_id: Mapped[UUID | None] = mapped_column()
    status: Mapped[AutomationRunStatus] = mapped_column(
        enum(AutomationRunStatus, "automation_run_status")
    )
    message: Mapped[str | None] = mapped_column(String(500))


class ScenarioRun(Base):
    """One scenario test of a flow version or an automation rule (no RLS, no values; LIVE L7
    to L10: ids, statuses, counts and field names only)."""

    __tablename__ = "scenario_runs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["flow_id", "version"],
            ["flow_versions.flow_id", "flow_versions.version"],
            ondelete="CASCADE",
        ),
        CheckConstraint("(flow_id IS NULL) <> (automation_id IS NULL)", name="one_subject"),
        CheckConstraint("(flow_id IS NULL) = (version IS NULL)", name="flow_has_version"),
        CheckConstraint("commit_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'", name="commit_sha_hex"),
        CheckConstraint("scenario_sha256 ~ '^[0-9a-f]{64}$'", name="scenario_sha256_hex"),
        CheckConstraint(
            "(status <> 'running') = (ended_at IS NOT NULL)", name="ended_when_finished"
        ),
        CheckConstraint("ended_at IS NULL OR ended_at >= started_at", name="ended_after_start"),
        CheckConstraint("expires_at - started_at <= interval '8 hours'", name="time_box_max"),
        CheckConstraint("ended_at IS NULL OR ended_at <= expires_at", name="ended_by_expiry"),
        CheckConstraint(
            "end_reason IS DISTINCT FROM 'expired' OR ended_at = expires_at",
            name="expired_at_expiry",
        ),
        CheckConstraint(
            "jsonb_typeof(failures) = 'array' AND jsonb_array_length(failures) <= 100",
            name="failures_array",
        ),
        CheckConstraint(
            "(status = 'failed') = (jsonb_array_length(failures) > 0)", name="failed_has_failures"
        ),
        Index(
            "ix_scenario_runs_flow_commit",
            "flow_id",
            "version",
            "commit_sha",
            "scenario_id",
            "started_at",
        ),
        Index("ix_scenario_runs_automation", "automation_id", "started_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    flow_id: Mapped[str | None] = mapped_column(String(64))
    version: Mapped[int | None] = mapped_column(Integer)
    automation_id: Mapped[str | None] = mapped_column(
        ForeignKey("automation_rules.id", ondelete="CASCADE")
    )
    commit_sha: Mapped[str] = mapped_column(String(64))
    scenario_id: Mapped[str] = mapped_column(String(64))
    scenario_sha256: Mapped[str] = mapped_column(String(64))
    environment: Mapped[ScenarioEnvironment] = mapped_column(
        enum(ScenarioEnvironment, "scenario_environment")
    )
    status: Mapped[ScenarioRunStatus] = mapped_column(
        enum(ScenarioRunStatus, "scenario_run_status")
    )
    started_at: Mapped[datetime] = mapped_column()
    ended_at: Mapped[datetime | None] = mapped_column()
    started_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    failures: Mapped[list[JsonObject]] = mapped_column(
        JSONB,
        server_default=EMPTY_JSON_ARRAY,
        comment="ScenarioFailure: expectation ids and field names, never values.",
    )
    error_summary: Mapped[str | None] = mapped_column(String(500))


class ShadowRun(Base):
    """A candidate version on PROD batches next to PROD: counts and field names only."""

    __tablename__ = "shadow_runs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["flow_id", "candidate_version"],
            ["flow_versions.flow_id", "flow_versions.version"],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["flow_id", "prod_version"],
            ["flow_versions.flow_id", "flow_versions.version"],
            ondelete="CASCADE",
        ),
        CheckConstraint("candidate_version <> prod_version", name="other_than_prod"),
        CheckConstraint(
            "candidate_commit_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'", name="commit_sha_hex"
        ),
        CheckConstraint(
            "batches_planned BETWEEN 1 AND 50 AND batches BETWEEN 0 AND batches_planned",
            name="batches_range",
        ),
        CheckConstraint(
            "same >= 0 AND changed >= 0 AND new >= 0 AND missing >= 0", name="counts_not_negative"
        ),
        CheckConstraint(
            "(status <> 'running') = (ended_at IS NOT NULL)", name="ended_when_finished"
        ),
        CheckConstraint("ended_at IS NULL OR ended_at >= started_at", name="ended_after_start"),
        CheckConstraint("expires_at - started_at <= interval '8 hours'", name="time_box_max"),
        CheckConstraint("ended_at IS NULL OR ended_at <= expires_at", name="ended_by_expiry"),
        CheckConstraint(
            "end_reason IS DISTINCT FROM 'expired' OR ended_at = expires_at",
            name="expired_at_expiry",
        ),
        CheckConstraint("status <> 'completed' OR batches >= 1", name="completed_has_batches"),
        CheckConstraint(
            "jsonb_typeof(changed_fields) = 'array' AND jsonb_array_length(changed_fields) <= 100",
            name="changed_fields_array",
        ),
        Index("ix_shadow_runs_candidate", "flow_id", "candidate_version", "started_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    flow_id: Mapped[str] = mapped_column(String(64))
    candidate_version: Mapped[int] = mapped_column(Integer)
    candidate_commit_sha: Mapped[str] = mapped_column(String(64))
    prod_version: Mapped[int] = mapped_column(Integer)
    status: Mapped[ShadowRunStatus] = mapped_column(enum(ShadowRunStatus, "shadow_run_status"))
    started_at: Mapped[datetime] = mapped_column()
    ended_at: Mapped[datetime | None] = mapped_column()
    started_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    batches_planned: Mapped[int] = mapped_column(Integer)
    batches: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    same: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    changed: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    new: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    missing: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    changed_fields: Mapped[list[JsonObject]] = mapped_column(
        JSONB,
        server_default=EMPTY_JSON_ARRAY,
        comment="ShadowFieldChange: field names and counts, never values.",
    )
    error_summary: Mapped[str | None] = mapped_column(String(500))
    recorded: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    """Batches from Bronze in ``window_from`` to ``window_to`` (migration 0021, L8)."""
    window_from: Mapped[datetime | None] = mapped_column()
    window_to: Mapped[datetime | None] = mapped_column()


class CanaryRun(Base):
    """One end-to-end check in PROD in the canary namespace (no RLS: ids and steps)."""

    __tablename__ = "canary_runs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["flow_id", "version"],
            ["flow_versions.flow_id", "flow_versions.version"],
            ondelete="CASCADE",
        ),
        CheckConstraint("(flow_id IS NULL) <> (automation_id IS NULL)", name="one_subject"),
        CheckConstraint("(flow_id IS NULL) = (version IS NULL)", name="flow_has_version"),
        CheckConstraint(
            "(status <> 'running') = (ended_at IS NOT NULL)", name="ended_when_finished"
        ),
        CheckConstraint("ended_at IS NULL OR ended_at >= started_at", name="ended_after_start"),
        CheckConstraint("expires_at - started_at <= interval '8 hours'", name="time_box_max"),
        CheckConstraint("ended_at IS NULL OR ended_at <= expires_at", name="ended_by_expiry"),
        CheckConstraint(
            "end_reason IS DISTINCT FROM 'expired' OR ended_at = expires_at",
            name="expired_at_expiry",
        ),
        CheckConstraint(
            "jsonb_typeof(steps) = 'array' AND jsonb_array_length(steps) BETWEEN 1 AND 12",
            name="steps_array",
        ),
        Index("ix_canary_runs_flow_started", "flow_id", "started_at"),
        Index("ix_canary_runs_automation_started", "automation_id", "started_at"),
        CheckConstraint(
            "cardinality(registered_signal_ids) <= 20 AND cardinality(canary_entity_ids) <= 100",
            name="registration_bounded",
        ),
        Index(
            "ix_canary_runs_registered_signal_ids",
            "registered_signal_ids",
            postgresql_using="gin",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    flow_id: Mapped[str | None] = mapped_column(String(64))
    version: Mapped[int | None] = mapped_column(Integer)
    automation_id: Mapped[str | None] = mapped_column(
        ForeignKey("automation_rules.id", ondelete="CASCADE")
    )
    trigger: Mapped[CanaryTrigger] = mapped_column(enum(CanaryTrigger, "canary_trigger"))
    status: Mapped[CanaryRunStatus] = mapped_column(enum(CanaryRunStatus, "canary_run_status"))
    started_at: Mapped[datetime] = mapped_column()
    ended_at: Mapped[datetime | None] = mapped_column()
    steps: Mapped[list[JsonObject]] = mapped_column(JSONB, comment="CanaryStep, in path order.")
    ticket_id: Mapped[str | None] = mapped_column(
        ForeignKey("tickets.id", ondelete="SET NULL"), comment="The canary work item (testing)."
    )
    error_summary: Mapped[str | None] = mapped_column(String(500))
    registered_signal_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String(36)),
        server_default=EMPTY_ARRAY,
        comment="Signal ids the run registered before injecting (migration 0015, LR-1); "
        "never updated by app_rw.",
    )
    canary_entity_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String(256)),
        server_default=EMPTY_ARRAY,
        comment="The canary entities the run's definition declares (definitions.yaml).",
    )


DECISION_SUBJECT = "^(user|device|firewall_rule|mail|ticket|signal):[^\\s/]{1,250}$"


class Decision(Base):
    """One decision of a KNOTS Simple capability (SIMPLE S2 to S6, migration 0017):
    pending until the worker decides it with the PROD decision flow (``flow_id``,
    ``flow_version``, ``commit_sha``) or the KNOTS default (``fallback_reason``). The
    ``input`` KNOTS built is kept only while pending. No RLS: the capability modules
    read decisions only for subjects their caller may see; ``app_rw`` never deletes."""

    __tablename__ = "decisions"
    __table_args__ = (
        CheckConstraint(f"subject ~ '{DECISION_SUBJECT}'", name="subject_ref"),
        CheckConstraint("(status = 'pending') = (decided_at IS NULL)", name="decided_when_done"),
        CheckConstraint(
            "decided_at IS NULL OR decided_at >= requested_at", name="decided_after_request"
        ),
        CheckConstraint(
            "(flow_id IS NULL) = (flow_version IS NULL)"
            " AND (flow_id IS NULL) = (commit_sha IS NULL)"
            " AND (status = 'decided') = (flow_id IS NOT NULL)",
            name="decided_by_a_flow",
        ),
        CheckConstraint(
            "(status IN ('fallback', 'failed')) = (fallback_reason IS NOT NULL)",
            name="fallback_has_reason",
        ),
        CheckConstraint(
            "(status IN ('pending', 'failed')) = (record IS NULL)", name="record_when_decided"
        ),
        CheckConstraint("status = 'pending' OR input IS NULL", name="input_only_while_pending"),
        CheckConstraint("testing = (canary_run_id IS NOT NULL)", name="testing_is_a_canary"),
        CheckConstraint("attempts >= 0 AND attempts <= 100", name="attempts_bounded"),
        Index("ix_decisions_point_status", "point", "status", "requested_at"),
        Index("ix_decisions_subject_point", "subject", "point", "requested_at"),
        Index(
            "ix_decisions_one_pending",
            "point",
            "subject",
            "testing",
            unique=True,
            postgresql_where=text("status = 'pending'"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    point: Mapped[DecisionPoint] = mapped_column(enum(DecisionPoint, "decision_point"))
    subject: Mapped[str] = mapped_column(String(260))
    status: Mapped[DecisionStatus] = mapped_column(enum(DecisionStatus, "decision_status"))
    requested_at: Mapped[datetime] = mapped_column()
    requested_by: Mapped[str | None] = mapped_column(String(64))
    decided_at: Mapped[datetime | None] = mapped_column()
    flow_id: Mapped[str | None] = mapped_column(String(64))
    flow_version: Mapped[int | None] = mapped_column(Integer)
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    fallback_reason: Mapped[FallbackReason | None] = mapped_column(
        enum(FallbackReason, "fallback_reason")
    )
    record: Mapped[JsonObject | None] = mapped_column(JSONB(none_as_null=True))
    input: Mapped[JsonObject | None] = mapped_column(JSONB(none_as_null=True))
    """``None`` is SQL ``NULL`` here (never JSON ``null``), as the CHECKs expect."""
    attempts: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    not_before: Mapped[datetime | None] = mapped_column()
    testing: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    canary_run_id: Mapped[UUID | None] = mapped_column()
    input_refs: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    """What the decision read, ids only, at most 64 (migration 0021, lineage); insert only."""


class ShiftHandover(Base):
    """The SOC's notes at the end of a shift. Acknowledged by someone other than the author."""

    __tablename__ = "shift_handovers"
    __table_args__ = (
        CheckConstraint("shift_end > shift_start", name="shift_order"),
        CheckConstraint(
            "(acknowledged_by IS NULL) = (acknowledged_at IS NULL)", name="acknowledged_together"
        ),
        CheckConstraint(
            "acknowledged_by IS NULL OR acknowledged_by <> author_id", name="ack_not_author"
        ),
        CheckConstraint("jsonb_typeof(open_items) = 'array'", name="open_items_array"),
        Index("ix_shift_handovers_team_end", "team_id", "shift_end"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    team_id: Mapped[str] = mapped_column(ForeignKey("assignment_groups.id"))
    shift_start: Mapped[datetime] = mapped_column()
    shift_end: Mapped[datetime] = mapped_column()
    author_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    notes_md: Mapped[str] = mapped_column(Text)
    open_items: Mapped[list[JsonObject]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    acknowledged_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    acknowledged_at: Mapped[datetime | None] = mapped_column()
    created_at: Mapped[datetime] = created_at()


class ReportingObligation(Base):
    """Regimes and deadline rules are data in ``vibesoar_compliance``, not tables."""

    __tablename__ = "reporting_obligations"

    ticket_id: Mapped[str] = mapped_column(
        ForeignKey("tickets.id", ondelete="CASCADE"), primary_key=True
    )
    regime_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment: Mapped[JsonObject] = mapped_column(server_default=EMPTY_OBJECT)
    classified_at: Mapped[datetime | None] = mapped_column()


class ReportSubmission(Base):
    __tablename__ = "report_submissions"
    __table_args__ = (Index("ix_report_submissions_obligation", "ticket_id", "regime_id"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"))
    regime_id: Mapped[str] = mapped_column(String(64))
    rule_id: Mapped[str] = mapped_column(String(64))
    submitted_at: Mapped[datetime] = mapped_column()
    submitted_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    authority_reference: Mapped[str] = mapped_column(String(200))
    delay_reason: Mapped[str | None] = mapped_column(Text, default=None)
    """Why a late ``statutory`` deadline was missed (GDPR Art. 33(1); migration 0051)."""


class OutboxEvent(Base):
    """Domain events. The activity writer and the audit writer each mark their progress.

    Inserts never use ``RETURNING`` (the id comes from ``nextval`` first): under row level
    security (migration 0010) ``app_rw`` reads back only events of tickets it sees, and
    events without a ticket only in system scope. Server defaults (``event_id``,
    ``occurred_at``) are therefore not loaded after a flush; set them explicitly when the
    caller needs them.

    Appending is checked by the database (migration 0040, ``vibesoar_db.outbox``): outside
    system scope only for a ticket the session sees and, once the session declares its
    actor, in that person's name or KNOTS' (``NULL``); the system kinds only in system
    scope (and from a registered system login, once one is registered).
    """

    __tablename__ = "outbox"
    __table_args__ = (
        Index(
            "ix_outbox_pending_activity",
            "id",
            postgresql_where=text("activity_processed_at IS NULL"),
        ),
        Index("ix_outbox_pending_audit", "id", postgresql_where=text("audit_processed_at IS NULL")),
        {"implicit_returning": False},
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_id: Mapped[UUID] = mapped_column(unique=True, server_default=NEW_UUID)
    event_type: Mapped[str] = mapped_column(String(100))
    aggregate_type: Mapped[str] = mapped_column(String(40))
    aggregate_id: Mapped[str] = mapped_column(String(256))
    actor_id: Mapped[str | None] = mapped_column(String(64))
    payload: Mapped[JsonObject] = mapped_column(server_default=EMPTY_OBJECT)
    occurred_at: Mapped[datetime] = mapped_column(server_default=NOW)
    activity_processed_at: Mapped[datetime | None] = mapped_column()
    audit_processed_at: Mapped[datetime | None] = mapped_column()


class OutboxSystemLogin(Base):
    """A database login whose sessions may append the system kinds (migration 0040).

    Empty means "not separated yet": system scope alone is enough. ``app_rw`` reads the
    list and never changes it; only the owner registers a login (``vibesoar_db.outbox``).
    """

    __tablename__ = "outbox_system_logins"

    login: Mapped[str] = mapped_column(String(63), primary_key=True)
    registered_at: Mapped[datetime] = mapped_column(server_default=NOW)


class AuditRecord(Base):
    """Append-only, hash-chained (NFR-06). A trigger rejects UPDATE, DELETE and TRUNCATE.

    ``seq`` has no default: the writer (VS-012) assigns it gaplessly under a lock.
    """

    __tablename__ = "audit_log"
    __table_args__ = (
        CheckConstraint("hash ~ '^[0-9a-f]{64}$'", name="hash_hex"),
        CheckConstraint("prev_hash ~ '^[0-9a-f]{64}$'", name="prev_hash_hex"),
        CheckConstraint("outcome IN ('success', 'denied', 'failure')", name="outcome"),
        Index("ix_audit_log_actor_time", "actor_id", "at"),
        Index("ix_audit_log_resource", "resource"),
    )

    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    at: Mapped[datetime] = mapped_column(server_default=NOW)
    actor_id: Mapped[str | None] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(100))
    resource: Mapped[str] = mapped_column(String(256))
    outcome: Mapped[str] = mapped_column(String(10))
    source_ip: Mapped[str | None] = mapped_column(INET)
    details: Mapped[JsonObject] = mapped_column(server_default=EMPTY_OBJECT)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)


class SecretRef(Base):
    """Where a connector credential lives. Never the value itself (NFR-08)."""

    __tablename__ = "secrets_ref"
    __table_args__ = (
        CheckConstraint("provider IN ('dev_file', 'hashicorp_vault', 'cyberark')", name="provider"),
        {"comment": "References to secrets in a secrets provider. Values are never stored."},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    connector_id: Mapped[str] = mapped_column(String(64), index=True)
    provider: Mapped[str] = mapped_column(String(32))
    reference: Mapped[str] = mapped_column(String(512))
    description: Mapped[str] = mapped_column(String(500), server_default="")
    created_at: Mapped[datetime] = created_at()
    rotated_at: Mapped[datetime | None] = mapped_column()


SHA256_PATTERN = "^[0-9a-f]{64}$"
COMMIT_PATTERN = "^[0-9a-f]{40}([0-9a-f]{24})?$"
CONFIG_COMPILED_STATUSES = "'validated', 'in_test', 'in_prod', 'degraded', 'retired'"
CONFIG_ADOPTED_SQL = "(origin = 'commit' AND version = 1 AND author_id = 'knots')"
"""An adopted version 1 (``vs-config adopt``, migration 0045): nobody deployed or promoted
it, as for the baseline."""


class ConfigVersion(Base):
    """One version of a configuration domain (ADR 0017, CF-001, migration 0019). The content columns
    are insert-only and the compiled value is written once (trigger ``config_versions_guard``);
    ``app_rw`` may update only the life cycle columns. The status follows
    ``CONFIG_STATUS_TRANSITIONS`` (trigger), the CHECKs hold four-eyes and the change work item.
    People and work items are referenced by value."""

    __tablename__ = "config_versions"
    __table_args__ = (
        UniqueConstraint("domain", "version"),
        UniqueConstraint("domain", "commit_sha"),
        Index(
            "ix_config_versions_one_in_test",
            "domain",
            unique=True,
            postgresql_where=text("status = 'in_test'"),
        ),
        Index(
            "ix_config_versions_one_in_prod",
            "domain",
            unique=True,
            postgresql_where=text("status IN ('in_prod', 'degraded')"),
        ),
        Index("ix_config_versions_domain_status", "domain", "status"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint(f"commit_sha ~ '{COMMIT_PATTERN}'", name="commit_sha_hex"),
        CheckConstraint(
            "(origin = 'baseline') = (commit_sha IS NULL)", name="commit_unless_baseline"
        ),
        CheckConstraint(f"content_sha256 ~ '{SHA256_PATTERN}'", name="content_sha256_hex"),
        CheckConstraint(f"compiled_sha256 ~ '{SHA256_PATTERN}'", name="compiled_sha256_hex"),
        CheckConstraint(
            "(compiled IS NULL) = (compiled_sha256 IS NULL) "
            "AND (compiled IS NULL) = (schema_version IS NULL)",
            name="compiled_together",
        ),
        CheckConstraint(
            f"status NOT IN ({CONFIG_COMPILED_STATUSES}) OR compiled IS NOT NULL",
            name="compiled_when_valid",
        ),
        CheckConstraint("status <> 'draft' OR compiled IS NULL", name="draft_not_compiled"),
        CheckConstraint(
            "schema_version IS NULL OR schema_version >= 1", name="schema_version_positive"
        ),
        CheckConstraint(JUSTIFICATION_SQL, name="justification_is_plain_text"),
        CheckConstraint("(deployed_by IS NULL) = (deployed_at IS NULL)", name="deployed_together"),
        CheckConstraint("(promoted_by IS NULL) = (promoted_at IS NULL)", name="promoted_together"),
        CheckConstraint("(restored_by IS NULL) = (restored_at IS NULL)", name="restored_together"),
        CheckConstraint("(wider IS NULL) = (narrower IS NULL)", name="impact_together"),
        CheckConstraint(
            "promoted_by IS NULL OR (promoted_by <> author_id "
            "AND promoted_by IS DISTINCT FROM deployed_by "
            "AND NOT (promoted_by = ANY (contributor_ids)))",
            name="four_eyes",
        ),
        CheckConstraint(
            f"origin = 'baseline' OR {CONFIG_ADOPTED_SQL} "
            "OR status NOT IN ('in_test', 'in_prod', 'degraded') "
            "OR (deployed_by IS NOT NULL AND justification IS NOT NULL)",
            name="deployed_with_justification",
        ),
        CheckConstraint(
            f"origin = 'baseline' OR {CONFIG_ADOPTED_SQL} "
            "OR status NOT IN ('in_prod', 'degraded') OR promoted_by IS NOT NULL",
            name="prod_names_promoter",
        ),
        CheckConstraint(
            "origin <> 'baseline' OR (promoted_by IS NULL AND deployed_by IS NULL)",
            name="baseline_activated_by_knots",
        ),
        CheckConstraint(
            "status NOT IN ('draft', 'invalid', 'validated', 'in_test') "
            "OR (promoted_by IS NULL AND restore_previous IS NULL)",
            name="promoted_only_to_prod",
        ),
        CheckConstraint(
            "restore_previous IS NULL OR promoted_by IS NOT NULL",
            name="restore_recorded_at_promotion",
        ),
        CheckConstraint(
            "status <> 'degraded' OR degraded_at IS NOT NULL", name="degraded_names_time"
        ),
        CheckConstraint(
            "degraded_at IS NULL OR status IN ('degraded', 'retired')", name="degraded_only_after"
        ),
        CheckConstraint("NOT emergency OR (narrower AND NOT wider)", name="emergency_only_narrows"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    domain: Mapped[ConfigDomainId] = mapped_column(enum(ConfigDomainId, "config_domain"))
    version: Mapped[int] = mapped_column(Integer)
    origin: Mapped[ConfigVersionOrigin] = mapped_column(
        enum(ConfigVersionOrigin, "config_version_origin"), server_default="commit"
    )
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    content_sha256: Mapped[str] = mapped_column(String(64))
    compiled: Mapped[JsonObject | None] = mapped_column()
    compiled_sha256: Mapped[str | None] = mapped_column(String(64))
    schema_version: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[ConfigVersionStatus] = mapped_column(
        enum(ConfigVersionStatus, "config_version_status")
    )
    author_id: Mapped[str] = mapped_column(String(64))
    contributor_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)), server_default=text("'{}'::varchar[]")
    )
    committed_at: Mapped[datetime] = mapped_column()
    synced_at: Mapped[datetime] = mapped_column()
    deployed_by: Mapped[str | None] = mapped_column(String(64))
    deployed_at: Mapped[datetime | None] = mapped_column()
    justification: Mapped[str | None] = mapped_column(Text)
    promoted_by: Mapped[str | None] = mapped_column(String(64))
    promoted_at: Mapped[datetime | None] = mapped_column()
    restored_by: Mapped[str | None] = mapped_column(String(64))
    restored_at: Mapped[datetime | None] = mapped_column()
    degraded_at: Mapped[datetime | None] = mapped_column()
    wider: Mapped[bool | None] = mapped_column(Boolean)
    narrower: Mapped[bool | None] = mapped_column(Boolean)
    emergency: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    restore_previous: Mapped[RestorePrevious | None] = mapped_column(
        enum(RestorePrevious, "config_restore_previous")
    )
    created_at: Mapped[datetime] = created_at()


class ConfigCheck(Base):
    """One validation step of a version; insert-only for ``app_rw``."""

    __tablename__ = "config_checks"
    __table_args__ = (
        Index("ix_config_checks_version", "version_id", "checked_at"),
        CheckConstraint("passed = (failure_count = 0)", name="passed_without_failures"),
        CheckConstraint("failure_count >= 0", name="failure_count_positive"),
        CheckConstraint(f"compiled_sha256 ~ '{SHA256_PATTERN}'", name="compiled_sha256_hex"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    version_id: Mapped[UUID] = mapped_column(ForeignKey("config_versions.id"))
    kind: Mapped[ConfigCheckKind] = mapped_column(enum(ConfigCheckKind, "config_check_kind"))
    passed: Mapped[bool] = mapped_column(Boolean)
    compiled_sha256: Mapped[str | None] = mapped_column(String(64))
    failures: Mapped[list[JsonObject]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    """Schema paths, case ids, reason codes and guardrail ids only (``ConfigFailure``)."""
    failure_count: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    checked_at: Mapped[datetime] = mapped_column(server_default=NOW)


class AccessTestRun(Base):
    """A run of the guardrail suite and the access suite: counts and case ids only. Takes
    its results while running, never after it finished (trigger)."""

    __tablename__ = "access_test_runs"
    __table_args__ = (
        Index("ix_access_test_runs_version", "version_id", "started_at"),
        CheckConstraint("(status = 'running') = (finished_at IS NULL)", name="finished_when_done"),
        CheckConstraint(
            "finished_at IS NULL OR finished_at >= started_at", name="finished_after_start"
        ),
        CheckConstraint(
            "guardrail_decisions >= 0 AND guardrail_failures >= 0 AND cases_passed >= 0 "
            "AND cases_failed >= 0 AND cases_passed + cases_failed <= cases_total",
            name="counts",
        ),
        CheckConstraint(
            "(environment = 'PROD') = (process_instance IS NOT NULL)", name="load_names_process"
        ),
        CheckConstraint(
            f"compiled_sha256 ~ '{SHA256_PATTERN}' AND suite_sha256 ~ '{SHA256_PATTERN}'",
            name="hashes_hex",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    version_id: Mapped[UUID] = mapped_column(ForeignKey("config_versions.id"))
    environment: Mapped[AccessTestEnvironment] = mapped_column(
        enum(AccessTestEnvironment, "access_test_environment")
    )
    status: Mapped[AccessTestRunStatus] = mapped_column(
        enum(AccessTestRunStatus, "access_test_run_status")
    )
    compiled_sha256: Mapped[str] = mapped_column(String(64))
    suite_sha256: Mapped[str] = mapped_column(String(64))
    process_instance: Mapped[str | None] = mapped_column(String(128))
    requested_by: Mapped[str | None] = mapped_column(String(64))
    guardrail_decisions: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    guardrail_failures: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    cases_total: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    cases_passed: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    cases_failed: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    failed_case_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String(100)), server_default=text("'{}'::varchar[]")
    )
    removed_case_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String(100)), server_default=text("'{}'::varchar[]")
    )
    changed_case_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String(100)), server_default=text("'{}'::varchar[]")
    )
    started_at: Mapped[datetime] = mapped_column()
    finished_at: Mapped[datetime | None] = mapped_column()


class ConfigShadowEvaluation(Base):
    """The candidate next to PROD: counts only, by role, action, type and reason pair
    (``breakdown``). Counts never go down; an ended evaluation never changes (trigger)."""

    __tablename__ = "config_shadow_evaluations"
    __table_args__ = (
        Index("ix_config_shadow_evaluations_version", "version_id", "started_at"),
        CheckConstraint("(status = 'running') = (ended_at IS NULL)", name="ended_when_done"),
        CheckConstraint("ended_at IS NULL OR ended_at >= started_at", name="ended_after_start"),
        CheckConstraint("version_id <> prod_version_id", name="against_another_version"),
        CheckConstraint("same >= 0 AND newly_allowed >= 0 AND newly_denied >= 0", name="counts"),
        ForeignKeyConstraint(
            ["prod_version_id"],
            ["config_versions.id"],
            name="fk_config_shadow_evaluations_prod_version_id_config_versions",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    version_id: Mapped[UUID] = mapped_column(ForeignKey("config_versions.id"))
    prod_version_id: Mapped[UUID] = mapped_column()
    status: Mapped[ShadowEvaluationStatus] = mapped_column(
        enum(ShadowEvaluationStatus, "config_shadow_evaluation_status")
    )
    started_at: Mapped[datetime] = mapped_column()
    ended_at: Mapped[datetime | None] = mapped_column()
    same: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    newly_allowed: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    newly_denied: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    breakdown: Mapped[list[JsonObject]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)


class AccessImpact(Base):
    """What changes for whom, stored with its SHA-256; insert-only for ``app_rw``."""

    __tablename__ = "access_impacts"
    __table_args__ = (
        Index("ix_access_impacts_version", "version_id", "computed_at"),
        CheckConstraint(f"report_sha256 ~ '{SHA256_PATTERN}'", name="report_sha256_hex"),
        CheckConstraint("people_gaining >= 0 AND people_losing >= 0", name="counts"),
        CheckConstraint("version_id <> against_version_id", name="against_another_version"),
        ForeignKeyConstraint(
            ["against_version_id"],
            ["config_versions.id"],
            name="fk_access_impacts_against_version_id_config_versions",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    version_id: Mapped[UUID] = mapped_column(ForeignKey("config_versions.id"))
    against_version_id: Mapped[UUID] = mapped_column()
    directory_synced_at: Mapped[datetime] = mapped_column()
    computed_at: Mapped[datetime] = mapped_column(server_default=NOW)
    report: Mapped[JsonObject] = mapped_column()
    """``AccessImpact`` as JSON: user ids, role names, scopes and counts only."""
    report_sha256: Mapped[str] = mapped_column(String(64))
    people_gaining: Mapped[int] = mapped_column(Integer)
    people_losing: Mapped[int] = mapped_column(Integer)
    wider: Mapped[bool] = mapped_column(Boolean)
    narrower: Mapped[bool] = mapped_column(Boolean)


class ConfigActivation(Base):
    """The switch of a domain: append-only, even for the owner (trigger), so the version
    in force at any time is one query."""

    __tablename__ = "config_activations"
    __table_args__ = (
        Index("ix_config_activations_domain_activated_at", "domain", "activated_at"),
        CheckConstraint(
            "(kind = 'baseline') = (from_version_id IS NULL)", name="baseline_is_first"
        ),
        CheckConstraint(
            "from_version_id IS NULL OR from_version_id <> version_id", name="switches"
        ),
        ForeignKeyConstraint(
            ["from_version_id"],
            ["config_versions.id"],
            name="fk_config_activations_from_version_id_config_versions",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    domain: Mapped[ConfigDomainId] = mapped_column(enum(ConfigDomainId, "config_domain"))
    version_id: Mapped[UUID] = mapped_column(ForeignKey("config_versions.id"))
    from_version_id: Mapped[UUID | None] = mapped_column()
    kind: Mapped[ConfigActivationKind] = mapped_column(
        enum(ConfigActivationKind, "config_activation_kind")
    )
    activated_by: Mapped[str] = mapped_column(String(64))
    activated_at: Mapped[datetime] = mapped_column(server_default=NOW)


class ConfigLoad(Base):
    """What one API or worker process loaded; only ``last_seen_at`` moves."""

    __tablename__ = "config_loads"
    __table_args__ = (
        UniqueConstraint("process_instance", "domain", "version_id"),
        Index("ix_config_loads_domain_version", "domain", "version_id"),
        CheckConstraint(
            "(status = 'refused') = (refusal IS NOT NULL)", name="refusal_when_refused"
        ),
        CheckConstraint("last_seen_at >= loaded_at", name="seen_after_load"),
        CheckConstraint(
            "process_instance ~ '^[a-z0-9][a-z0-9_.:-]{0,127}$'", name="process_instance_format"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    process_instance: Mapped[str] = mapped_column(String(128))
    process_kind: Mapped[ConfigProcessKind] = mapped_column(
        enum(ConfigProcessKind, "config_process_kind")
    )
    domain: Mapped[ConfigDomainId] = mapped_column(enum(ConfigDomainId, "config_domain"))
    version_id: Mapped[UUID] = mapped_column(ForeignKey("config_versions.id"))
    status: Mapped[ConfigLoadStatus] = mapped_column(enum(ConfigLoadStatus, "config_load_status"))
    refusal: Mapped[ConfigLoadRefusal | None] = mapped_column(
        enum(ConfigLoadRefusal, "config_load_refusal")
    )
    loaded_at: Mapped[datetime] = mapped_column()
    last_seen_at: Mapped[datetime] = mapped_column()


CONNECTOR_ID_PATTERN = "^[a-z][a-z0-9_-]{1,63}$"
CODE_CONNECTOR_IDS = "'cyberark', 'entra-pim', 'portal'"
"""Products that stay code connectors (K3, CG19): never a definition."""


class ConnectorVersion(Base):
    """One version of a connector definition (ADR 0018, CN-001, migration 0020). The content columns
    are insert-only and the compiled definition, its hashes and the change flags are written once
    (trigger ``connector_versions_guard``); ``app_rw`` may update only the life cycle columns. The
    status follows ``CONNECTOR_STATUS_TRANSITIONS`` (trigger), the CHECKs hold four-eyes, the
    justification and the owner approval of action changes."""

    __tablename__ = "connector_versions"
    __table_args__ = (
        UniqueConstraint("connector_id", "version"),
        UniqueConstraint("connector_id", "commit_sha"),
        Index(
            "ix_connector_versions_one_in_test",
            "connector_id",
            unique=True,
            postgresql_where=text("status = 'in_test'"),
        ),
        Index(
            "ix_connector_versions_one_in_prod",
            "connector_id",
            unique=True,
            postgresql_where=text("status IN ('in_prod', 'degraded')"),
        ),
        Index("ix_connector_versions_connector_status", "connector_id", "status"),
        CheckConstraint(f"connector_id ~ '{CONNECTOR_ID_PATTERN}'", name="connector_id_slug"),
        CheckConstraint(f"connector_id NOT IN ({CODE_CONNECTOR_IDS})", name="not_a_code_connector"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint(f"commit_sha ~ '{COMMIT_PATTERN}'", name="commit_sha_hex"),
        CheckConstraint(
            "(origin = 'baseline') = (commit_sha IS NULL)", name="commit_unless_baseline"
        ),
        CheckConstraint(f"content_sha256 ~ '{SHA256_PATTERN}'", name="content_sha256_hex"),
        CheckConstraint(f"compiled_sha256 ~ '{SHA256_PATTERN}'", name="compiled_sha256_hex"),
        CheckConstraint(
            "(compiled IS NULL) = (compiled_sha256 IS NULL) "
            "AND (compiled IS NULL) = (schema_version IS NULL) "
            "AND (compiled IS NULL) = (script_hashes IS NULL)",
            name="compiled_together",
        ),
        CheckConstraint(
            "script_hashes IS NULL OR jsonb_typeof(script_hashes) = 'array'",
            name="script_hashes_list",
        ),
        CheckConstraint(
            f"status NOT IN ({CONFIG_COMPILED_STATUSES}) OR compiled IS NOT NULL",
            name="compiled_when_valid",
        ),
        CheckConstraint("status <> 'draft' OR compiled IS NULL", name="draft_not_compiled"),
        CheckConstraint(
            "schema_version IS NULL OR schema_version >= 1", name="schema_version_positive"
        ),
        CheckConstraint(
            "(reads_changed IS NULL) = (actions_changed IS NULL) "
            "AND (reads_changed IS NULL) = (owner_approval_required IS NULL)",
            name="changes_together",
        ),
        CheckConstraint(
            "reads_changed IS NULL OR compiled IS NOT NULL", name="changes_after_compile"
        ),
        CheckConstraint(
            "actions_changed IS NOT TRUE OR owner_approval_required",
            name="action_change_needs_owner",
        ),
        CheckConstraint(
            "origin <> 'baseline' OR (reads_changed IS NOT TRUE AND actions_changed IS NOT TRUE "
            "AND owner_approval_required IS NOT TRUE)",
            name="baseline_changes_nothing",
        ),
        CheckConstraint(JUSTIFICATION_SQL, name="justification_is_plain_text"),
        CheckConstraint("(deployed_by IS NULL) = (deployed_at IS NULL)", name="deployed_together"),
        CheckConstraint("(promoted_by IS NULL) = (promoted_at IS NULL)", name="promoted_together"),
        CheckConstraint("(restored_by IS NULL) = (restored_at IS NULL)", name="restored_together"),
        CheckConstraint(
            "promoted_by IS NULL OR (promoted_by <> author_id "
            "AND promoted_by IS DISTINCT FROM deployed_by "
            "AND NOT (promoted_by = ANY (contributor_ids)))",
            name="four_eyes",
        ),
        CheckConstraint(
            "origin = 'baseline' OR status NOT IN ('in_test', 'in_prod', 'degraded') "
            "OR (deployed_by IS NOT NULL AND justification IS NOT NULL)",
            name="deployed_with_justification",
        ),
        CheckConstraint(
            "origin = 'baseline' OR status NOT IN ('in_prod', 'degraded') "
            "OR promoted_by IS NOT NULL",
            name="prod_names_promoter",
        ),
        CheckConstraint(
            "origin <> 'baseline' OR (promoted_by IS NULL AND deployed_by IS NULL)",
            name="baseline_activated_by_knots",
        ),
        CheckConstraint(
            "status NOT IN ('draft', 'invalid', 'validated', 'in_test') "
            "OR (promoted_by IS NULL AND restore_previous IS NULL)",
            name="promoted_only_to_prod",
        ),
        CheckConstraint(
            "restore_previous IS NULL OR promoted_by IS NOT NULL",
            name="restore_recorded_at_promotion",
        ),
        CheckConstraint(
            "status <> 'degraded' OR degraded_at IS NOT NULL", name="degraded_names_time"
        ),
        CheckConstraint(
            "degraded_at IS NULL OR status IN ('degraded', 'retired')", name="degraded_only_after"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    connector_id: Mapped[str] = mapped_column(String(64))
    version: Mapped[int] = mapped_column(Integer)
    origin: Mapped[ConnectorVersionOrigin] = mapped_column(
        enum(ConnectorVersionOrigin, "connector_version_origin"), server_default="commit"
    )
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    content_sha256: Mapped[str] = mapped_column(String(64))
    compiled: Mapped[JsonObject | None] = mapped_column()
    compiled_sha256: Mapped[str | None] = mapped_column(String(64))
    script_hashes: Mapped[list[JsonObject] | None] = mapped_column(JSONB)
    """``ScriptHash`` per script: action id, path, SHA-256 of the script and of its test."""
    schema_version: Mapped[int | None] = mapped_column(Integer)
    reads_changed: Mapped[bool | None] = mapped_column(Boolean)
    actions_changed: Mapped[bool | None] = mapped_column(Boolean)
    owner_approval_required: Mapped[bool | None] = mapped_column(Boolean)
    status: Mapped[ConnectorVersionStatus] = mapped_column(
        enum(ConnectorVersionStatus, "connector_version_status")
    )
    author_id: Mapped[str] = mapped_column(String(64))
    contributor_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)), server_default=text("'{}'::varchar[]")
    )
    committed_at: Mapped[datetime] = mapped_column()
    synced_at: Mapped[datetime] = mapped_column()
    deployed_by: Mapped[str | None] = mapped_column(String(64))
    deployed_at: Mapped[datetime | None] = mapped_column()
    justification: Mapped[str | None] = mapped_column(Text)
    promoted_by: Mapped[str | None] = mapped_column(String(64))
    promoted_at: Mapped[datetime | None] = mapped_column()
    restored_by: Mapped[str | None] = mapped_column(String(64))
    restored_at: Mapped[datetime | None] = mapped_column()
    degraded_at: Mapped[datetime | None] = mapped_column()
    restore_previous: Mapped[RestorePrevious | None] = mapped_column(
        enum(RestorePrevious, "connector_restore_previous")
    )
    created_at: Mapped[datetime] = created_at()


class ConnectorCheck(Base):
    """One validation step of a connector version; insert-only for ``app_rw``."""

    __tablename__ = "connector_checks"
    __table_args__ = (
        Index("ix_connector_checks_version", "version_id", "checked_at"),
        CheckConstraint("passed = (failure_count = 0)", name="passed_without_failures"),
        CheckConstraint("failure_count >= 0", name="failure_count_positive"),
        CheckConstraint(f"compiled_sha256 ~ '{SHA256_PATTERN}'", name="compiled_sha256_hex"),
        CheckConstraint(
            "kind IN ('schema', 'compile') OR compiled_sha256 IS NOT NULL", name="names_compiled"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    version_id: Mapped[UUID] = mapped_column(ForeignKey("connector_versions.id"))
    kind: Mapped[ConnectorCheckKind] = mapped_column(
        enum(ConnectorCheckKind, "connector_check_kind")
    )
    passed: Mapped[bool] = mapped_column(Boolean)
    compiled_sha256: Mapped[str | None] = mapped_column(String(64))
    failures: Mapped[list[JsonObject]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    """Schema paths, test ids, reason codes and guardrail ids only (``ConnectorFailure``)."""
    failure_count: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    checked_at: Mapped[datetime] = mapped_column(server_default=NOW)


class ConnectorTestRun(Base):
    """Guardrail suite, replay and script tests on a version: counts and test ids only.
    Takes its results while running, never after it finished (trigger)."""

    __tablename__ = "connector_test_runs"
    __table_args__ = (
        Index("ix_connector_test_runs_version", "version_id", "started_at"),
        CheckConstraint("(status = 'running') = (finished_at IS NULL)", name="finished_when_done"),
        CheckConstraint(
            "finished_at IS NULL OR finished_at >= started_at", name="finished_after_start"
        ),
        CheckConstraint(
            "guardrail_failures >= 0 AND tests_passed >= 0 AND tests_failed >= 0 "
            "AND tests_passed + tests_failed <= tests_total",
            name="counts",
        ),
        CheckConstraint(
            "script_coverage_percent IS NULL "
            "OR (script_coverage_percent >= 0 AND script_coverage_percent <= 100)",
            name="coverage_percent",
        ),
        CheckConstraint(
            "status <> 'passed' OR (guardrail_failures = 0 AND tests_failed = 0 "
            "AND (script_coverage_percent IS NULL OR script_coverage_percent = 100))",
            name="passed_is_clean",
        ),
        CheckConstraint(
            "(environment = 'PROD') = (process_instance IS NOT NULL)", name="load_names_process"
        ),
        CheckConstraint(f"compiled_sha256 ~ '{SHA256_PATTERN}'", name="compiled_sha256_hex"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    version_id: Mapped[UUID] = mapped_column(ForeignKey("connector_versions.id"))
    environment: Mapped[ConnectorTestEnvironment] = mapped_column(
        enum(ConnectorTestEnvironment, "connector_test_environment")
    )
    status: Mapped[ConnectorRunStatus] = mapped_column(
        enum(ConnectorRunStatus, "connector_test_run_status")
    )
    compiled_sha256: Mapped[str] = mapped_column(String(64))
    process_instance: Mapped[str | None] = mapped_column(String(128))
    requested_by: Mapped[str | None] = mapped_column(String(64))
    guardrail_failures: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    tests_total: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    tests_passed: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    tests_failed: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    failed_test_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String(128)), server_default=text("'{}'::varchar[]")
    )
    script_coverage_percent: Mapped[float | None] = mapped_column(Float)
    started_at: Mapped[datetime] = mapped_column()
    finished_at: Mapped[datetime | None] = mapped_column()


class ConnectorScenarioRun(Base):
    """A generated check or an author scenario in a TEST tenant: expectation ids, request
    names and field names only. Takes its result while running, never after (trigger)."""

    __tablename__ = "connector_scenario_runs"
    __table_args__ = (
        Index("ix_connector_scenario_runs_version", "version_id", "started_at"),
        CheckConstraint("(status = 'running') = (finished_at IS NULL)", name="finished_when_done"),
        CheckConstraint(
            "finished_at IS NULL OR finished_at >= started_at", name="finished_after_start"
        ),
        CheckConstraint(
            "(\"check\" = 'author_scenario') = (scenario_id IS NOT NULL) "
            "AND (scenario_id IS NULL) = (scenario_sha256 IS NULL)",
            name="author_names_scenario",
        ),
        CheckConstraint(
            f"commit_sha ~ '{COMMIT_PATTERN}' AND scenario_sha256 ~ '{SHA256_PATTERN}'",
            name="hashes_hex",
        ),
        CheckConstraint(
            "jsonb_typeof(failures) = 'array' AND (status <> 'passed' OR failures = '[]'::jsonb) "
            "AND (status <> 'failed' OR failures <> '[]'::jsonb)",
            name="failures_match_status",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    version_id: Mapped[UUID] = mapped_column(ForeignKey("connector_versions.id"))
    commit_sha: Mapped[str] = mapped_column(String(64))
    check: Mapped[ConnectorScenarioCheck] = mapped_column(
        enum(ConnectorScenarioCheck, "connector_scenario_check")
    )
    scenario_id: Mapped[str | None] = mapped_column(String(100))
    scenario_sha256: Mapped[str | None] = mapped_column(String(64))
    request_names: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)), server_default=text("'{}'::varchar[]")
    )
    action_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)), server_default=text("'{}'::varchar[]")
    )
    status: Mapped[ConnectorRunStatus] = mapped_column(
        enum(ConnectorRunStatus, "connector_scenario_run_status")
    )
    failures: Mapped[list[JsonObject]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    """``ConnectorScenarioFailure``: expectation id, reason, request name, field names."""
    requested_by: Mapped[str] = mapped_column(String(64))
    started_at: Mapped[datetime] = mapped_column()
    finished_at: Mapped[datetime | None] = mapped_column()


class ConnectorShadowRun(Base):
    """The read or plan shadow of a version in TEST against PROD: counts, request names and
    field names only. Counts never go down; an ended run never changes (trigger)."""

    __tablename__ = "connector_shadow_runs"
    __table_args__ = (
        Index("ix_connector_shadow_runs_version", "version_id", "started_at"),
        CheckConstraint("(status = 'running') = (ended_at IS NULL)", name="ended_when_done"),
        CheckConstraint("ended_at IS NULL OR ended_at >= started_at", name="ended_after_start"),
        CheckConstraint("version_id <> prod_version_id", name="against_another_version"),
        CheckConstraint(
            "polls >= 0 AND same_count >= 0 AND changed_count >= 0 AND new_count >= 0 "
            "AND missing_count >= 0 AND error_count >= 0 AND plan_runs >= 0 AND plan_same >= 0 "
            "AND plan_render_errors >= 0 AND plan_same + plan_render_errors <= plan_runs",
            name="counts",
        ),
        CheckConstraint(
            "kind = 'read' OR (polls = 0 AND same_count = 0 AND changed_count = 0 "
            "AND new_count = 0 AND missing_count = 0 AND error_count = 0 "
            "AND changed_fields = '{}')",
            name="read_counts_for_read",
        ),
        CheckConstraint(
            "kind = 'plan' OR (plan_runs = 0 AND plan_same = 0 AND plan_render_errors = 0 "
            "AND plan_differing = '[]'::jsonb)",
            name="plan_counts_for_plan",
        ),
        ForeignKeyConstraint(
            ["prod_version_id"],
            ["connector_versions.id"],
            name="fk_connector_shadow_runs_prod_version_id",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    version_id: Mapped[UUID] = mapped_column(ForeignKey("connector_versions.id"))
    prod_version_id: Mapped[UUID] = mapped_column()
    kind: Mapped[ConnectorShadowKind] = mapped_column(
        enum(ConnectorShadowKind, "connector_shadow_kind")
    )
    status: Mapped[ConnectorShadowStatus] = mapped_column(
        enum(ConnectorShadowStatus, "connector_shadow_status")
    )
    polls: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    same_count: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    changed_count: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    new_count: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    missing_count: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    error_count: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    changed_fields: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)), server_default=text("'{}'::varchar[]")
    )
    plan_runs: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    plan_same: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    plan_render_errors: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    plan_differing: Mapped[list[JsonObject]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    """``PlanDifference``: request name, differing part and count."""
    started_at: Mapped[datetime] = mapped_column()
    ended_at: Mapped[datetime | None] = mapped_column()


class NotebookShadowWaiver(Base):
    """The audited waiver of a Bronze notebook version's read or request shadow (AN-048,
    ADR 0018 K7 amendment of 2026-11-20, migration 0061): a request with its reason and one
    decision by another person, bound to the version row, its deployment, the PROD version
    and the endpoint pair compared (their SHA-256). At most one open or approved waiver per
    binding; decided once, never by the requester; never deleted."""

    __tablename__ = "notebook_shadow_waivers"
    __table_args__ = (
        Index("ix_notebook_shadow_waivers_version_id", "version_id", "requested_at"),
        Index(
            "ux_notebook_shadow_waivers_one_open",
            "version_id",
            "deployed_at",
            "prod_version_id",
            "prod_endpoint_sha256",
            "candidate_endpoint_sha256",
            unique=True,
            postgresql_where=text("status IN ('requested', 'approved')"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    version_id: Mapped[UUID] = mapped_column(ForeignKey("connector_versions.id"))
    prod_version_id: Mapped[UUID] = mapped_column(ForeignKey("connector_versions.id"))
    deployed_at: Mapped[datetime] = mapped_column()
    """The deployment to TEST the waiver binds to: a new deployment needs a new waiver."""
    shadow_kind: Mapped[str] = mapped_column(String(16))
    prod_endpoint_sha256: Mapped[str] = mapped_column(String(64))
    candidate_endpoint_sha256: Mapped[str] = mapped_column(String(64))
    api_root_changed: Mapped[bool] = mapped_column(Boolean)
    instance_changed: Mapped[bool] = mapped_column(Boolean)
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    requested_at: Mapped[datetime] = mapped_column()
    reason: Mapped[str] = mapped_column(Text)
    """Markdown, rendered sanitised; never logged (the audit record has its hash)."""
    status: Mapped[str] = mapped_column(String(16), server_default="requested")
    decided_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    decided_at: Mapped[datetime | None] = mapped_column()
    decision_note: Mapped[str] = mapped_column(Text, server_default="")


class LintResult(Base):
    """The content lint's findings of one content item (AN-071, migration 0066), per content
    hash and rule set: written at sync (or by the gate when the rule set changed), never
    changed or deleted. The findings are the engine's (``knots.lint.Finding.to_json``):
    rule ids, locations, the engine's messages and fixes, never a value of the content."""

    __tablename__ = "lint_results"
    __table_args__ = (
        UniqueConstraint(
            "content_kind", "content_sha256", "rules_sha256", name="uq_lint_results_content"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    content_kind: Mapped[str] = mapped_column(String(32))
    content_sha256: Mapped[str] = mapped_column(String(64))
    rules_sha256: Mapped[str] = mapped_column(String(64))
    findings: Mapped[list[JsonObject]] = mapped_column(JSONB)
    ruff_ran: Mapped[bool] = mapped_column(Boolean)
    linted_at: Mapped[datetime] = mapped_column()


class LintWaiver(Base):
    """The audited waiver of one blocking lint finding (AN-071, migration 0066): a request
    with its reason and expiry (at most 90 days after the request) and one decision by
    another person, bound to the version row (``version_ref``), the content hash, the rule
    and the location. At most one open request per binding; decided once, never by the
    requester; never deleted."""

    __tablename__ = "lint_waivers"
    __table_args__ = (
        Index("ix_lint_waivers_subject", "subject_kind", "subject_id", "version", "requested_at"),
        Index(
            "ux_lint_waivers_one_open",
            "version_ref",
            "content_sha256",
            "rule_id",
            "location",
            unique=True,
            postgresql_where=text("status = 'requested'"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    subject_kind: Mapped[str] = mapped_column(String(16))
    subject_id: Mapped[str] = mapped_column(String(200))
    version: Mapped[int] = mapped_column(Integer)
    version_ref: Mapped[str] = mapped_column(String(200))
    """The version row: a ``connector_versions`` id, or ``<flow id>:<version>``."""
    content_sha256: Mapped[str] = mapped_column(String(64))
    rule_id: Mapped[str] = mapped_column(String(16))
    location: Mapped[str] = mapped_column(String(300))
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    requested_at: Mapped[datetime] = mapped_column()
    expires_at: Mapped[datetime] = mapped_column()
    reason: Mapped[str] = mapped_column(Text)
    """Markdown, rendered sanitised; never logged (the audit record has its hash)."""
    status: Mapped[str] = mapped_column(String(16), server_default="requested")
    decided_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    decided_at: Mapped[datetime | None] = mapped_column()
    decision_note: Mapped[str] = mapped_column(Text, server_default="")


class ConnectorActivation(Base):
    """The switch of a connector, its emergency stop and resume: append-only, even for the
    owner (trigger). A resume names the stop it ends and is never by who stopped (K18)."""

    __tablename__ = "connector_activations"
    __table_args__ = (
        Index("ix_connector_activations_connector_activated_at", "connector_id", "activated_at"),
        CheckConstraint(f"connector_id ~ '{CONNECTOR_ID_PATTERN}'", name="connector_id_slug"),
        CheckConstraint(
            "kind = 'promote' OR (kind IN ('baseline', 'stop', 'resume')) = "
            "(from_version_id IS NULL)",
            name="switch_names_previous",
        ),
        CheckConstraint(
            "from_version_id IS NULL OR from_version_id <> version_id", name="switches"
        ),
        CheckConstraint(
            "(kind = 'resume') = (ends_activation_id IS NOT NULL)", name="resume_ends_a_stop"
        ),
        CheckConstraint(
            "kind NOT IN ('stop', 'resume', 'break_glass') OR coalesce(length(reason), 0) > 0",
            name="reason_when_required",
        ),
        ForeignKeyConstraint(
            ["from_version_id"],
            ["connector_versions.id"],
            name="fk_connector_activations_from_version_id",
        ),
        ForeignKeyConstraint(
            ["ends_activation_id"],
            ["connector_activations.id"],
            name="fk_connector_activations_ends_activation_id",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    connector_id: Mapped[str] = mapped_column(String(64))
    version_id: Mapped[UUID] = mapped_column(ForeignKey("connector_versions.id"))
    from_version_id: Mapped[UUID | None] = mapped_column()
    kind: Mapped[ConnectorActivationKind] = mapped_column(
        enum(ConnectorActivationKind, "connector_activation_kind")
    )
    ends_activation_id: Mapped[UUID | None] = mapped_column()
    activated_by: Mapped[str] = mapped_column(String(64))
    activated_at: Mapped[datetime] = mapped_column(server_default=NOW)
    reason: Mapped[str | None] = mapped_column(String(2000))


class ConnectorLoad(Base):
    """What one API or worker process loaded; only ``last_seen_at`` moves."""

    __tablename__ = "connector_loads"
    __table_args__ = (
        UniqueConstraint("process_instance", "connector_id", "version_id"),
        Index("ix_connector_loads_connector_version", "connector_id", "version_id"),
        CheckConstraint(
            "(status = 'refused') = (refusal IS NOT NULL)", name="refusal_when_refused"
        ),
        CheckConstraint("last_seen_at >= loaded_at", name="seen_after_load"),
        CheckConstraint(
            "process_instance ~ '^[a-z0-9][a-z0-9_.:-]{0,127}$'", name="process_instance_format"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    process_instance: Mapped[str] = mapped_column(String(128))
    process_kind: Mapped[ConnectorProcessKind] = mapped_column(
        enum(ConnectorProcessKind, "connector_process_kind")
    )
    connector_id: Mapped[str] = mapped_column(String(64))
    version_id: Mapped[UUID] = mapped_column(ForeignKey("connector_versions.id"))
    status: Mapped[ConnectorLoadStatus] = mapped_column(
        enum(ConnectorLoadStatus, "connector_load_status")
    )
    refusal: Mapped[ConnectorLoadRefusal | None] = mapped_column(
        enum(ConnectorLoadRefusal, "connector_load_refusal")
    )
    loaded_at: Mapped[datetime] = mapped_column()
    last_seen_at: Mapped[datetime] = mapped_column()


CONNECTOR_ID_PATTERN = "^[a-z][a-z0-9_-]{1,63}$"
SHA256_PATTERN = "^[0-9a-f]{64}$"


class _BronzeItem:
    """The columns ``bronze_events`` and ``bronze_evidence`` share (migration 0021, ADR 0019)."""

    received_at: Mapped[datetime] = mapped_column(primary_key=True)
    id: Mapped[UUID] = mapped_column(primary_key=True)
    source_id: Mapped[str] = mapped_column(String(64))
    connector_version: Mapped[int | None] = mapped_column(Integer)
    request_name: Mapped[str | None] = mapped_column(String(64))
    transport_id: Mapped[str] = mapped_column(String(200))
    event_kind: Mapped[str] = mapped_column(String(64))
    occurred_at: Mapped[datetime] = mapped_column()
    entity_ids: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    payload: Mapped[str | None] = mapped_column(Text)
    """Canonical JSON (UTF-8, sorted keys, no insignificant whitespace), ``lz4``; ``NULL``
    when the byte budget dropped it (``payload_dropped``)."""
    payload_bytes: Mapped[int] = mapped_column(Integer)
    payload_sha256: Mapped[str] = mapped_column(String(64))
    payload_dropped: Mapped[PayloadDropped | None] = mapped_column(
        enum(PayloadDropped, "bronze_payload_dropped")
    )
    classification: Mapped[Classification] = mapped_column(enum(Classification, "classification"))
    """The source's ceiling (LAYERS L6), never lowered."""
    testing: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    outcome: Mapped[BronzeOutcome | None] = mapped_column(enum(BronzeOutcome, "bronze_outcome"))
    """``NULL`` exactly on a row the broker sealed (``BROKER_STEPS``, migration 0027): its
    outcome is in ``bronze_outcomes``. Rows of the legacy path always carry one."""
    reason: Mapped[str | None] = mapped_column(String(40))
    """Legacy rows: the reason of a rejected item. Broker rows: a transport reject of a
    metadata-only seal (hash and size, never the payload, ND3), else ``NULL``."""
    step: Mapped[BronzeStep] = mapped_column(enum(BronzeStep, "bronze_step"))
    flow_id: Mapped[str | None] = mapped_column(String(64))
    flow_version: Mapped[int | None] = mapped_column(Integer)


class BronzeEvent(_BronzeItem, Base):
    """One item the intake committed, as the connector produced it (ADR 0019 section 3).
    Partitioned by UTC day (``bronze_events_p<yyyymmdd>``); content insert-only, only
    ``shipped_at`` moves; forced RLS (system scope, or one linked row by the raw view)."""

    __tablename__ = "bronze_events"
    __table_args__ = (
        Index("ix_bronze_events_source_received", "source_id", "received_at"),
        Index("ix_bronze_events_id", "id"),
        Index(
            "ix_bronze_events_unshipped",
            "received_at",
            postgresql_where=text("shipped_at IS NULL"),
        ),
        {"postgresql_partition_by": "RANGE (received_at)"},
    )

    shipped_at: Mapped[datetime | None] = mapped_column()


class BronzeEvidence(_BronzeItem, Base):
    """The Bronze item of a linked signal, kept as long as its work item (copied by
    ``bronze_purge()``). Insert-only; forced RLS as ``bronze_events``."""

    __tablename__ = "bronze_evidence"
    __table_args__ = (
        Index("ix_bronze_evidence_ticket_id", "ticket_id"),
        Index("ix_bronze_evidence_source_received", "source_id", "received_at"),
    )

    received_at: Mapped[datetime] = mapped_column()
    id: Mapped[UUID] = mapped_column(primary_key=True)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"))
    held_at: Mapped[datetime] = mapped_column(server_default=NOW)


class BronzeSeal(Base):
    """Per source and hour: the count and the root hash, in the audit chain. Append-only."""

    __tablename__ = "bronze_seals"
    __table_args__ = (
        UniqueConstraint("audit_event_id"),
        CheckConstraint(f"source_id ~ '{CONNECTOR_ID_PATTERN}'", name="source_id_format"),
        CheckConstraint("row_count >= 0", name="row_count_not_negative"),
        CheckConstraint(f"root_sha256 ~ '{SHA256_PATTERN}'", name="root_sha256_hex"),
        CheckConstraint("hour = date_trunc('hour', hour, 'UTC')", name="whole_hour"),
        CheckConstraint("sealed_at >= hour + interval '1 hour'", name="after_the_hour"),
    )

    source_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    hour: Mapped[datetime] = mapped_column(primary_key=True)
    row_count: Mapped[int] = mapped_column(BigInteger)
    root_sha256: Mapped[str] = mapped_column(String(64))
    sealed_at: Mapped[datetime] = mapped_column(server_default=NOW)
    audit_event_id: Mapped[UUID] = mapped_column()


class BronzeCounter(Base):
    """Per source and hour: counts only, never going down (no RLS)."""

    __tablename__ = "bronze_counters"

    source_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    hour: Mapped[datetime] = mapped_column(primary_key=True)
    stored: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    bytes: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    dropped_budget: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    shipped: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    gaps: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))


class LayerConformanceReport(Base):
    """A signed conformance report of a backend version and configuration. Append-only."""

    __tablename__ = "layer_conformance_reports"
    __table_args__ = (
        UniqueConstraint("report_sha256"),
        Index("ix_layer_conformance_reports_backend", "backend_id", "uploaded_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    backend_id: Mapped[str] = mapped_column(String(64))
    adapter_version: Mapped[str] = mapped_column(String(64))
    configuration_sha256: Mapped[str] = mapped_column(String(64))
    environment: Mapped[ConformanceEnvironment] = mapped_column(
        enum(ConformanceEnvironment, "conformance_environment")
    )
    cases: Mapped[list[JsonObject]] = mapped_column(JSONB)
    passed: Mapped[bool] = mapped_column(Boolean)
    ran_at: Mapped[datetime] = mapped_column()
    report_sha256: Mapped[str] = mapped_column(String(64))
    key_id: Mapped[str] = mapped_column(String(128))
    signature: Mapped[str] = mapped_column(String(2048))
    signature_verified: Mapped[bool] = mapped_column(Boolean)
    uploaded_by: Mapped[str] = mapped_column(String(64))
    uploaded_at: Mapped[datetime] = mapped_column(server_default=NOW)


class LayerBackendActivation(Base):
    """An activation or deactivation of an external backend: append-only even for the
    owner; an activation's report is checked by trigger (LG11)."""

    __tablename__ = "layer_backends"
    __table_args__ = (Index("ix_layer_backends_backend_at", "backend_id", "at"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    backend_id: Mapped[str] = mapped_column(String(64))
    kind: Mapped[LayerBackendActivationKind] = mapped_column(
        enum(LayerBackendActivationKind, "layer_backend_activation_kind")
    )
    adapter_version: Mapped[str | None] = mapped_column(String(64))
    instance_id: Mapped[str | None] = mapped_column(String(64))
    configuration_sha256: Mapped[str | None] = mapped_column(String(64))
    conformance_report_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("layer_conformance_reports.id")
    )
    actor_id: Mapped[str] = mapped_column(String(64))
    requested_by: Mapped[str | None] = mapped_column(String(64))
    owner_approved_by: Mapped[str | None] = mapped_column(String(64))
    owner_approval_id: Mapped[UUID | None] = mapped_column()
    justification: Mapped[str | None] = mapped_column(Text)
    reason: Mapped[str] = mapped_column(String(2000), server_default="")
    at: Mapped[datetime] = mapped_column(server_default=NOW)


class LayerShipment(Base):
    """One file shipped to an external backend; only its reconciliation is written later."""

    __tablename__ = "layer_shipments"
    __table_args__ = (UniqueConstraint("backend_id", "source_id", "first_id", "last_id", "sha256"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    backend_id: Mapped[str] = mapped_column(String(64))
    source_id: Mapped[str] = mapped_column(String(64))
    file_name: Mapped[str] = mapped_column(String(300))
    first_id: Mapped[UUID] = mapped_column()
    last_id: Mapped[UUID] = mapped_column()
    rows: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64))
    shipped_at: Mapped[datetime] = mapped_column(server_default=NOW)
    reconciled_at: Mapped[datetime | None] = mapped_column()
    reconciled_rows: Mapped[int | None] = mapped_column(Integer)


class ReprocessRun(Base):
    """A reprocess request, its decision (never by the requester) and its counts (L9). The
    flow version is referenced by value, like people and work items."""

    __tablename__ = "reprocess_runs"
    __table_args__ = (
        Index("ix_reprocess_runs_flow_requested", "flow_id", "requested_at"),
        CheckConstraint("decided_by IS NULL OR decided_by <> requested_by", name="four_eyes"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    flow_id: Mapped[str] = mapped_column(String(64))
    flow_version: Mapped[int] = mapped_column(Integer)
    window_from: Mapped[datetime] = mapped_column()
    window_to: Mapped[datetime] = mapped_column()
    reason_code: Mapped[ReprocessReason] = mapped_column(enum(ReprocessReason, "reprocess_reason"))
    justification: Mapped[str] = mapped_column(Text)
    note: Mapped[str] = mapped_column(String(2000), server_default="")
    requested_by: Mapped[str] = mapped_column(String(64))
    requested_at: Mapped[datetime] = mapped_column(server_default=NOW)
    status: Mapped[ReprocessStatus] = mapped_column(enum(ReprocessStatus, "reprocess_status"))
    decided_by: Mapped[str | None] = mapped_column(String(64))
    decided_at: Mapped[datetime | None] = mapped_column()
    decision_note: Mapped[str] = mapped_column(String(2000), server_default="")
    started_at: Mapped[datetime | None] = mapped_column()
    ended_at: Mapped[datetime | None] = mapped_column()
    items_selected: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    signals_stored: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    duplicates: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    rejected_again: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    batches: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    error_summary: Mapped[str | None] = mapped_column(String(500))


class LakehouseHunt(Base):
    """One hunt of a work item (``LakehouseHuntResult``): a named template of a lakehouse
    connector, its parameters and the rows it answered (entity ids, a time and a count
    each). Append-only: ``app_rw`` inserts and reads, never updates or deletes. Forced row
    level security: visible when the work item is (LY-032, migration 0023)."""

    __tablename__ = "lakehouse_hunts"
    __table_args__ = (
        Index("ix_lakehouse_hunts_ticket_id_ran_at", "ticket_id", "ran_at"),
        CheckConstraint("since < until", name="window_ordered"),
        CheckConstraint("until - since <= interval '366 days'", name="window_at_most_366_days"),
        CheckConstraint(
            "ticket_id LIKE 'SEC-INC-%' OR ticket_id LIKE 'SEC-HUN-%'", name="hunt_work_item"
        ),
        CheckConstraint(
            "jsonb_typeof(rows) = 'array' AND jsonb_array_length(rows) <= 200",
            name="rows_bounded",
        ),
        CheckConstraint(
            "connector_version IS NULL OR connector_version >= 1",
            name="connector_version_positive",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"))
    connector_id: Mapped[str] = mapped_column(String(64))
    connector_version: Mapped[int | None] = mapped_column(Integer)
    template_id: Mapped[str] = mapped_column(String(64))
    entity_id: Mapped[str] = mapped_column(String(300))
    since: Mapped[datetime] = mapped_column()
    until: Mapped[datetime] = mapped_column()
    rows: Mapped[list[JsonObject]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    truncated: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    requested_by: Mapped[str] = mapped_column(String(64))
    ran_at: Mapped[datetime] = mapped_column(server_default=NOW)


ATTACHMENT_FILE_NAME_SQL = (
    "char_length(file_name) BETWEEN 1 AND 120 AND strpos(file_name, '..') = 0 "
    r"AND file_name !~ '[/\\\x01-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]'"
)
"""``vibesoar_contracts.activity.file_name_problem`` in SQL: 1 to 120 characters, no path
separator, no ``..``, no control or invisible formatting character."""
IMAGE_MEDIA_TYPES_SQL = "media_type IN ('image/png', 'image/jpeg')"


class CommentAttachment(Base):
    """A file of a comment (AT-001, ADR 0023 A6, migration 0026, ``CommentAttachment``): the stored
    bytes (an image re-encoded, a document as uploaded), their sniffed type, size and SHA-256, and
    the scan status of a document.

    Insert-only for ``app_rw``: only ``scan_status`` and ``scanner_signature`` move, only
    in system scope (the worker), and only along ``scanning -> clean | infected | failed``
    and ``failed -> scanning | clean | infected`` (trigger ``comment_attachments_guard``).
    Forced row level security: a row is visible exactly when its comment
    (``activity_entries`` policies) and its work item (``tickets`` policies) are; inserts
    need a visible comment of the same work item, as ``not_needed`` (image) or
    ``scanning`` (document). The owner and ``readonly`` see nothing.

    ``content`` is deferred: load it only to serve or scan the file."""

    __tablename__ = "comment_attachments"
    __table_args__ = (
        UniqueConstraint("entry_id", "file_name"),
        Index("ix_comment_attachments_ticket_id", "ticket_id"),
        Index(
            "ix_comment_attachments_open_scans",
            "scan_status",
            postgresql_where=text("scan_status IN ('scanning', 'failed')"),
        ),
        CheckConstraint(ATTACHMENT_FILE_NAME_SQL, name="file_name_safe"),
        CheckConstraint(
            f"size_bytes BETWEEN 1 AND {MAX_STORED_ATTACHMENT_BYTES}", name="size_bounded"
        ),
        CheckConstraint("size_bytes = octet_length(content)", name="size_is_content"),
        CheckConstraint("sha256 = encode(sha256(content), 'hex')", name="sha256_is_content"),
        CheckConstraint(
            f"(kind = 'image') = ({IMAGE_MEDIA_TYPES_SQL})", name="kind_matches_media_type"
        ),
        CheckConstraint(
            "CASE WHEN kind = 'image' THEN coalesce(width >= 1 AND height >= 1, false) "
            "ELSE width IS NULL AND height IS NULL END",
            name="dimensions_for_images",
        ),
        CheckConstraint(
            "(kind = 'image') = (scan_status = 'not_needed')", name="scanned_unless_image"
        ),
        CheckConstraint(
            "(scan_status = 'infected') = (scanner_signature IS NOT NULL)",
            name="signature_when_infected",
        ),
        CheckConstraint(
            "scanner_signature IS NULL OR scanner_signature ~ '^[A-Za-z0-9._:/+-]{1,200}$'",
            name="signature_safe",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"))
    entry_id: Mapped[UUID] = mapped_column(ForeignKey("activity_entries.id", ondelete="CASCADE"))
    file_name: Mapped[str] = mapped_column(String(120))
    media_type: Mapped[AttachmentMediaType] = mapped_column(
        Enum(
            AttachmentMediaType,
            name="attachment_media_type",
            native_enum=False,
            create_constraint=True,
            length=100,
            values_callable=lambda members: [m.value for m in members],
            validate_strings=True,
        )
    )
    kind: Mapped[AttachmentKind] = mapped_column(enum(AttachmentKind, "attachment_kind"))
    size_bytes: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64))
    width: Mapped[int | None] = mapped_column(Integer)
    height: Mapped[int | None] = mapped_column(Integer)
    scan_status: Mapped[AttachmentScanStatus] = mapped_column(
        enum(AttachmentScanStatus, "attachment_scan_status")
    )
    scanner_signature: Mapped[str | None] = mapped_column(String(200))
    content: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = created_at()


__all__ = [
    "START_TICKET_NUMBERS_AT",
    "Base",
    "ticket_number_seq",
]


KERNEL_ID_PATTERN = "^(intake|requests|gold):[a-z][a-z0-9_/-]{1,130}$"
PROCESS_PATTERN = "^[a-z0-9][a-z0-9_.:-]{0,127}$"


class BronzeItemOutcome(Base):
    """The outcome the intake decides later for an item the broker sealed (NB-002, ADR 0021
    ND3, migration 0027): one per
    ``intake`` item of ``bronze_events``, by a decider (``flow``, ``builtin``,
    ``builtin:detection``). Insert-only for everyone; only ``bronze_purge()`` deletes the
    outcomes of the days it drops, and keeps those of items kept as evidence. Forced RLS
    like ``bronze_events`` (system scope, the raw view of its item, the owner's functions).
    """

    __tablename__ = "bronze_outcomes"
    __table_args__ = (
        Index("ix_bronze_outcomes_item_id", "item_id"),
        CheckConstraint(
            "step IN ('flow', 'builtin', 'builtin:detection')", name="decided_by_a_decider"
        ),
        CheckConstraint(
            "(outcome = 'rejected') = (reason IS NOT NULL)", name="reason_when_rejected"
        ),
        CheckConstraint("decided_at >= received_at", name="decided_after_received"),
    )

    received_at: Mapped[datetime] = mapped_column(primary_key=True)
    item_id: Mapped[UUID] = mapped_column(primary_key=True)
    outcome: Mapped[BronzeOutcome] = mapped_column(enum(BronzeOutcome, "bronze_outcome"))
    reason: Mapped[str | None] = mapped_column(String(40))
    step: Mapped[BronzeStep] = mapped_column(enum(BronzeStep, "bronze_step"))
    flow_id: Mapped[str | None] = mapped_column(String(64))
    flow_version: Mapped[int | None] = mapped_column(Integer)
    decided_at: Mapped[datetime] = mapped_column(server_default=NOW)
    """The transaction's ``now()``, checked on insert."""


class SilverOutcome(Base):
    """What a Silver notebook rejected (NB-036, migration 0031): one row per sealed item,
    notebook version (its ``flows`` row and version) and reason code, with the names of the
    fields (never a value). Insert-only; it names a broker row of ``bronze_events`` (step
    ``intake`` or ``request``); forced RLS, system scope only."""

    __tablename__ = "silver_outcomes"
    __table_args__ = (
        Index("ix_silver_outcomes_item_id", "item_id"),
        CheckConstraint("reason ~ '^[a-z][a-z0-9_]{0,39}$'", name="reason_format"),
        CheckConstraint("flow_id ~ '^[a-z][a-z0-9_-]{1,63}$'", name="flow_format"),
        CheckConstraint("flow_version >= 1", name="flow_version"),
        CheckConstraint("cardinality(fields) <= 50", name="at_most_50_fields"),
        CheckConstraint("decided_at >= received_at", name="decided_after_received"),
    )

    received_at: Mapped[datetime] = mapped_column(primary_key=True)
    item_id: Mapped[UUID] = mapped_column(primary_key=True)
    flow_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    flow_version: Mapped[int] = mapped_column(Integer, primary_key=True)
    reason: Mapped[str] = mapped_column(String(40), primary_key=True)
    fields: Mapped[list[str]] = mapped_column(
        ARRAY(String(100)), server_default=text("'{}'::varchar[]")
    )
    decided_at: Mapped[datetime] = mapped_column(server_default=NOW)


class KernelLease(Base):
    """Who holds a long-lived kernel (ND6): ``intake:<source>``, ``requests:<source>`` or
    ``gold:<capability>``. A holder takes over only after the heartbeat is 15 s old
    (``kernel_leases_guard``); the advisory lock is the other half. No RLS: ids and times."""

    __tablename__ = "kernel_leases"
    __table_args__ = (
        CheckConstraint(f"kernel_id ~ '{KERNEL_ID_PATTERN}'", name="kernel_id_format"),
        CheckConstraint(f"holder ~ '{PROCESS_PATTERN}'", name="holder_format"),
        CheckConstraint("heartbeat_at >= acquired_at", name="heartbeat_after_acquired"),
    )

    kernel_id: Mapped[str] = mapped_column(String(140), primary_key=True)
    holder: Mapped[str] = mapped_column(String(128))
    acquired_at: Mapped[datetime] = mapped_column(server_default=NOW)
    heartbeat_at: Mapped[datetime] = mapped_column(server_default=NOW)


KERNEL_CALL_STATUSES = ("pending", "answered", "failed", "expired")
"""``kernel_calls.status``: ``pending``, then exactly one of the others."""


class KernelCall(Base):
    """A call from another process to a kernel (ND6) with ``NOTIFY knots_kernel_calls`` and,
    on the one status update, ``NOTIFY knots_kernel_answers`` (ids only). ``answered`` and
    ``failed`` by the lease's holder, never after the deadline; ``expired`` once it passed.
    Forced RLS: system scope; a person's transaction submits within its clearance and reads
    back only the call named in ``vibesoar.kernel_call``. Only final calls are deleted."""

    __tablename__ = "kernel_calls"
    __table_args__ = (
        Index(
            "ix_kernel_calls_pending",
            "kernel_id",
            "submitted_at",
            postgresql_where=text("status = 'pending'"),
        ),
        Index("ix_kernel_calls_submitted_at", "submitted_at"),
        CheckConstraint(f"kernel_id ~ '{KERNEL_ID_PATTERN}'", name="kernel_id_format"),
        CheckConstraint(
            "status IN ('pending', 'answered', 'failed', 'expired')", name="kernel_call_status"
        ),
        CheckConstraint(
            "status <> 'answered' OR answered_at <= deadline_at", name="never_answered_late"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    """Chosen by the caller, so it can name the call in ``vibesoar.kernel_call`` first."""
    kernel_id: Mapped[str] = mapped_column(String(140))
    operation: Mapped[str] = mapped_column(String(64))
    params: Mapped[JsonObject] = mapped_column(JSONB, server_default=EMPTY_OBJECT)
    params_sha256: Mapped[str] = mapped_column(String(64))
    classification: Mapped[Classification] = mapped_column(
        enum(Classification, "classification"), server_default="internal"
    )
    submitted_by: Mapped[str] = mapped_column(String(128))
    """The calling process (``ProcessInstance``), never a person's id."""
    submitted_at: Mapped[datetime] = mapped_column(server_default=NOW)
    deadline_at: Mapped[datetime] = mapped_column()
    status: Mapped[str] = mapped_column(String(40), server_default="pending")
    answered_by: Mapped[str | None] = mapped_column(String(128))
    answered_at: Mapped[datetime | None] = mapped_column()
    answer: Mapped[JsonObject | None] = mapped_column(JSONB)
    answer_refs: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    """The sealed item ids the answer cites (ND8), at most 64."""
    error_code: Mapped[str | None] = mapped_column(String(40))


class _RecordColumns:
    """The columns ``silver_records`` and ``gold_records`` share (migration 0027)."""

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    dataset: Mapped[str] = mapped_column(String(64))
    record_key: Mapped[str] = mapped_column(String(500))
    """The record's key fields (``RecordDataset.key``), canonical: the upsert's key."""
    record: Mapped[JsonObject] = mapped_column(JSONB)
    record_sha256: Mapped[str] = mapped_column(String(64))
    classification: Mapped[Classification] = mapped_column(enum(Classification, "classification"))
    """The dataset's ceiling (``RecordDataset.ceiling``), never lowered."""
    need_to_know: Mapped[str | None] = mapped_column(String(32))
    """A topic the reader needs too (``hr``), never removed."""
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"))
    notebook_id: Mapped[str] = mapped_column(String(130))
    notebook_version: Mapped[int] = mapped_column(Integer)
    observed_at: Mapped[datetime] = mapped_column()
    written_at: Mapped[datetime] = mapped_column(server_default=NOW)


class SilverRecord(_RecordColumns, Base):
    """A record of a Silver dataset (``vibesoar_contracts.silver``, ND10). Written in system
    scope only, upserted by key (``records_guard``: next version, classification and topic
    never lowered); forced RLS by classification and need-to-know (``vibesoar.need_to_know``).
    """

    __tablename__ = "silver_records"
    __table_args__ = (
        UniqueConstraint("dataset", "record_key"),
        Index("ix_silver_records_dataset_observed", "dataset", "observed_at"),
        Index("ix_silver_records_dataset_change", "dataset", "change_seq"),
    )

    change_seq: Mapped[int] = mapped_column(
        BigInteger, server_default=text("nextval('silver_records_change_seq'::regclass)")
    )
    """The row's number in commit order, set by ``silver_records_change_seq`` under an
    advisory lock (migration 0030): what Gold's ``changes`` reads follow (ND11a)."""


class GoldRecord(_RecordColumns, Base):
    """A record of a capability's Gold dataset (``vibesoar_contracts.capability_data``,
    ND11); as ``silver_records``. ``orchestration`` has no Gold."""

    __tablename__ = "gold_records"
    __table_args__ = (
        UniqueConstraint("capability", "dataset", "record_key"),
        Index(
            "ix_gold_records_capability_dataset_observed", "capability", "dataset", "observed_at"
        ),
        CheckConstraint("capability <> 'orchestration'", name="capability_has_gold"),
    )

    capability: Mapped[Capability] = mapped_column(enum(Capability, "capability"))


class GoldEquivalenceRunRow(Base):
    """One finished equivalence run of a Gold version (``GoldEquivalenceRun``, ND11):
    consumers' output with the switch on against off. Counts and names only. Append-only
    even for the owner; the running state lives in the job queue."""

    __tablename__ = "gold_equivalence_runs"
    __table_args__ = (
        Index("ix_gold_equivalence_runs_capability_ended", "capability", "ended_at"),
        CheckConstraint("capability <> 'orchestration'", name="capability_has_gold"),
        CheckConstraint(JUSTIFICATION_SQL, name="justification_valid"),
        CheckConstraint(
            "status <> 'running' AND ended_at >= started_at AND recorded_at >= ended_at",
            name="finished",
        ),
        CheckConstraint(
            "code IS NULL OR (status = 'failed' AND code IN "
            "('version_mismatch', 'no_consumer', 'candidate_failed', 'gold_not_current'))",
            name="code_known",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    capability: Mapped[Capability] = mapped_column(enum(Capability, "capability"))
    gold_version: Mapped[int] = mapped_column(Integer)
    requested_by: Mapped[str] = mapped_column(String(64))
    justification: Mapped[str] = mapped_column(String(2000))
    started_at: Mapped[datetime] = mapped_column()
    ended_at: Mapped[datetime] = mapped_column()
    status: Mapped[EquivalenceRunStatus] = mapped_column(
        enum(EquivalenceRunStatus, "equivalence_run_status")
    )
    consumers: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    compared: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    differing: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    differing_consumers: Mapped[list[str]] = mapped_column(JSONB, server_default=EMPTY_JSON_ARRAY)
    recorded_at: Mapped[datetime] = mapped_column(server_default=NOW)
    code: Mapped[str | None] = mapped_column(String(40))
    """Why a failed run compared nothing (migration 0058, AN-043): one of the worker's codes,
    never free text; ``NULL`` for a passed run, a run that found differences, and older rows."""


class GoldCommitMark(Base):
    """Whose Gold ``gold_records`` holds for a capability (migration 0058, AN-043): the Gold
    version and hash of the latest committed tick, written in the tick's own transaction;
    ``caught_up_at`` is the latest commit of that version that left nothing more to read
    (``NULL`` until its first). A run of the PROD version compares only once it names that
    version. Ids, hashes and times only; forced RLS, system scope."""

    __tablename__ = "gold_commit_marks"
    __table_args__ = (
        CheckConstraint("capability <> 'orchestration'", name="capability_has_gold"),
        CheckConstraint("notebook_version >= 1", name="version_positive"),
        CheckConstraint("notebook_sha256 ~ '^[0-9a-f]{64}$'", name="notebook_sha256_hex"),
        CheckConstraint(
            "caught_up_at IS NULL OR caught_up_at <= committed_at",
            name="caught_up_not_after_commit",
        ),
    )

    capability: Mapped[Capability] = mapped_column(enum(Capability, "capability"), primary_key=True)
    notebook_version: Mapped[int] = mapped_column(Integer)
    notebook_sha256: Mapped[str] = mapped_column(String(64))
    committed_at: Mapped[datetime] = mapped_column()
    caught_up_at: Mapped[datetime | None] = mapped_column()


class CapabilitySwitchRow(Base):
    """Every switch of a capability's consumers (``legacy`` or ``gold``, ND11). Append-only
    even for the owner; a switch to ``gold`` names a passing run of its Gold version,
    finished within 24 hours, requested by another person (``capability_switches_check``).
    The latest row of a capability is its mode; none means ``legacy``."""

    __tablename__ = "capability_switches"
    __table_args__ = (
        Index("ix_capability_switches_capability_switched", "capability", "switched_at"),
        CheckConstraint("capability <> 'orchestration'", name="capability_has_gold"),
        CheckConstraint(JUSTIFICATION_SQL, name="justification_valid"),
        CheckConstraint(
            "(mode = 'gold') = (gold_version IS NOT NULL) "
            "AND (mode = 'gold') = (equivalence_run_id IS NOT NULL) "
            "AND (gold_version IS NULL OR gold_version >= 1)",
            name="gold_names_its_evidence",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    capability: Mapped[Capability] = mapped_column(enum(Capability, "capability"))
    mode: Mapped[CapabilitySwitchMode] = mapped_column(
        enum(CapabilitySwitchMode, "capability_switch_mode")
    )
    gold_version: Mapped[int | None] = mapped_column(Integer)
    equivalence_run_id: Mapped[UUID | None] = mapped_column(ForeignKey("gold_equivalence_runs.id"))
    justification: Mapped[str] = mapped_column(String(2000))
    switched_by: Mapped[str] = mapped_column(String(64))
    switched_at: Mapped[datetime] = mapped_column(server_default=NOW)


class ScheduledRead(Base):
    """The latest scheduled read of a source (migration 0033, NB-041): the latest attempt
    (``status``, ``code``, ``started_at``), the latest success (``succeeded_at``) and the
    ``events`` cursor with the instance it belongs to (0055). Codes and times only; forced
    RLS, system scope."""

    __tablename__ = "scheduled_reads"
    __table_args__ = (
        CheckConstraint("source_id ~ '^[a-z][a-z0-9-]{1,63}$'", name="source"),
        CheckConstraint("every_seconds BETWEEN 5 AND 86400", name="interval"),
        CheckConstraint("status IN ('succeeded', 'failed')", name="status"),
        CheckConstraint(
            "(status = 'failed') = (code IS NOT NULL) "
            "AND (code IS NULL OR code ~ '^[a-z][a-z0-9_]{0,59}$')",
            name="failed_has_code",
        ),
        CheckConstraint(
            "succeeded_at IS NULL OR succeeded_at <= started_at",
            name="success_not_after_attempt",
        ),
        CheckConstraint(
            "cursor_instance_id = '-' OR cursor_instance_id ~ '^[a-z][a-z0-9_-]{1,63}$'",
            name="cursor_instance",
        ),
    )

    source_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    every_seconds: Mapped[int] = mapped_column(Integer)
    started_at: Mapped[datetime] = mapped_column()
    status: Mapped[str] = mapped_column(String(20))
    code: Mapped[str | None] = mapped_column(String(60))
    succeeded_at: Mapped[datetime | None] = mapped_column()
    cursor_at: Mapped[datetime | None] = mapped_column()
    cursor_instance_id: Mapped[str] = mapped_column(String(64), server_default=text("'-'"))
    """The ``instanceId`` of the instance the cursor was read from, ``-`` for one that names
    none (migration 0055, AN-038): a cursor of another instance is no cursor."""
    updated_at: Mapped[datetime] = mapped_column(server_default=NOW)


class CanaryRecord(Base):
    """A Silver or Gold record a canary run's PROD notebook version emitted (migration
    0034, NB-037). Never in ``silver_records`` or ``gold_records``: no consumer reads this
    table. Insert-only for ``app_rw``, forced RLS, system scope; purged after 2 days
    (``canary_records_purge()``)."""

    __tablename__ = "canary_records"
    __table_args__ = (
        UniqueConstraint("canary_run_id", "layer", "dataset", "record_key"),
        Index("ix_canary_records_written", "written_at"),
        CheckConstraint(
            "(layer = 'silver' AND source_id IS NOT NULL AND capability IS NULL) OR "
            "(layer = 'gold' AND source_id IS NULL AND capability IS NOT NULL "
            "AND capability <> 'orchestration')",
            name="layer_owner",
        ),
        CheckConstraint(
            "source_id IS NULL OR source_id ~ '^[a-z][a-z0-9-]{1,63}$'", name="source_format"
        ),
        CheckConstraint("dataset ~ '^[a-z][a-z0-9_]{1,63}$'", name="dataset_format"),
        CheckConstraint("char_length(record_key) BETWEEN 1 AND 500", name="record_key_length"),
        CheckConstraint(
            "jsonb_typeof(record) = 'object' AND octet_length(record::text) <= 65536",
            name="record_bounded",
        ),
        CheckConstraint("record_sha256 ~ '^[0-9a-f]{64}$'", name="record_sha256_hex"),
        CheckConstraint("notebook_version >= 1", name="notebook_version_positive"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    canary_run_id: Mapped[UUID] = mapped_column()
    """The run that registered the items (no foreign key: purged after 2 days)."""
    layer: Mapped[str] = mapped_column(String(6))
    """``silver`` or ``gold``."""
    source_id: Mapped[str | None] = mapped_column(String(64))
    capability: Mapped[Capability | None] = mapped_column(enum(Capability, "capability"))
    dataset: Mapped[str] = mapped_column(String(64))
    record_key: Mapped[str] = mapped_column(String(500))
    record: Mapped[JsonObject] = mapped_column(JSONB)
    record_sha256: Mapped[str] = mapped_column(String(64))
    classification: Mapped[Classification] = mapped_column(enum(Classification, "classification"))
    notebook_id: Mapped[str] = mapped_column(String(130))
    notebook_version: Mapped[int] = mapped_column(Integer)
    observed_at: Mapped[datetime] = mapped_column()
    written_at: Mapped[datetime] = mapped_column(server_default=NOW)


class InsiderCaseSubject(Base):
    """The link from an insider case's pseudonym to its subject (ADR 0029 IR4). Forced row
    level security and **no** grant to ``app_rw``: never read or written through this model
    at runtime. The ``SECURITY DEFINER`` functions ``insider_subject_assign``,
    ``insider_subject_reveal``, ``insider_subject_match``, ``insider_subject_pseudonym`` and
    ``insider_subject_forget`` are the only way in; the model is here for the schema."""

    __tablename__ = "insider_case_subjects"
    __table_args__ = (
        Index("ix_insider_case_subjects_subject_key", "subject_key"),
        CheckConstraint("case_id ~ '^SEC-ITP-[0-9]{4,9}$'", name="a_case"),
        CheckConstraint("pseudonym_id ~ '^psn-[0-9a-f]{16}$'", name="pseudonym_format"),
        CheckConstraint("pseudonym_label ~ '^Subject [A-Z]{1,2}$'", name="label_format"),
        CheckConstraint("subject_entity_id ~ '^user:[^\\s/]{1,250}$'", name="a_user"),
        CheckConstraint("subject_key ~ '^[0-9a-f]{64}$'", name="key_hex"),
    )

    case_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"), primary_key=True)
    pseudonym_id: Mapped[str] = mapped_column(String(20), unique=True)
    pseudonym_label: Mapped[str] = mapped_column(String(16))
    subject_entity_id: Mapped[str] = mapped_column(String(255))
    subject_key: Mapped[str] = mapped_column(String(64))
    """HMAC of the subject (the key from the secrets provider, never in the database)."""
    created_at: Mapped[datetime] = created_at()


class InsiderReveal(Base):
    """A subject reveal (ADR 0029 IR5): its readers besides the requester (at most 4), its
    duration and status; ``requested`` to ``approved`` or ``rejected``, ``approved`` to
    ``expired``, nothing else changes and nothing is deleted (trigger). Its steps are
    ``approvals`` rows of subject ``insider_reveal`` (the reveal's id). Forced RLS: visible
    when its case is."""

    __tablename__ = "insider_reveals"
    __table_args__ = (
        Index("ix_insider_reveals_case_id", "case_id"),
        CheckConstraint(
            "char_length(reason) BETWEEN 20 AND 2000 AND reason = btrim(reason) "
            "AND reason !~ '[\\x01-\\x1f\\x7f-\\x9f]'",
            name="reason_plain",
        ),
        CheckConstraint(
            "cardinality(readers) <= 4 AND NOT (requested_by = ANY (readers))", name="readers"
        ),
        CheckConstraint("duration_days BETWEEN 1 AND 30", name="duration"),
        CheckConstraint(
            "status IN ('requested', 'approved', 'rejected', 'expired')", name="status"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    case_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"))
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    requested_at: Mapped[datetime] = mapped_column(server_default=NOW)
    reason: Mapped[str] = mapped_column(String(2000))
    readers: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)), server_default=text("'{}'::varchar[]")
    )
    duration_days: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), server_default="requested")
    approved_at: Mapped[datetime | None] = mapped_column()
    expires_at: Mapped[datetime | None] = mapped_column()


class InsiderCaseRecord(Base):
    """The records of an insider case (AN-022, ADR 0029 IR1, IR2, IR6, migration 0056): the
    trigger as recorded (a ticket trigger is a link, never the parent), the subject's legal
    entity, the opening, the review date, the outcome, the ``insider`` version that opened
    it and the retention sweep's deletion. The trigger never changes; after the deletion
    only the stub, the trigger kind and the approvals stay (trigger). Forced RLS: visible
    when its case is."""

    __tablename__ = "insider_cases"
    __table_args__ = (Index("ix_insider_cases_trigger_ticket_id", "trigger_ticket_id"),)

    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"), primary_key=True)
    trigger_kind: Mapped[str] = mapped_column(String(32))
    trigger_reference: Mapped[str | None] = mapped_column(String(200))
    trigger_summary: Mapped[str | None] = mapped_column(String(2000))
    trigger_ticket_id: Mapped[str | None] = mapped_column(ForeignKey("tickets.id"))
    legal_entity_id: Mapped[str] = mapped_column(String(64))
    opened_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    opened_at: Mapped[datetime] = mapped_column()
    review_at: Mapped[datetime] = mapped_column()
    config_sha256: Mapped[str] = mapped_column(String(64))
    outcome_kind: Mapped[str | None] = mapped_column(String(20))
    outcome_reference: Mapped[str | None] = mapped_column(String(200))
    outcome_rationale: Mapped[str | None] = mapped_column(String(2000))
    outcome_recorded_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    outcome_recorded_at: Mapped[datetime | None] = mapped_column()
    receiving_reference: Mapped[str | None] = mapped_column(String(200))
    receiving_recorded_on: Mapped[date | None] = mapped_column()
    deleted_at: Mapped[datetime | None] = mapped_column()


class InsiderCollection(Base):
    """A collection request (ADR 0029 IRG6) and Legal's one decision, never by the
    requester (migration 0056). Its step is an ``approvals`` row of subject
    ``insider_collection``. Never deleted; its reason goes with its deleted case."""

    __tablename__ = "insider_collections"
    __table_args__ = (Index("ix_insider_collections_case_id", "case_id"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    case_id: Mapped[str] = mapped_column(ForeignKey("insider_cases.ticket_id"))
    reason: Mapped[str | None] = mapped_column(String(2000))
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    requested_at: Mapped[datetime] = mapped_column()
    status: Mapped[str] = mapped_column(String(16), server_default="requested")
    decided_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    decided_at: Mapped[datetime | None] = mapped_column()
    sources: Mapped[list[str]] = mapped_column(ARRAY(String(64)))
    window_start: Mapped[datetime] = mapped_column()
    window_end: Mapped[datetime] = mapped_column()


class InsiderExtension(Base):
    """An extension of a case's review date (ADR 0029 IR6) and Legal's one decision, never
    by the requester (migration 0056); ``review_at`` is the new review date once approved.
    Its step is an ``approvals`` row of subject ``insider_extension``."""

    __tablename__ = "insider_extensions"
    __table_args__ = (Index("ix_insider_extensions_case_id", "case_id"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    case_id: Mapped[str] = mapped_column(ForeignKey("insider_cases.ticket_id"))
    reason: Mapped[str | None] = mapped_column(String(2000))
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    requested_at: Mapped[datetime] = mapped_column()
    status: Mapped[str] = mapped_column(String(16), server_default="requested")
    decided_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    decided_at: Mapped[datetime | None] = mapped_column()
    days: Mapped[int] = mapped_column(Integer)
    review_at: Mapped[datetime | None] = mapped_column()


class InsiderStartApproval(Base):
    """Legal's approval before a whistleblowing case leaves ``open`` (ADR 0029 IR2, AN-044,
    migration 0057): the owning team's request without free text and Legal's one decision,
    never by the requester. Its step (with Legal's note) is an ``approvals`` row of subject
    ``insider_start``. At most one open request per case; never deleted."""

    __tablename__ = "insider_start_approvals"
    __table_args__ = (
        Index("ix_insider_start_approvals_case_id", "case_id"),
        Index(
            "ux_insider_start_approvals_one_open",
            "case_id",
            unique=True,
            postgresql_where=text("status = 'requested'"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    case_id: Mapped[str] = mapped_column(ForeignKey("insider_cases.ticket_id"))
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    requested_at: Mapped[datetime] = mapped_column()
    status: Mapped[str] = mapped_column(String(16), server_default="requested")
    decided_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    decided_at: Mapped[datetime | None] = mapped_column()


class InsiderCaseRaise(Base):
    """A raise of an insider case's classification after the opening (AN-054, ADR 0029 IR1,
    migration 0062): ``trigger`` when its trigger incident rose (KNOTS, same transaction),
    ``investigator`` when a person who works the case raised it with a note (stored
    pseudonymised). Only upward. Append-only: never deleted, nothing changes except the
    note, erased to ``NULL`` with its deleted case and never while a legal hold holds the
    case (trigger). Forced RLS: visible when its case is."""

    __tablename__ = "insider_case_raises"
    __table_args__ = (Index("ix_insider_case_raises_case_id", "case_id"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    case_id: Mapped[str] = mapped_column(ForeignKey("insider_cases.ticket_id"))
    source: Mapped[str] = mapped_column(String(16))
    from_classification: Mapped[str] = mapped_column(String(16))
    to_classification: Mapped[str] = mapped_column(String(16))
    trigger_ticket_id: Mapped[str | None] = mapped_column(ForeignKey("tickets.id"))
    raised_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    raised_at: Mapped[datetime] = mapped_column()
    note: Mapped[str | None] = mapped_column(String(2000))


legal_hold_number_seq = Sequence("legal_hold_number_seq", start=1, metadata=Base.metadata)
"""Numbers of ``LH-<n>`` (migration 0050)."""


class LegalHold(Base):
    """A legal hold (ADR 0029 IR7): Legal's reference, the reason, the orderer; its status
    moves only forward (``release_requested`` back to ``active`` after a rejection), it is
    released once and never deleted (trigger)."""

    __tablename__ = "legal_holds"
    __table_args__ = (
        CheckConstraint("id ~ '^LH-[1-9][0-9]{0,8}$'", name="id_format"),
        CheckConstraint("status IN ('active', 'release_requested', 'released')", name="status"),
        CheckConstraint("(status = 'released') = (released_at IS NOT NULL)", name="released"),
    )

    id: Mapped[str] = mapped_column(
        String(16),
        primary_key=True,
        server_default=text("'LH-' || nextval('legal_hold_number_seq')"),
    )
    legal_reference: Mapped[str] = mapped_column(String(200))
    reason: Mapped[str] = mapped_column(String(2000))
    status: Mapped[str] = mapped_column(String(20), server_default="active")
    ordered_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    ordered_at: Mapped[datetime] = mapped_column(server_default=NOW)
    released_at: Mapped[datetime | None] = mapped_column()


class LegalHoldObject(Base):
    """What a hold freezes (append-only): a ticket, an attachment, a signal, a Bronze row,
    an enrichment snapshot or an action-run result, with the held ticket it came from.
    ``legal_hold_active(kind, id)`` asks whether an object is held."""

    __tablename__ = "legal_hold_objects"
    __table_args__ = (
        Index("ix_legal_hold_objects_object", "object_kind", "object_id"),
        Index("ix_legal_hold_objects_ticket_id", "ticket_id"),
    )

    hold_id: Mapped[str] = mapped_column(ForeignKey("legal_holds.id"), primary_key=True)
    object_kind: Mapped[str] = mapped_column(String(32), primary_key=True)
    object_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"))
    added_at: Mapped[datetime] = mapped_column(server_default=NOW)


class LegalHoldTask(Base):
    """An external hold done in the product (ADR 0029 Q8 A), confirmed once (trigger)."""

    __tablename__ = "legal_hold_tasks"
    __table_args__ = (Index("ix_legal_hold_tasks_hold_id", "hold_id"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    hold_id: Mapped[str] = mapped_column(ForeignKey("legal_holds.id"))
    product: Mapped[str] = mapped_column(String(64))
    object_ref: Mapped[str] = mapped_column(String(200))
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = created_at()
    confirmed_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    confirmed_at: Mapped[datetime | None] = mapped_column()
    product_reference: Mapped[str | None] = mapped_column(String(200))


class LegalHoldRelease(Base):
    """A release request and its one decision, never by its requester (check) or the
    hold's orderer (trigger); the steps are ``approvals`` rows of subject
    ``legal_hold_release``."""

    __tablename__ = "legal_hold_releases"
    __table_args__ = (
        Index("ix_legal_hold_releases_hold_id", "hold_id"),
        CheckConstraint("decided_by IS NULL OR decided_by <> requested_by", name="four_eyes"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    hold_id: Mapped[str] = mapped_column(ForeignKey("legal_holds.id"))
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    requested_at: Mapped[datetime] = mapped_column(server_default=NOW)
    reason: Mapped[str] = mapped_column(String(2000))
    decision: Mapped[str | None] = mapped_column(String(16))
    decided_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    decided_at: Mapped[datetime | None] = mapped_column()


class LegalHoldSnapshot(Base):
    """A held ticket's context section as it was when the hold was ordered (AN-024,
    migration 0053). Append-only for everyone; no grant to ``app_rw`` or ``readonly``:
    only ``legal_hold_take`` writes it."""

    __tablename__ = "legal_hold_snapshots"
    __table_args__ = (CheckConstraint("data_sha256 ~ '^[0-9a-f]{64}$'", name="data_sha256_hex"),)

    hold_id: Mapped[str] = mapped_column(ForeignKey("legal_holds.id"), primary_key=True)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(40), primary_key=True)
    status: Mapped[str] = mapped_column(String(40))
    source: Mapped[str | None] = mapped_column(String(64))
    fetched_at: Mapped[datetime | None] = mapped_column()
    message: Mapped[str | None] = mapped_column(String(500))
    data: Mapped[JsonObject] = mapped_column()
    data_sha256: Mapped[str] = mapped_column(String(64))
    connector_version: Mapped[int | None] = mapped_column(Integer)
    bronze_refs: Mapped[list[UUID]] = mapped_column(ARRAY(Uuid()), server_default=EMPTY_ARRAY)
    taken_at: Mapped[datetime] = mapped_column(server_default=NOW)


class BreachRow(Base):
    """One per ``data_breach`` ticket (AN-013, ADR 0028 PD1 to PD4, migration 0054), written
    with it and never changed: the controller of
    the ``privacy`` configuration and the rationale of ``discovered_at``. Row level
    security: visible when the ticket is."""

    __tablename__ = "breaches"
    __table_args__ = (Index("ix_breaches_controller_id", "controller_id"),)

    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"), primary_key=True)
    controller_id: Mapped[str] = mapped_column(String(64))
    discovered_rationale: Mapped[str] = mapped_column(String(300))
    created_at: Mapped[datetime] = created_at()


class BreachAssessmentRevision(Base):
    """A revision of the breach assessment (``BreachAssessmentContent``), append-only. The
    sign-off binds to one revision and its SHA-256."""

    __tablename__ = "breach_assessment_revisions"
    __table_args__ = (UniqueConstraint("ticket_id", "revision"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"))
    revision: Mapped[int] = mapped_column(Integer)
    content: Mapped[JsonObject] = mapped_column(JSONB)
    sha256: Mapped[str] = mapped_column(String(64))
    assessed_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    assessed_at: Mapped[datetime] = mapped_column()
    created_at: Mapped[datetime] = created_at()


class BreachDraftRow(Base):
    """A stored authority notification draft (CID removed), append-only. Its four-eyes is
    ``approvals`` of subject ``breach_draft``."""

    __tablename__ = "breach_drafts"
    __table_args__ = (Index("ix_breach_drafts_ticket_id", "ticket_id"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"))
    regime_id: Mapped[str] = mapped_column(String(64))
    rule_id: Mapped[str] = mapped_column(String(64))
    text_md: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
    cid_removed: Mapped[bool] = mapped_column(Boolean)
    assessment_revision: Mapped[int] = mapped_column(Integer)
    author_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = created_at()


class BreachDiscoveryRequestRow(Base):
    """A requested correction of a breach's ``discovered_at`` (AN-060, migration 0064),
    append-only: the awareness it saw, the earlier time it asks for, the reason, its SHA-256
    and who asked. Its four-eyes is ``approvals`` of subject ``breach_discovery``; an
    approval writes the :class:`TicketDiscoveredCorrection` in the same transaction."""

    __tablename__ = "breach_discovery_requests"
    __table_args__ = (
        Index("ix_breach_discovery_requests_ticket_id", "ticket_id"),
        CheckConstraint(
            "char_length(reason) BETWEEN 20 AND 500 AND reason = btrim(reason) "
            "AND reason !~ '[\\x01-\\x1f\\x7f-\\x9f]'",
            name="reason_plain",
        ),
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="sha256_hex"),
        CheckConstraint("discovered_at < previous_at", name="earlier_only"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"))
    previous_at: Mapped[datetime] = mapped_column()
    discovered_at: Mapped[datetime] = mapped_column()
    reason: Mapped[str] = mapped_column(String(500))
    sha256: Mapped[str] = mapped_column(String(64))
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = created_at()


class BreachDelayReasonRow(Base):
    """The reasons for the delay of a submission sent on time that is late now (AN-081,
    migration 0067), given afterwards by the controller's DPO team: append-only (a trigger
    refuses every update and delete) in the order of ``seq``, the submission it explains
    (never changed), the due
    time it explains, the correction of awareness in force when it was given (``NULL``
    when none was: a ``compliance`` version with a shorter rule made it late), the reason,
    its SHA-256 and who gave it. Row level security follows the ticket; added only for a
    ``data_breach`` and a submission of that same ticket."""

    __tablename__ = "breach_delay_reasons"
    __table_args__ = (
        Index("ix_breach_delay_reasons_ticket_id", "ticket_id"),
        CheckConstraint(
            "char_length(reason) BETWEEN 20 AND 2000 AND reason = btrim(reason) "
            "AND reason !~ '[\\x01-\\x08\\x0b-\\x1f\\x7f-\\x9f]'",
            name="reason_plain",
        ),
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="sha256_hex"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    seq: Mapped[int] = mapped_column(BigInteger, Identity(always=True), unique=True)
    """The append order (``GENERATED ALWAYS AS IDENTITY``): the newest reason is the one with
    the highest ``seq``, also within one transaction; ``created_at`` is for display."""
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"))
    submission_id: Mapped[UUID] = mapped_column(ForeignKey("report_submissions.id"))
    correction_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("ticket_discovered_corrections.id"), default=None
    )
    due_at: Mapped[datetime] = mapped_column()
    reason: Mapped[str] = mapped_column(String(2000))
    sha256: Mapped[str] = mapped_column(String(64))
    given_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = created_at()


class BreachNoticeRow(Base):
    """A data-subject notice. Its four-eyes is ``approvals`` of subject ``breach_notice``;
    its sending is recorded once (a trigger refuses every other change), never with the
    recipients."""

    __tablename__ = "breach_notices"
    __table_args__ = (Index("ix_breach_notices_ticket_id", "ticket_id"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=NEW_UUID)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"))
    template_id: Mapped[str] = mapped_column(String(64))
    sections: Mapped[list[JsonObject]] = mapped_column(JSONB)
    sha256: Mapped[str] = mapped_column(String(64))
    assessment_revision: Mapped[int] = mapped_column(Integer)
    author_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = created_at()
    sent_channel: Mapped[str | None] = mapped_column(String(32))
    sent_recipient_count: Mapped[int | None] = mapped_column(Integer)
    sent_at: Mapped[datetime | None] = mapped_column()
    sent_mailing_reference: Mapped[str | None] = mapped_column(String(200))
    sent_confirmed_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    sent_recorded_at: Mapped[datetime | None] = mapped_column()
