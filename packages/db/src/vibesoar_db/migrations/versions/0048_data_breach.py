"""AN-010: the ticket type ``data_breach``, its team topic, its approval subjects and the
audited corrections of a breach's ``discoveredAt`` (ADR 0028 PD1, PD3, PD7).

- ``ck_tickets_ticket_type`` gains ``data_breach`` (``SEC-PDB``), and
  ``ticket_closed_state()`` its closed state ``closed`` (the workflow ``breach``).
- ``ck_tickets_breach_discovered``: a ``data_breach`` ticket always carries its own
  ``discovered_at``, the moment its controller became aware (PD1). The other rules (never
  after the creation, never before the parent's) are code (``vibesoar_api.breaches``).
- ``ck_assignment_groups_topic`` gains ``data_protection`` (the DPO teams; set explicitly,
  the default per capability is unchanged).
- ``ck_approvals_approval_subject_type`` gains ``breach_assessment``, ``breach_draft`` and
  ``breach_notice``.
- ``ticket_discovered_corrections``: one row per later change of a breach's
  ``discovered_at``, with the time before and after, the reason and who corrected it.
  Append-only (a trigger refuses every update and delete, also for the owner), forced row
  level security following the ticket, ``SELECT`` and ``INSERT`` for ``app_rw`` only.
  The trigger ``tickets_breach_discovered_correction`` refuses to change the
  ``discovered_at`` of a ``data_breach`` unless the same transaction recorded exactly that
  correction: no clock anchor of a breach moves without its audited reason.

- ``ck_<table>_config_domain`` of ``config_versions``, ``config_activations`` and
  ``config_loads`` gains ``privacy`` (ADR 0028 PD6). The contract value
  ``ConfigDomainId.PRIVACY`` lands with its registry entry ``PrivacySpec`` (AN-012): a
  domain value without a spec stops every process at start. Until then no code writes
  ``privacy``, and AN-012 needs no migration of its own.

Nothing is written. The downgrade restores 0046's checks and function; it fails while a
``data_breach`` ticket, a ``data_protection`` team, a breach approval or a row of the
``privacy`` domain exists.

Value sets are frozen as at this revision: a migration never imports live enums.

The downgrade drops the table, which takes its policies, trigger, index and grants with it.

Revision ID: 0048
Revises: 0046 (0047 is reserved for the promotion run's GP-020; the orchestrator sets
``down_revision`` to the head at merge).
"""

from collections.abc import Mapping, Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0048"
down_revision: str | None = "0046"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TICKET_TYPES_0011 = (
    "incident", "threat_hunt", "problem", "firewall_change", "firewall_request",
    "access_request", "joiner", "mover", "leaver", "access_review", "rule_recertification",
    "vulnerability", "service_request", "security_report", "threat_advisory", "finding",
    "security_exception",
)  # fmt: skip  # the value set as written at this revision
TICKET_TYPES = (*TICKET_TYPES_0011, "data_breach")
TOPICS_0025 = ("detection_response", "network_firewall", "identity", "exposure")
TOPICS = (*TOPICS_0025, "data_protection")
SUBJECT_TYPES_0044 = (
    "ticket",
    "action_run",
    "access_session",
    "config_version",
    "connector_version",
    "layer_backend",
    "suppression",
)
SUBJECT_TYPES = (*SUBJECT_TYPES_0044, "breach_assessment", "breach_draft", "breach_notice")
CONFIG_TABLES = ("config_versions", "config_activations", "config_loads")
DOMAINS_0043 = ("rbac", "sla", "compliance", "connectors", "detection", "response")
DOMAINS = (*DOMAINS_0043, "privacy")
"""``ConfigDomainId`` with AN-012's ``privacy`` (the check constraints of 0043 and later)."""

CLOSED_STATES_0011: Mapping[str, tuple[str, ...]] = {
    "incident": ("resolved",),
    "threat_hunt": ("resolved", "closed"),
    "problem": ("resolved", "closed"),
    "vulnerability": ("resolved", "closed"),
    "firewall_change": ("rejected", "closed"),
    "firewall_request": ("rejected", "closed"),
    "rule_recertification": ("rejected", "closed"),
    "access_request": ("rejected", "closed"),
    "joiner": ("rejected", "closed"),
    "mover": ("rejected", "closed"),
    "leaver": ("rejected", "closed"),
    "access_review": ("rejected", "closed"),
    "service_request": ("rejected", "closed"),
    "security_report": ("converted", "closed"),
    "threat_advisory": ("not_applicable", "closed"),
    "finding": ("verified", "closed"),
    "security_exception": ("rejected", "expired", "revoked"),
}
"""``ticket_closed_state()`` as 0011 created it."""
CLOSED_STATES = {**CLOSED_STATES_0011, "data_breach": ("closed",)}
"""``WorkflowDefinition.closed_states`` per type (``test_closed_states_match_the_workflows``)."""

TABLE = "ticket_discovered_corrections"
REASON_CHECK = (
    "char_length(reason) BETWEEN 20 AND 500 AND reason = btrim(reason) "
    "AND reason !~ '[\\x01-\\x1f\\x7f-\\x9f]'"
)
TICKET = "EXISTS (SELECT 1 FROM tickets t WHERE t.id = ticket_discovered_corrections.ticket_id)"
NEW_CORRECTION = (
    "EXISTS (SELECT 1 FROM tickets t WHERE t.id = ticket_discovered_corrections.ticket_id "
    "AND t.type = 'data_breach')"
)
POLICIES = (
    (f"{TABLE}_read", "SELECT", f"USING ({TICKET})"),
    (f"{TABLE}_insert", "INSERT", f"WITH CHECK ({NEW_CORRECTION})"),
)

APPEND_ONLY = f"""
CREATE FUNCTION {TABLE}_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'corrections of discovered_at are append-only'
        USING ERRCODE = 'insufficient_privilege';
END
$$
"""

GUARD = """
CREATE FUNCTION tickets_breach_discovered_correction() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF NEW.type = 'data_breach' AND OLD.type = 'data_breach'
       AND NEW.discovered_at IS DISTINCT FROM OLD.discovered_at
       AND NOT EXISTS (
           SELECT 1 FROM ticket_discovered_corrections c
           WHERE c.ticket_id = NEW.id
             AND c.previous_at = OLD.discovered_at
             AND c.corrected_at = NEW.discovered_at
             AND c.created_at = now()
       )
    THEN
        RAISE EXCEPTION 'discovered_at of a breach changes only with its recorded correction'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$
"""


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _check(table: str, name: str, expression: str) -> None:
    op.execute(
        f"ALTER TABLE {table} DROP CONSTRAINT {name}, ADD CONSTRAINT {name} CHECK ({expression})"
    )


def _checks(ticket_types: Sequence[str], topics: Sequence[str], subjects: Sequence[str]) -> None:
    _check("tickets", "ck_tickets_ticket_type", f"type IN ({_in(ticket_types)})")
    _check("assignment_groups", "ck_assignment_groups_topic", f"topic IN ({_in(topics)})")
    _check(
        "approvals",
        "ck_approvals_approval_subject_type",
        f"subject_type IN ({_in(subjects)})",
    )


def _config_domains(domains: Sequence[str]) -> None:
    for table in CONFIG_TABLES:
        _check(table, f"ck_{table}_config_domain", f"domain IN ({_in(domains)})")


def _closed_state(states: Mapping[str, Sequence[str]]) -> None:
    cases = "\n".join(f"            WHEN '{t}' THEN state IN ({_in(s)})" for t, s in states.items())
    op.execute(
        f"""
        CREATE OR REPLACE FUNCTION ticket_closed_state(ticket_type text, state text)
        RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
            SELECT coalesce(CASE ticket_type
{cases}
            END, false)
        $$
        """
    )


def upgrade() -> None:
    _checks(TICKET_TYPES, TOPICS, SUBJECT_TYPES)
    _config_domains(DOMAINS)
    _closed_state(CLOSED_STATES)
    op.create_check_constraint(
        op.f("ck_tickets_breach_discovered"),
        "tickets",
        "type <> 'data_breach' OR discovered_at IS NOT NULL",
    )
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("previous_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("corrected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("corrected_by", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(REASON_CHECK, name=op.f(f"ck_{TABLE}_reason_plain")),
        sa.CheckConstraint("previous_at <> corrected_at", name=op.f(f"ck_{TABLE}_a_change")),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f(f"fk_{TABLE}_ticket_id_tickets")
        ),
        sa.ForeignKeyConstraint(
            ["corrected_by"], ["users.id"], name=op.f(f"fk_{TABLE}_corrected_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{TABLE}")),
    )
    op.create_index(f"ix_{TABLE}_ticket_id", TABLE, ["ticket_id"])
    op.execute(APPEND_ONLY)
    op.execute(
        f"CREATE TRIGGER {TABLE}_append_only BEFORE UPDATE OR DELETE ON {TABLE} "
        f"FOR EACH ROW EXECUTE FUNCTION {TABLE}_append_only()"
    )
    op.execute(GUARD)
    op.execute(
        "CREATE TRIGGER tickets_breach_discovered_correction BEFORE UPDATE OF discovered_at "
        "ON tickets FOR EACH ROW EXECUTE FUNCTION tickets_breach_discovered_correction()"
    )
    for name, command, clauses in POLICIES:
        op.execute(f"CREATE POLICY {name} ON {TABLE} FOR {command} TO app_rw {clauses}")
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {TABLE} FROM app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT ON {TABLE} TO app_rw")


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS tickets_breach_discovered_correction ON tickets")
    op.execute("DROP FUNCTION IF EXISTS tickets_breach_discovered_correction()")
    op.drop_table(TABLE)
    op.execute(f"DROP FUNCTION IF EXISTS {TABLE}_append_only()")
    op.drop_constraint(op.f("ck_tickets_breach_discovered"), "tickets", type_="check")
    _closed_state(CLOSED_STATES_0011)
    _config_domains(DOMAINS_0043)
    _checks(TICKET_TYPES_0011, TOPICS_0025, SUBJECT_TYPES_0044)
