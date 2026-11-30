"""AN-020: insider risk cases and legal holds (ADR 0029 IR1, IR3 to IR5, IR7).

Value sets
    ``ck_tickets_ticket_type`` gains ``insider_case`` (``SEC-ITP``) and
    ``ticket_closed_state()`` its closed state ``closed`` (the workflow ``insider_case``).
    ``ck_approvals_approval_subject_type`` gains ``insider_reveal``, ``insider_collection``,
    ``insider_extension`` and ``legal_hold_release``. ``ck_users_roles_known`` and
    ``ck_role_activations_role_known`` gain ``hr_case_officer`` and ``legal_counsel``.
    ``ck_<table>_config_domain`` of ``config_versions``, ``config_activations`` and
    ``config_loads`` gains ``insider`` (ADR 0029 IR8): the contract value
    ``ConfigDomainId.INSIDER`` lands with its registry entry (AN-021), since a domain value
    without its spec stops every process at start; until then no code writes ``insider``.

The subject link (IR4: GDPR Art. 4(5)'s "additional information ... kept separately")
    ``insider_case_subjects``: one row per case with its pseudonym (``psn-<16 hex>``,
    ``Subject <letter>``, random per case), the subject's user entity and the keyed hash
    of the subject that finds earlier cases (HMAC computed by the server, its key from the
    secrets provider, never here). Forced row level security, **no** grant to ``app_rw``
    or ``readonly``: nobody reads or writes it directly. The only way in is through five
    ``SECURITY DEFINER`` functions, each running with ``vibesoar.insider_subjects = 'on'``
    (the owner's policy) and executable by ``app_rw`` only:

    - ``insider_subject_assign(case, entity, key)``: the case's pseudonym, made once;
    - ``insider_subject_reveal(case)``: the identity, only for the session's person
      (``vibesoar_session_actor()``) as the requester or a named reader of an approved,
      unexpired reveal of that case with two approvals by distinct people, neither the
      requester nor a named reader, and no rejection; nothing otherwise;
    - ``insider_subject_match(case, entities)``: for the server's own checks (IRG4, the
      earlier-case count): whether the subject is among ``entities``, and the ids of the
      other cases with the same keyed hash; never who;
    - ``insider_subject_pseudonym(case)``: the pseudonym only;
    - ``insider_subject_forget(case)``: the retention sweep (IR6) deletes the link, never
      while a legal hold holds the case.

    The application login can still call ``insider_subject_match`` with candidate entities;
    the server is that login, so this is the residual the threat model records (AN-090).

Reveals (IR5)
    ``insider_reveals``: a request, its readers (at most 4 besides the requester, never the
    requester), its duration (1 to 30 days) and its status. ``requested`` becomes
    ``approved`` (with ``approved_at`` and ``expires_at`` at most the duration later) or
    ``rejected``, and ``approved`` becomes ``expired``; nothing else ever changes (a
    trigger), and nothing is deleted. Row level security: visible when its case is; the
    owner reads it only inside the functions above.

Legal holds (IR7)
    ``legal_holds`` (``LH-<n>`` from ``legal_hold_number_seq``, Legal's reference, the
    reason, the orderer; ``active``, ``release_requested``, ``released`` and only forward,
    ``release_requested`` back to ``active`` after a rejection), ``legal_hold_objects`` (what
    it holds: tickets, attachments, signals, Bronze rows, enrichment snapshots, action-run
    results), ``legal_hold_tasks`` (external holds by product, confirmed once) and
    ``legal_hold_releases`` (a request and the one decision of the second person, never
    its requester, the trigger also refuses the orderer). Append-only: no delete, for the
    owner too. ``legal_hold_active(kind, id)`` tells every delete path whether an object is
    held (the checks themselves are AN-024's; ``bronze_purge`` is unchanged here).
    No row level security: holds carry no business data beyond Legal's reference and
    reason; who reads them is the API's rule (``legal_hold.read``, the held tickets'
    readers as a banner).

Nothing is written. The downgrade restores the checks and function of 0048 (0049 changed
neither) and drops the new
tables and functions; it fails while an ``insider_case`` ticket, a case role, an insider
or hold approval or a row of the ``insider`` domain exists.

Value sets are frozen as at this revision: a migration never imports live enums.

The downgrade drops the tables, which take their policies, triggers, indexes and grants with
them.

Revision ID: 0050
Revises: 0049 (AN-032's ``taxii-cti`` migration, merged first).
"""

from collections.abc import Mapping, Sequence
from datetime import datetime

import sqlalchemy as sa
from alembic import op

revision: str = "0050"
down_revision: str | None = "0049"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TICKET_TYPES_0048 = (
    "incident", "threat_hunt", "problem", "firewall_change", "firewall_request",
    "access_request", "joiner", "mover", "leaver", "access_review", "rule_recertification",
    "vulnerability", "service_request", "security_report", "threat_advisory", "finding",
    "security_exception", "data_breach",
)  # fmt: skip  # the value set as written at this revision
TICKET_TYPES = (*TICKET_TYPES_0048, "insider_case")
SUBJECT_TYPES_0048 = (
    "ticket", "action_run", "access_session", "config_version", "connector_version",
    "layer_backend", "suppression", "breach_assessment", "breach_draft", "breach_notice",
)  # fmt: skip  # the value set as written at this revision
SUBJECT_TYPES = (
    *SUBJECT_TYPES_0048,
    "insider_reveal",
    "insider_collection",
    "insider_extension",
    "legal_hold_release",
)
ROLES_0016 = (
    "analyst_l1", "analyst_l2", "incident_responder", "approver", "auditor",
    "platform_admin", "employee", "soc_lead",
)  # fmt: skip  # the value set as written at this revision
ROLES = (*ROLES_0016, "hr_case_officer", "legal_counsel")
CONFIG_TABLES = ("config_versions", "config_activations", "config_loads")
DOMAINS_0048 = ("rbac", "sla", "compliance", "connectors", "detection", "response", "privacy")
DOMAINS = (*DOMAINS_0048, "insider")

CLOSED_STATES_0048: Mapping[str, tuple[str, ...]] = {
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
    "data_breach": ("closed",),
}
"""``ticket_closed_state()`` as 0048 left it."""
CLOSED_STATES = {**CLOSED_STATES_0048, "insider_case": ("closed",)}

OWNER = "vibesoar_owner"
OWNER_SETTING = "vibesoar.insider_subjects"
OWNER_ON = f"coalesce(current_setting('{OWNER_SETTING}', true), '') = 'on'"
SUBJECTS = "insider_case_subjects"
REVEALS = "insider_reveals"
HOLD_TABLES = ("legal_holds", "legal_hold_objects", "legal_hold_tasks", "legal_hold_releases")
PLAIN = "!~ '[\\x01-\\x1f\\x7f-\\x9f]'"
"""No control character (plain text on one line, as the contracts' ``PlainLine``)."""
REASON = "char_length({c}) BETWEEN 20 AND 2000 AND {c} = btrim({c}) AND {c} " + PLAIN
OBJECT_KINDS = (
    "ticket",
    "attachment",
    "signal",
    "bronze_row",
    "enrichment_snapshot",
    "action_run_result",
)
HOLD_STATUSES = ("active", "release_requested", "released")
REVEAL_STATUSES = ("requested", "approved", "rejected", "expired")
REVEAL_VISIBLE = "EXISTS (SELECT 1 FROM tickets t WHERE t.id = insider_reveals.case_id)"

DEFINER = "LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp"
"""Every function of the subject link: the owner's rights; each switches the owner's policy
on (``vibesoar.insider_subjects``) for its own statements only and off again before it
returns (a function ``SET`` clause would need the right to set a custom parameter)."""
ON = f"PERFORM set_config('{OWNER_SETTING}', 'on', true);"
OFF = f"PERFORM set_config('{OWNER_SETTING}', '', true);"

FUNCTIONS = {
    "insider_subject_assign(text, text, text)": f"""
CREATE FUNCTION insider_subject_assign(p_case_id text, p_entity_id text, p_subject_key text)
RETURNS TABLE (pseudonym_id text, pseudonym_label text)
{DEFINER} AS $$
BEGIN
    {ON}
    INSERT INTO {SUBJECTS}
        (case_id, pseudonym_id, pseudonym_label, subject_entity_id, subject_key, created_at)
    VALUES (
        p_case_id,
        'psn-' || substr(md5(gen_random_uuid()::text || clock_timestamp()::text), 1, 16),
        'Subject ' || chr(65 + floor(random() * 26)::int),
        p_entity_id,
        p_subject_key,
        clock_timestamp()
    );
    RETURN QUERY
        SELECT s.pseudonym_id::text, s.pseudonym_label::text FROM {SUBJECTS} s
        WHERE s.case_id = p_case_id;
    {OFF}
END
$$
""",  # noqa: S608 SQL from this revision's constants, never input
    "insider_subject_pseudonym(text)": f"""
CREATE FUNCTION insider_subject_pseudonym(p_case_id text)
RETURNS TABLE (pseudonym_id text, pseudonym_label text)
{DEFINER} AS $$
BEGIN
    {ON}
    RETURN QUERY
        SELECT s.pseudonym_id::text, s.pseudonym_label::text FROM {SUBJECTS} s
        WHERE s.case_id = p_case_id;
    {OFF}
END
$$
""",  # noqa: S608 SQL from this revision's constants, never input
    "insider_subject_reveal(text)": f"""
CREATE FUNCTION insider_subject_reveal(p_case_id text)
RETURNS TABLE (subject_entity_id text, pseudonym_id text, reveal_id uuid, expires_at timestamptz)
{DEFINER} AS $$
DECLARE
    v_actor text := vibesoar_session_actor();
BEGIN
    IF v_actor IS NULL THEN
        RETURN;
    END IF;
    {ON}
    RETURN QUERY
        SELECT s.subject_entity_id::text, s.pseudonym_id::text, r.id, r.expires_at
        FROM {SUBJECTS} s
        JOIN {REVEALS} r ON r.case_id = s.case_id
        WHERE s.case_id = p_case_id
          AND r.status = 'approved'
          AND r.approved_at <= now() AND now() < r.expires_at
          AND (v_actor = r.requested_by OR v_actor = ANY (r.readers))
          AND NOT EXISTS (
              SELECT 1 FROM approvals a
              WHERE a.subject_type = 'insider_reveal' AND a.subject_id = r.id::text
                AND a.decision = 'reject'
          )
          AND (
              SELECT count(DISTINCT a.approver_id) FROM approvals a
              WHERE a.subject_type = 'insider_reveal' AND a.subject_id = r.id::text
                AND a.decision = 'approve'
                AND a.approver_id <> r.requested_by
                AND NOT (a.approver_id = ANY (r.readers))
          ) >= 2
          AND NOT EXISTS (
              SELECT 1 FROM approvals a
              WHERE a.subject_type = 'insider_reveal' AND a.subject_id = r.id::text
                AND a.decision = 'approve'
                AND (a.approver_id = r.requested_by OR a.approver_id = ANY (r.readers))
          )
        ORDER BY r.expires_at DESC
        LIMIT 1;
    {OFF}
END
$$
""",  # noqa: S608 SQL from this revision's constants, never input
    "insider_subject_match(text, text[])": f"""
CREATE FUNCTION insider_subject_match(p_case_id text, p_entity_ids text[])
RETURNS TABLE (in_entities boolean, earlier_cases text[])
{DEFINER} AS $$
BEGIN
    {ON}
    RETURN QUERY
        SELECT s.subject_entity_id = ANY (coalesce(p_entity_ids, '{{}}'::text[])),
               coalesce(
                   (SELECT array_agg(o.case_id::text ORDER BY o.created_at, o.case_id)
                    FROM {SUBJECTS} o
                    WHERE o.subject_key = s.subject_key AND o.case_id <> s.case_id
                      AND (o.created_at, o.case_id) < (s.created_at, s.case_id)),
                   '{{}}'::text[])
        FROM {SUBJECTS} s
        WHERE s.case_id = p_case_id;
    {OFF}
END
$$
""",  # noqa: S608 SQL from this revision's constants, never input
    "insider_subject_forget(text)": f"""
CREATE FUNCTION insider_subject_forget(p_case_id text)
RETURNS boolean
{DEFINER} AS $$
DECLARE
    v_found boolean;
BEGIN
    IF legal_hold_active('ticket', p_case_id) THEN
        RAISE EXCEPTION 'legal_hold' USING ERRCODE = 'insufficient_privilege';
    END IF;
    {ON}
    DELETE FROM {SUBJECTS} WHERE case_id = p_case_id;
    v_found := FOUND;
    {OFF}
    RETURN v_found;
END
$$
""",  # noqa: S608 SQL from this revision's constants, never input
}

HOLD_ACTIVE = """
CREATE FUNCTION legal_hold_active(p_kind text, p_object_id text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM legal_hold_objects o JOIN legal_holds h ON h.id = o.hold_id
        WHERE o.object_kind = p_kind AND o.object_id = p_object_id AND h.status <> 'released'
    )
$$
"""

REVEAL_GUARD = f"""
CREATE FUNCTION {REVEALS}_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'reveals are never deleted' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.id, NEW.case_id, NEW.requested_by, NEW.requested_at, NEW.reason, NEW.readers,
        NEW.duration_days)
       IS DISTINCT FROM
       (OLD.id, OLD.case_id, OLD.requested_by, OLD.requested_at, OLD.reason, OLD.readers,
        OLD.duration_days)
       OR NOT (
           (OLD.status = 'requested' AND NEW.status IN ('approved', 'rejected'))
           OR (OLD.status = 'approved' AND NEW.status = 'expired'
               AND NEW.approved_at = OLD.approved_at)
       )
       OR (OLD.status = 'approved' AND NEW.expires_at > OLD.expires_at)
    THEN
        RAISE EXCEPTION 'a reveal only moves from requested to approved or rejected, then expires'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$
"""

HOLD_GUARD = """
CREATE FUNCTION legal_holds_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'legal holds are never deleted' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.id, NEW.legal_reference, NEW.reason, NEW.ordered_by, NEW.ordered_at)
       IS DISTINCT FROM (OLD.id, OLD.legal_reference, OLD.reason, OLD.ordered_by, OLD.ordered_at)
       OR NOT (
           NEW.status = OLD.status AND NEW.released_at IS NOT DISTINCT FROM OLD.released_at
           OR (OLD.status = 'active' AND NEW.status = 'release_requested')
           OR (OLD.status = 'release_requested' AND NEW.status IN ('active', 'released'))
       )
    THEN
        RAISE EXCEPTION 'a hold changes only its status, forward, and is released once'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$
"""

APPEND_ONLY = """
CREATE FUNCTION legal_hold_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'legal hold records are append-only' USING ERRCODE = 'insufficient_privilege';
END
$$
"""

TASK_GUARD = """
CREATE FUNCTION legal_hold_tasks_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' OR OLD.confirmed_at IS NOT NULL
       OR (NEW.id, NEW.hold_id, NEW.product, NEW.object_ref, NEW.created_by, NEW.created_at)
          IS DISTINCT FROM
          (OLD.id, OLD.hold_id, OLD.product, OLD.object_ref, OLD.created_by, OLD.created_at)
    THEN
        RAISE EXCEPTION 'a hold task is confirmed once and never changes again'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$
"""

RELEASE_GUARD = """
CREATE FUNCTION legal_hold_releases_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' OR OLD.decision IS NOT NULL
       OR (NEW.id, NEW.hold_id, NEW.requested_by, NEW.requested_at, NEW.reason)
          IS DISTINCT FROM
          (OLD.id, OLD.hold_id, OLD.requested_by, OLD.requested_at, OLD.reason)
    THEN
        RAISE EXCEPTION 'a release is decided once and never changes again'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.decided_by = (SELECT h.ordered_by FROM legal_holds h WHERE h.id = NEW.hold_id) THEN
        RAISE EXCEPTION 'the orderer of a hold never decides its release'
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


def _checks(
    ticket_types: Sequence[str],
    subjects: Sequence[str],
    roles: Sequence[str],
    domains: Sequence[str],
) -> None:
    _check("tickets", "ck_tickets_ticket_type", f"type IN ({_in(ticket_types)})")
    _check("approvals", "ck_approvals_approval_subject_type", f"subject_type IN ({_in(subjects)})")
    _check("users", "ck_users_roles_known", f"roles <@ ARRAY[{_in(roles)}]::varchar[]")
    _check("role_activations", "ck_role_activations_role_known", f"role IN ({_in(roles)})")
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


def _now() -> sa.Column[datetime]:
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def _subjects() -> None:
    op.create_table(
        SUBJECTS,
        sa.Column("case_id", sa.String(length=32), nullable=False),
        sa.Column("pseudonym_id", sa.String(length=20), nullable=False),
        sa.Column("pseudonym_label", sa.String(length=16), nullable=False),
        sa.Column("subject_entity_id", sa.String(length=255), nullable=False),
        sa.Column("subject_key", sa.String(length=64), nullable=False),
        _now(),
        sa.CheckConstraint("case_id ~ '^SEC-ITP-[0-9]{4,9}$'", name=op.f(f"ck_{SUBJECTS}_a_case")),
        sa.CheckConstraint(
            "pseudonym_id ~ '^psn-[0-9a-f]{16}$'", name=op.f(f"ck_{SUBJECTS}_pseudonym_format")
        ),
        sa.CheckConstraint(
            "pseudonym_label ~ '^Subject [A-Z]{1,2}$'", name=op.f(f"ck_{SUBJECTS}_label_format")
        ),
        sa.CheckConstraint(
            "subject_entity_id ~ '^user:[^\\s/]{1,250}$'", name=op.f(f"ck_{SUBJECTS}_a_user")
        ),
        sa.CheckConstraint("subject_key ~ '^[0-9a-f]{64}$'", name=op.f(f"ck_{SUBJECTS}_key_hex")),
        sa.ForeignKeyConstraint(
            ["case_id"], ["tickets.id"], name=op.f(f"fk_{SUBJECTS}_case_id_tickets")
        ),
        sa.PrimaryKeyConstraint("case_id", name=op.f(f"pk_{SUBJECTS}")),
        sa.UniqueConstraint("pseudonym_id", name=op.f(f"uq_{SUBJECTS}_pseudonym_id")),
    )
    op.create_index(f"ix_{SUBJECTS}_subject_key", SUBJECTS, ["subject_key"])
    op.execute(
        f"CREATE POLICY {SUBJECTS}_owner ON {SUBJECTS} FOR ALL TO {OWNER} "
        f"USING ({OWNER_ON}) WITH CHECK ({OWNER_ON})"
    )
    op.execute(f"ALTER TABLE {SUBJECTS} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SUBJECTS} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {SUBJECTS} FROM PUBLIC, app_rw, readonly")


def _reveals() -> None:
    op.create_table(
        REVEALS,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("case_id", sa.String(length=32), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("reason", sa.String(length=2000), nullable=False),
        sa.Column(
            "readers",
            sa.ARRAY(sa.String(length=64)),
            server_default=sa.text("'{}'::varchar[]"),
            nullable=False,
        ),
        sa.Column("duration_days", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="requested", nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(REASON.format(c="reason"), name=op.f(f"ck_{REVEALS}_reason_plain")),
        sa.CheckConstraint(
            "cardinality(readers) <= 4 AND NOT (requested_by = ANY (readers))",
            name=op.f(f"ck_{REVEALS}_readers"),
        ),
        sa.CheckConstraint("duration_days BETWEEN 1 AND 30", name=op.f(f"ck_{REVEALS}_duration")),
        sa.CheckConstraint(
            f"status IN ({_in(REVEAL_STATUSES)})", name=op.f(f"ck_{REVEALS}_status")
        ),
        sa.CheckConstraint(
            "(approved_at IS NULL) = (status IN ('requested', 'rejected')) "
            "AND (approved_at IS NULL) = (expires_at IS NULL) "
            "AND (expires_at IS NULL OR (expires_at > approved_at "
            "AND expires_at <= approved_at + make_interval(days => duration_days)))",
            name=op.f(f"ck_{REVEALS}_granted"),
        ),
        sa.ForeignKeyConstraint(
            ["case_id"], ["tickets.id"], name=op.f(f"fk_{REVEALS}_case_id_tickets")
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"], ["users.id"], name=op.f(f"fk_{REVEALS}_requested_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{REVEALS}")),
    )
    op.create_index(f"ix_{REVEALS}_case_id", REVEALS, ["case_id"])
    op.execute(REVEAL_GUARD)
    op.execute(
        f"CREATE TRIGGER {REVEALS}_guard BEFORE UPDATE OR DELETE ON {REVEALS} "
        f"FOR EACH ROW EXECUTE FUNCTION {REVEALS}_guard()"
    )
    op.execute(
        f"CREATE POLICY {REVEALS}_by_case ON {REVEALS} FOR ALL TO app_rw "
        f"USING ({REVEAL_VISIBLE}) WITH CHECK ({REVEAL_VISIBLE})"
    )
    op.execute(
        f"CREATE POLICY {REVEALS}_owner ON {REVEALS} FOR SELECT TO {OWNER} USING ({OWNER_ON})"
    )
    op.execute(f"ALTER TABLE {REVEALS} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {REVEALS} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {REVEALS} FROM PUBLIC, app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {REVEALS} TO app_rw")


def _holds() -> None:
    op.execute("CREATE SEQUENCE legal_hold_number_seq START 1")
    op.create_table(
        "legal_holds",
        sa.Column(
            "id",
            sa.String(length=16),
            server_default=sa.text("'LH-' || nextval('legal_hold_number_seq')"),
            nullable=False,
        ),
        sa.Column("legal_reference", sa.String(length=200), nullable=False),
        sa.Column("reason", sa.String(length=2000), nullable=False),
        sa.Column("status", sa.String(length=20), server_default="active", nullable=False),
        sa.Column("ordered_by", sa.String(length=64), nullable=False),
        sa.Column(
            "ordered_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("id ~ '^LH-[1-9][0-9]{0,8}$'", name=op.f("ck_legal_holds_id_format")),
        sa.CheckConstraint(
            f"char_length(legal_reference) BETWEEN 1 AND 200 AND legal_reference {PLAIN}",
            name=op.f("ck_legal_holds_reference_plain"),
        ),
        sa.CheckConstraint(REASON.format(c="reason"), name=op.f("ck_legal_holds_reason_plain")),
        sa.CheckConstraint(f"status IN ({_in(HOLD_STATUSES)})", name=op.f("ck_legal_holds_status")),
        sa.CheckConstraint(
            "(status = 'released') = (released_at IS NOT NULL)",
            name=op.f("ck_legal_holds_released"),
        ),
        sa.ForeignKeyConstraint(
            ["ordered_by"], ["users.id"], name=op.f("fk_legal_holds_ordered_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_legal_holds")),
    )
    op.create_table(
        "legal_hold_objects",
        sa.Column("hold_id", sa.String(length=16), nullable=False),
        sa.Column("object_kind", sa.String(length=32), nullable=False),
        sa.Column("object_id", sa.String(length=128), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column(
            "added_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.CheckConstraint(
            f"object_kind IN ({_in(OBJECT_KINDS)})", name=op.f("ck_legal_hold_objects_kind")
        ),
        sa.CheckConstraint(
            "object_kind <> 'ticket' OR object_id = ticket_id",
            name=op.f("ck_legal_hold_objects_ticket_itself"),
        ),
        sa.ForeignKeyConstraint(
            ["hold_id"], ["legal_holds.id"], name=op.f("fk_legal_hold_objects_hold_id_legal_holds")
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f("fk_legal_hold_objects_ticket_id_tickets")
        ),
        sa.PrimaryKeyConstraint(
            "hold_id", "object_kind", "object_id", name=op.f("pk_legal_hold_objects")
        ),
    )
    op.create_index(
        "ix_legal_hold_objects_object", "legal_hold_objects", ["object_kind", "object_id"]
    )
    op.create_index("ix_legal_hold_objects_ticket_id", "legal_hold_objects", ["ticket_id"])
    op.create_table(
        "legal_hold_tasks",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("hold_id", sa.String(length=16), nullable=False),
        sa.Column("product", sa.String(length=64), nullable=False),
        sa.Column("object_ref", sa.String(length=200), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        _now(),
        sa.Column("confirmed_by", sa.String(length=64), nullable=True),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("product_reference", sa.String(length=200), nullable=True),
        sa.CheckConstraint(
            "product ~ '^[a-z][a-z0-9_-]{1,63}$'", name=op.f("ck_legal_hold_tasks_product_slug")
        ),
        sa.CheckConstraint(
            f"object_ref {PLAIN} AND coalesce(product_reference, '') {PLAIN}",
            name=op.f("ck_legal_hold_tasks_plain"),
        ),
        sa.CheckConstraint(
            "(confirmed_by IS NULL) = (confirmed_at IS NULL) "
            "AND (confirmed_by IS NULL) = (product_reference IS NULL)",
            name=op.f("ck_legal_hold_tasks_confirmed_together"),
        ),
        sa.ForeignKeyConstraint(
            ["hold_id"], ["legal_holds.id"], name=op.f("fk_legal_hold_tasks_hold_id_legal_holds")
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name=op.f("fk_legal_hold_tasks_created_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["confirmed_by"], ["users.id"], name=op.f("fk_legal_hold_tasks_confirmed_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_legal_hold_tasks")),
    )
    op.create_index("ix_legal_hold_tasks_hold_id", "legal_hold_tasks", ["hold_id"])
    op.create_table(
        "legal_hold_releases",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("hold_id", sa.String(length=16), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("reason", sa.String(length=2000), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=True),
        sa.Column("decided_by", sa.String(length=64), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            REASON.format(c="reason"), name=op.f("ck_legal_hold_releases_reason_plain")
        ),
        sa.CheckConstraint(
            "decision IS NULL OR decision IN ('approve', 'reject')",
            name=op.f("ck_legal_hold_releases_decision"),
        ),
        sa.CheckConstraint(
            "(decision IS NULL) = (decided_by IS NULL) "
            "AND (decision IS NULL) = (decided_at IS NULL)",
            name=op.f("ck_legal_hold_releases_decided_together"),
        ),
        sa.CheckConstraint(
            "decided_by IS NULL OR decided_by <> requested_by",
            name=op.f("ck_legal_hold_releases_four_eyes"),
        ),
        sa.ForeignKeyConstraint(
            ["hold_id"],
            ["legal_holds.id"],
            name=op.f("fk_legal_hold_releases_hold_id_legal_holds"),
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"], ["users.id"], name=op.f("fk_legal_hold_releases_requested_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["decided_by"], ["users.id"], name=op.f("fk_legal_hold_releases_decided_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_legal_hold_releases")),
    )
    op.create_index("ix_legal_hold_releases_hold_id", "legal_hold_releases", ["hold_id"])
    for guard in (HOLD_GUARD, APPEND_ONLY, TASK_GUARD, RELEASE_GUARD):
        op.execute(guard)
    triggers = (
        ("legal_holds", "legal_holds_guard"),
        ("legal_hold_objects", "legal_hold_append_only"),
        ("legal_hold_tasks", "legal_hold_tasks_guard"),
        ("legal_hold_releases", "legal_hold_releases_guard"),
    )
    for table, function in triggers:
        op.execute(
            f"CREATE TRIGGER {table}_guard BEFORE UPDATE OR DELETE ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION {function}()"
        )
    grants = {
        "legal_holds": "SELECT, INSERT, UPDATE",
        "legal_hold_objects": "SELECT, INSERT",
        "legal_hold_tasks": "SELECT, INSERT, UPDATE",
        "legal_hold_releases": "SELECT, INSERT, UPDATE",
    }
    for table, privileges in grants.items():
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC, app_rw, readonly")
        op.execute(f"GRANT {privileges} ON {table} TO app_rw")
        op.execute(f"GRANT SELECT ON {table} TO readonly")
    op.execute("REVOKE ALL ON SEQUENCE legal_hold_number_seq FROM PUBLIC")
    op.execute("GRANT USAGE ON SEQUENCE legal_hold_number_seq TO app_rw")
    op.execute(HOLD_ACTIVE)
    op.execute("REVOKE ALL ON FUNCTION legal_hold_active(text, text) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION legal_hold_active(text, text) TO app_rw")


def upgrade() -> None:
    _checks(TICKET_TYPES, SUBJECT_TYPES, ROLES, DOMAINS)
    _closed_state(CLOSED_STATES)
    _holds()
    _subjects()
    _reveals()
    for signature, body in FUNCTIONS.items():
        op.execute(body)
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO app_rw")


def downgrade() -> None:
    for signature in FUNCTIONS:
        op.execute(f"DROP FUNCTION IF EXISTS {signature}")
    op.drop_table(REVEALS)
    op.execute(f"DROP FUNCTION IF EXISTS {REVEALS}_guard()")
    op.drop_table(SUBJECTS)
    op.execute("DROP FUNCTION IF EXISTS legal_hold_active(text, text)")
    for table in reversed(HOLD_TABLES):
        op.drop_table(table)
    for function in (
        "legal_holds_guard",
        "legal_hold_append_only",
        "legal_hold_tasks_guard",
        "legal_hold_releases_guard",
    ):
        op.execute(f"DROP FUNCTION IF EXISTS {function}()")
    op.execute("DROP SEQUENCE IF EXISTS legal_hold_number_seq")
    _closed_state(CLOSED_STATES_0048)
    _checks(TICKET_TYPES_0048, SUBJECT_TYPES_0048, ROLES_0016, DOMAINS_0048)
