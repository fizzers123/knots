"""FT-093: an adopted version 1 starts in PROD, and returns to PROD like any activated one.

``vs-config adopt`` (FT-040 for ``sla``, FT-093 for ``compliance``) makes version 1 of a
held domain from a reviewed commit, activated as the baseline is (KNOTS, no four-eyes:
it decides exactly what the installation's sources of before decide). Migration 0019's
triggers let only ``origin = 'baseline'`` start ``in_prod``, so the adoption's row was
refused, and a retired version returned to PROD only after a promotion or as the
baseline, so a rollback or break-glass to an adopted version 1 was refused too. This
revision replaces both functions:

- ``config_versions_insert``: also an adoption, ``origin = 'commit'``, ``in_prod``,
  version 1, author ``knots``, never deployed or promoted (the activation's audit record,
  ``config.baseline_activated`` with ``adoptedFrom``, names the operator and the reason;
  the loaders verify the version against it, and ``app_rw`` cannot write the audit trail);
- ``config_versions_guard``: a retired version returns to PROD when it was promoted, is
  the baseline, **or is an adopted version 1 that was activated** (origin ``commit``,
  version 1, author ``knots``, and a ``config_activations`` row names it). An activation
  row alone never lets a version back: ``app_rw`` writes that table;
- the checks ``deployed_with_justification`` and ``prod_names_promoter`` exempt an adopted
  version as they exempt the baseline: nobody deployed or promoted it.

The downgrade restores 0019's functions.

Revision ID: 0045
Revises: 0044 (FT-030's suppression approvals).
"""

from collections.abc import Mapping, Sequence

from alembic import op

revision: str = "0045"
down_revision: str | None = "0044"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


TRANSITIONS: Mapping[str, tuple[str, ...]] = {
    "draft": ("validated", "invalid"),
    "invalid": (),
    "validated": ("in_test", "invalid", "retired"),
    "in_test": ("in_prod", "validated", "invalid", "retired"),
    "in_prod": ("degraded", "retired"),
    "degraded": ("retired",),
    "retired": ("in_prod",),
}
"""``CONFIG_STATUS_TRANSITIONS``, unchanged since 0019."""


def _transitions() -> str:
    return ", ".join(f"('{a}', '{b}')" for a, targets in TRANSITIONS.items() for b in targets)


def _guard(returns_to_prod: str) -> str:
    return f"""
CREATE OR REPLACE FUNCTION config_versions_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.domain IS DISTINCT FROM OLD.domain
       OR NEW.version IS DISTINCT FROM OLD.version OR NEW.origin IS DISTINCT FROM OLD.origin
       OR NEW.commit_sha IS DISTINCT FROM OLD.commit_sha
       OR NEW.content_sha256 IS DISTINCT FROM OLD.content_sha256
       OR NEW.author_id IS DISTINCT FROM OLD.author_id
       OR NEW.contributor_ids IS DISTINCT FROM OLD.contributor_ids
       OR NEW.committed_at IS DISTINCT FROM OLD.committed_at
       OR NEW.synced_at IS DISTINCT FROM OLD.synced_at
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'the content of a configuration version never changes'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (OLD.compiled IS NOT NULL AND NEW.compiled IS DISTINCT FROM OLD.compiled)
       OR (OLD.compiled_sha256 IS NOT NULL
           AND NEW.compiled_sha256 IS DISTINCT FROM OLD.compiled_sha256)
       OR (OLD.schema_version IS NOT NULL
           AND NEW.schema_version IS DISTINCT FROM OLD.schema_version) THEN
        RAISE EXCEPTION 'the compiled value of a configuration version is written once'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.promoted_by IS NOT NULL AND (NEW.promoted_by IS DISTINCT FROM OLD.promoted_by
       OR NEW.promoted_at IS DISTINCT FROM OLD.promoted_at
       OR NEW.restore_previous IS DISTINCT FROM OLD.restore_previous) THEN
        RAISE EXCEPTION 'a recorded promotion never changes'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF (OLD.status::text, NEW.status::text) NOT IN ({_transitions()}) THEN
            RAISE EXCEPTION 'a configuration version never goes from % to %',
                OLD.status, NEW.status USING ERRCODE = 'check_violation';
        END IF;
        IF OLD.status = 'retired' AND OLD.promoted_at IS NULL
           AND {returns_to_prod} THEN
            RAISE EXCEPTION 'only a version that was in PROD returns to PROD'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$
"""


def _insert(starts_in_prod: str) -> str:
    return f"""
CREATE OR REPLACE FUNCTION config_versions_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT (NEW.status IN ('draft', 'validated', 'invalid')
            OR {starts_in_prod}) THEN
        RAISE EXCEPTION 'a configuration version starts as a draft (or the baseline in PROD)'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.deployed_by IS NOT NULL OR NEW.promoted_by IS NOT NULL
       OR NEW.restored_by IS NOT NULL OR NEW.degraded_at IS NOT NULL
       OR NEW.restore_previous IS NOT NULL OR NEW.emergency THEN
        RAISE EXCEPTION 'a new configuration version was never deployed or promoted'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$
"""


BASELINE_IN_PROD = "(NEW.origin = 'baseline' AND NEW.status = 'in_prod')"
ADOPTED_IN_PROD = (
    "(NEW.origin = 'commit' AND NEW.status = 'in_prod' AND NEW.version = 1"
    " AND NEW.author_id = 'knots')"
)
NOT_BASELINE = "OLD.origin <> 'baseline'"
NOT_ADOPTED_AND_ACTIVATED = (
    "NOT (OLD.origin = 'commit' AND OLD.version = 1 AND OLD.author_id = 'knots'"
    " AND EXISTS (SELECT 1 FROM config_activations a WHERE a.version_id = OLD.id))"
)
"""Only an adopted version 1 that was activated returns to PROD without a promotion."""


ADOPTED = "(origin = 'commit' AND version = 1 AND author_id = 'knots')"
"""An adopted version 1 (``vs-config adopt``): a commit authored by KNOTS as version 1 is
only ever written by the adoption (a sync registers KNOTS' commits as ``upgrade``)."""
DEPLOYED = (
    "status NOT IN ('in_test', 'in_prod', 'degraded') "
    "OR (deployed_by IS NOT NULL AND justification IS NOT NULL)"
)
PROMOTER = "status NOT IN ('in_prod', 'degraded') OR promoted_by IS NOT NULL"
CHECKS = {"deployed_with_justification": DEPLOYED, "prod_names_promoter": PROMOTER}


def _checks(exempt: str) -> None:
    for name, rule in CHECKS.items():
        constraint = op.f(f"ck_config_versions_{name}")
        op.drop_constraint(constraint, "config_versions", type_="check")
        op.create_check_constraint(constraint, "config_versions", f"{exempt} OR {rule}")


def upgrade() -> None:
    op.execute(_insert(f"{BASELINE_IN_PROD}\n            OR {ADOPTED_IN_PROD}"))
    op.execute(_guard(f"{NOT_BASELINE}\n           AND {NOT_ADOPTED_AND_ACTIVATED}"))
    _checks(f"origin = 'baseline' OR {ADOPTED}")


def downgrade() -> None:
    _checks("origin = 'baseline'")
    op.execute(_insert(BASELINE_IN_PROD))
    op.execute(_guard(NOT_BASELINE))
