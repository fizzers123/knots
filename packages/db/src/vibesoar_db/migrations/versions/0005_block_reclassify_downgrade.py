"""Block lowering a ticket's classification without an approved reclassification.

Security review of VS-011 (finding M4): an analyst could change ``cid`` to ``internal``
and so defeat RLS and masking. The API sets ``vibesoar.reclassify_approved = 'on'`` in
the transaction only after policy (data owner plus four-eyes) allowed the downgrade.

Revision ID: 0005
Revises: 0004
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE FUNCTION tickets_reject_unapproved_downgrade() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF classification_rank(NEW.classification) < classification_rank(OLD.classification)
               AND coalesce(current_setting('vibesoar.reclassify_approved', true), '') <> 'on'
            THEN
                RAISE EXCEPTION 'lowering classification needs an approved reclassification'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            RETURN NEW;
        END
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER tickets_classification_downgrade BEFORE UPDATE OF classification "
        "ON tickets FOR EACH ROW EXECUTE FUNCTION tickets_reject_unapproved_downgrade()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS tickets_classification_downgrade ON tickets")
    op.execute("DROP FUNCTION IF EXISTS tickets_reject_unapproved_downgrade()")
