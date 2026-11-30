-- Optional: views for the bank's own hunting (ADR 0019 section 6.1, "People"), LY-033.
-- People have no grants on the tables, by default and in this reference. If the bank lets
-- its hunters read the lakehouse, it grants SELECT on these views only, to a bank group,
-- through its own change process; the views filter rows and mask columns by
-- classification. The group names are the bank's decision (README, "Decisions").
--
-- Run once per catalog as a member of the owners group, with :catalog set.

USE CATALOG IDENTIFIER(:catalog);

-- Metadata of Bronze items, never the payload.
CREATE OR REPLACE VIEW bronze.v_events_meta
COMMENT 'Bronze items without payload; confidential rows only for the confidential hunters group.'
AS SELECT
  id,
  source_id,
  event_kind,
  occurred_at,
  received_at,
  received_date,
  entity_ids,
  payload_sha256,
  classification,
  testing,
  outcome,
  reason
FROM bronze.events
WHERE NOT testing
  AND (classification = 'internal' OR is_account_group_member('knots-hunters-confidential'));

-- Signals for hunting: the title is masked unless the reader may see confidential rows.
CREATE OR REPLACE VIEW silver.v_signals
COMMENT 'Silver signals for hunting; titles masked without the confidential hunters group.'
AS SELECT
  id,
  source_id,
  kind,
  severity,
  CASE
    WHEN classification = 'internal' OR is_account_group_member('knots-hunters-confidential')
      THEN title
    ELSE '[masked]'
  END AS title,
  observed_at,
  received_date,
  entity_refs,
  disposition,
  classification
FROM silver.signals
WHERE NOT testing;
