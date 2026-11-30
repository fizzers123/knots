-- The tables of one KNOTS lakehouse catalog (ADR 0019 sections 6.1 and 6.2, LY-033).
-- The same DDL as tables.json, which Terraform applies (tables.tf); a test keeps them equal.
-- For an operator who applies DDL by hand: run once per catalog on the knots-lakehouse
-- warehouse as a member of the owners group, with the named parameter :catalog set to
-- knots_prod or knots_test. Set delta.enableChangeDataFeed to the bank's change_data_feed.
-- Not delta.appendOnly: retention needs DELETE (MODIFY only for ingest and retention).

USE CATALOG IDENTIFIER(:catalog);

CREATE TABLE IF NOT EXISTS bronze.events (
  id STRING NOT NULL,
  source_id STRING NOT NULL,
  connector_version INT,
  request_name STRING,
  event_kind STRING NOT NULL,
  occurred_at TIMESTAMP NOT NULL,
  received_at TIMESTAMP NOT NULL,
  received_date DATE NOT NULL,
  entity_ids ARRAY<STRING> NOT NULL,
  payload STRING,
  payload_sha256 STRING NOT NULL,
  classification STRING NOT NULL,
  testing BOOLEAN NOT NULL,
  outcome STRING NOT NULL,
  reason STRING,
  flow_id STRING,
  flow_version INT,
  seal_hour TIMESTAMP NOT NULL
)
USING DELTA
CLUSTER BY (source_id, received_date)
COMMENT 'Bronze copy shipped by KNOTS: the export schema of vibesoar_layers.export, nothing else.'
TBLPROPERTIES (
  'delta.deletedFileRetentionDuration' = 'interval 7 days',
  'delta.enableChangeDataFeed' = 'false',
  'delta.enableDeletionVectors' = 'false',
  'delta.logRetentionDuration' = 'interval 30 days'
);

CREATE TABLE IF NOT EXISTS silver.signals (
  id STRING NOT NULL,
  source_id STRING NOT NULL,
  external_id STRING NOT NULL,
  kind STRING NOT NULL,
  severity STRING NOT NULL,
  title STRING NOT NULL,
  observed_at TIMESTAMP NOT NULL,
  received_at TIMESTAMP NOT NULL,
  received_date DATE NOT NULL,
  entity_refs ARRAY<STRING> NOT NULL,
  disposition STRING NOT NULL,
  classification STRING NOT NULL,
  testing BOOLEAN NOT NULL
)
USING DELTA
CLUSTER BY (source_id, received_date)
COMMENT 'Silver history: signals at or below the cap, without ticket_id (Gold stays in KNOTS).'
TBLPROPERTIES (
  'delta.deletedFileRetentionDuration' = 'interval 7 days',
  'delta.enableChangeDataFeed' = 'false',
  'delta.enableDeletionVectors' = 'false',
  'delta.logRetentionDuration' = 'interval 30 days'
);

CREATE TABLE IF NOT EXISTS silver.entities_daily (
  snapshot_date DATE NOT NULL,
  entity_id STRING NOT NULL,
  kind STRING NOT NULL,
  attributes STRING NOT NULL,
  sources ARRAY<STRING> NOT NULL
)
USING DELTA
CLUSTER BY (snapshot_date, kind)
COMMENT 'Silver history: a daily snapshot of entity ids, kinds and non-restricted attributes.'
TBLPROPERTIES (
  'delta.deletedFileRetentionDuration' = 'interval 7 days',
  'delta.enableChangeDataFeed' = 'false',
  'delta.enableDeletionVectors' = 'false',
  'delta.logRetentionDuration' = 'interval 30 days'
);

CREATE TABLE IF NOT EXISTS ops.shipments (
  run_id STRING NOT NULL,
  target STRING NOT NULL,
  inserted_rows BIGINT NOT NULL,
  skipped_corrupt_files BIGINT NOT NULL,
  started_at TIMESTAMP NOT NULL,
  finished_at TIMESTAMP NOT NULL
)
USING DELTA
CLUSTER BY (target, finished_at)
COMMENT 'One row per load of the landing volume into a table, written by knots-bronze-ingest.'
TBLPROPERTIES (
  'delta.deletedFileRetentionDuration' = 'interval 7 days',
  'delta.enableChangeDataFeed' = 'false',
  'delta.enableDeletionVectors' = 'false',
  'delta.logRetentionDuration' = 'interval 30 days'
);
