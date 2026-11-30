# The lakehouse backend: the measurement protocol

The numbers to measure in a real Azure Databricks workspace before anyone relies on them ([ADR 0019](../adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) sections 6.1 and 6.4, LY-033). The design does not depend on them: nothing operational reads the lakehouse, and execution on it is not offered (LAYERS L10). They tell the bank what lag to expect for hunting and replay, what the warehouse costs in waiting, and which features exist in the region.

**Who and where.** This step is for the user or the bank, never an agent (`docs/history/layers/LAYERS_BACKLOG.md` section 4):

- a subscription of their own in **Switzerland North**, set up with [`infra/lakehouse/databricks/`](../../infra/lakehouse/databricks/README.md);
- the catalog `knots_test` only;
- synthetic data only: the canary's items and the conformance suite's rows, which carry documentation addresses and `.example` names;
- a KNOTS TEST deployment with the backend activated through the normal steps (LAYERS L14).

No client data and no production telemetry, ever.

**General rules for every measurement:**

- record the date, the region, the KNOTS release, the adapter version, the Terraform commit, the runtime version and the warehouse size;
- take at least 30 samples per condition, over at least 24 hours for the lags; report p50, p95 and max;
- use clocks in UTC: the KNOTS database (`now()`) and the timestamps that Databricks returns (`ops.shipments`, statement status);
- reset nothing in between unless the method says so.

Results go into the tables below. Leave a cell empty rather than estimating.

## M1 Ship lag

From an item's local commit to its file in the landing volume.

**Method:**

1. Leave the canary running (every 15 minutes) and the ship task at its interval (60 s).
2. For each canary item, take `received_at` from the KNOTS Bronze row and `shipped_at` from `layer_shipments` for the file that holds it.
3. The lag is `shipped_at − received_at`. Query the KNOTS database as `app_rw` in system scope, ids and times only.
4. Repeat with a load: the conformance suite's synthetic source at 1,000 and at 10,000 items per minute, for 30 minutes each.

**Expected:** at most the ship interval plus the upload, about 60 to 70 s.

| Condition | Samples | p50 | p95 | Max | Failed uploads (retried) |
| --- | --- | --- | --- | --- | --- |
| Canary only | | | | | |
| 1,000 items per minute | | | | | |
| 10,000 items per minute | | | | | |

## M2 Ingest job lag

From the file's upload to its rows being readable in `bronze.events`.

**Method:**

1. For each canary item of M1, poll the item's id every 10 s through the Statement Execution API as `sp-knots-shipper-test`: `SELECT count(*) FROM knots_test.bronze.events WHERE id = :id`.
2. The lag is the first time the count is 1, minus `shipped_at`.
3. Separately, from `ops.shipments`, record each load's `finished_at − started_at`, and the job run's cluster start time from the job run details.
4. Measure at the reference schedule (`ingest_interval_minutes` = 5) and, for comparison, at 15.

**Expected:** up to the schedule interval plus a job cluster's start (minutes) plus the load.

| Condition | Samples | p50 | p95 | Max | Cluster start p50 | Load p50 |
| --- | --- | --- | --- | --- | --- | --- |
| Every 5 minutes | | | | | | |
| Every 15 minutes | | | | | | |

**End to end** (M1 plus M2, from local commit to lakehouse row):

| Condition | p50 | p95 | Max |
| --- | --- | --- | --- |
| Every 5 minutes, canary only | | | |

## M3 SQL warehouse cold start

From a statement sent to a stopped warehouse to its result.

**Method:**

1. Let the warehouse auto-stop (10 minutes idle). Check that it is stopped in its state.
2. Send the reconciliation statement for one sealed hour with `wait_timeout` = `50s`. Poll the statement until it succeeds.
3. The cold time is from the `POST` until the result. Then send the same statement 5 times while the warehouse runs (warm).
4. Repeat at different hours of the day: capacity in the region varies.

| Condition | Samples | p50 | p95 | Max |
| --- | --- | --- | --- | --- |
| Cold (stopped warehouse) | | | | |
| Warm | | | | |

Also record whether any statement exceeded `wait_timeout` and had to be polled, and whether the adapter's retry handled it.

## M4 Reconciliation duration

One sealed hour and one source, from the statement's start to its result, on a running warehouse.

**Method:**

1. Load synthetic hours of 1,000, 100,000 and 1,000,000 rows for one source into `knots_test` through the normal path (conformance source, shipped and ingested).
2. Run `vibesoar.layers.reconcile` for those hours, or its registered statement directly as the shipper.
3. Record the statement's execution time and the rows scanned (statement metrics).
4. Then alter one row with the fault of the conformance tests, and check that the mismatch is reported (`layers.reconciliation_mismatch`).

| Rows in the hour | Samples | p50 | p95 | Max | Mismatch caught |
| --- | --- | --- | --- | --- | --- |
| 1,000 | | | | | |
| 100,000 | | | | | |
| 1,000,000 | | | | | |

Also record the total time of one hourly run over every source of the TEST deployment.

## M5 A streaming normalise round trip (for completeness only)

This backs ADR 0019 section 6.4: why execution on the lakehouse is not offered. **It is not a design option**, and nothing here is deployed beyond the measurement.

**Method:**

1. In `knots_test` only, as a member of the owners group, create a scratch table `ops.m5_normalised`. Create a Structured Streaming job (Auto Loader on `/Volumes/knots_test/bronze/landing/`) that reads the canary's files and writes one row per item to that table, with a trivial projection standing in for a normalise flow.
2. KNOTS-side stand-in: poll `ops.m5_normalised` through the warehouse every 5 s for the canary's id, as the way back into KNOTS would have to.
3. The round trip is from the item's local commit to the row seen by the poll.
4. Measure three compute setups:
   - a job cluster started per micro-batch (`availableNow` every minute);
   - an always-on job cluster with a continuous trigger;
   - serverless only if M6 shows its egress control is available.
5. Delete the scratch table and the job afterwards, and record that you did.

**Compared with:** KNOTS today, where an item becomes a work item within about one poll interval (5 s) plus 1 to 2 s.

| Compute | Samples | p50 | p95 | Max | Within 5 s? |
| --- | --- | --- | --- | --- | --- |
| Job cluster per micro-batch | | | | | |
| Always-on cluster, continuous | | | | | |
| Serverless (if available) | | | | | |

## M6 Features and serverless egress control in Switzerland North

Whether what the reference needs, and what serverless would need, is available in the region. Check in the account console, the workspace and the provider's documentation for the region, on the date of the check. Record where each answer comes from.

| Feature | Needed by | Available in Switzerland North? | Source and date |
| --- | --- | --- | --- |
| Premium tier, Unity Catalog, managed volumes | the reference | | |
| VNet injection, secure cluster connectivity | the reference | | |
| Private Link front end and back end, `browser_authentication` | the reference | | |
| Customer-managed keys from a Managed HSM (managed services, managed disks, root storage) | the reference | | |
| Liquid clustering, `COPY INTO` from volumes | the reference | | |
| Files API on volumes, Statement Execution API with `INLINE` | the adapter (LY-031) | | |
| System tables `system.access.audit`; diagnostic logs to Event Hub | the audit | | |
| Lakeflow Jobs with `git_source` from GitLab Enterprise at a commit | the jobs | | |
| Serverless SQL warehouses | not used | | |
| Serverless jobs compute | not used | | |
| **Serverless egress control** (network policies that restrict outbound traffic) | any serverless use | | |
| Private connectivity from serverless to the bank's storage (network connectivity configurations) | any serverless use | | |
| Customer-managed keys for serverless compute | any serverless use | | |

**Decision rule** (ADR 0019 section 6.1): serverless is used only if egress control is available **and** verified. To verify it, try a connection from serverless compute to a host outside the policy and see it refused, then record the refusal. Until then, the reference stays on classic compute in the bank's VNet.

## The record

| | |
| --- | --- |
| Date | |
| Region | Switzerland North |
| KNOTS release, adapter version | |
| Terraform commit (`reference_commit`) | |
| Runtime version, node type, warehouse size | |
| Measured by | |
| Deviations from this protocol | |
