# The Databricks layer backend (`vibesoar-layers-databricks`, LY-031)

The optional external layer backend of [ADR 0019](../../docs/adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) section 6: a **copy** of Bronze and the **Silver history** on a bank's Azure Databricks lakehouse. Storage only (LAYERS L10): every flow keeps running in the KNOTS sandbox, the operational Silver set and Gold stay in PostgreSQL, and the intake never waits for the lakehouse (LG3). The reference of the Databricks side is `infra/lakehouse/databricks/` (LY-033).

**Packaging (LAYERS L11).** The package is a workspace member and the root dependency group `lakehouse`. It is installed only in the image variant `<tag>-lakehouse` (`infra/docker/backend.Dockerfile`, build argument `KNOTS_LAKEHOUSE=1`); the default and the air-gapped images leave it out (`--no-install-package`). `vs-layers` and the worker's backend loader find it through the entry point `vibesoar.layer_backends: databricks`; without the package the backend is missing and the loader fails closed (`layers_backend_unavailable`).

**No Databricks SDK, no driver, no new HTTP client** (LG12): two REST APIs (the Files API and the SQL Statement Execution API) through one connector instance and its ADR 0018 `RequestBroker` (CG1 secrets through the provider, CG2 egress allowlist with pinned connections, CG3 paths below the base path, CG5 limits). The named requests and the statements are **code**, never content.

## Modules

| Module | What |
| --- | --- |
| `adapter` | `DatabricksAdapter` (LY-022's `BackendAdapter`) and the entry point `adapter()`: the instance, the broker, `configuration()` (hashed into reports and activations), `harness()`, `purge_statements()`, `remaining()`, `record_gaps()` |
| `backend` | `DatabricksBackend` (`LayerBackend`): `ship`, `reconcile`, `read_batches`, `export_silver`, `purge` (the probe), `health` |
| `definition` | the code-defined requests: `bronze_put`, `silver_put` (Files API `PUT`), `statement` (`POST`, the only proven non-`GET` read), `statement_get`, `statement_chunk` |
| `statements` | the registered `SELECT`s over `<catalog>.bronze.events`: `bronze.reconcile_hour`, `bronze.read_window`, `bronze.held`, `bronze.count_before`, `bronze.count_all`. Byte-equal to the mock world's model (a test) |
| `client` | `LakehouseClient`: uploads, and statements with `INLINE` / `JSON_ARRAY` only (never `EXTERNAL_LINKS`), answers validated, truncated results refused |
| `transport` | `LandingTransport` (puts an upload's bytes into the broker's body-less `PUT`, see below), `Recorder` (what left: host, row ids, column names; and the harness's outage switch) |
| `files` | gzipped NDJSON, content-addressed, at most 64 MiB of NDJSON per file |
| `silver` | the columns of `silver.signals` and `silver.entities_daily` |
| `gaps` | `record_gaps`: unshipped rows the local purge is about to drop |
| `harness` | `DatabricksHarness` (LY-022's `ConformanceHarness`) |
| `settings` | `VIBESOAR_LAYERS_DATABRICKS_*` |

## The connector instance (`VIBESOAR_LAYERS_DATABRICKS_*`)

Configuration, never content. Until ADR 0017's `connectors` domain (CF-053) holds instances, it comes from the environment, as the worker's K9 resolver does for the product connectors. Every value but the secret reference is in `configuration()`, so any change needs a new conformance report (LAYERS L14).

| Variable | Default | What |
| --- | --- | --- |
| `INSTANCE_ID` | `layers-databricks` | the instance an activation names |
| `WORKSPACE_URL` | `http://mock-world:8010/databricks` | the workspace (in a bank: its private endpoint, `https`), on the egress allowlist |
| `TOKEN_URL` | `…/databricks/oidc/v1/token` | OAuth M2M (`oauth2_client_credentials`, scope `all-apis`); the mock world's TEST tenants use `…/oidc/tenants/<tenant>/v1/token` |
| `CLIENT_ID` | `sp-knots-shipper-<env>` | the shipper of the catalog (LY-033's per-environment principal); in Azure its Entra application id |
| `SECRET_REF` | `layers-databricks/api-token` | the **reference** of the client secret, resolved by the secrets provider on every token request (CG1, NFR-08) |
| `CATALOG` | `knots_prod` | `knots_prod` or `knots_test` |
| `WAREHOUSE_ID` | `5f3a9c1e7b2d4a60` | the one SQL warehouse |
| `TENANT` | none | the mock world's `X-Mock-World-Tenant` (demo stacks only) |
| `CAP` | `confidential` | the classification cap; anything above it is refused at start (LG8: CID never leaves) |
| `MAX_FILE_BYTES` | 64 MiB | NDJSON per file (the gzipped file is never larger) |
| `READ_PAGE_ROWS`, `TIMEOUT_SECONDS`, `MAX_RESPONSE_BYTES`, `STATEMENT_*` | 100, 30 s, 16 MiB, … | replay paging and the transport's limits |
| `SHIP_INTERVAL_SECONDS` | 60 | the ship task's schedule (the canary allows it plus 2 minutes) |
| `SECRETS_FILE` | `secrets/dev-secrets.json` | the demo's secrets provider |
| `INGEST_WAIT_SECONDS` | 330 | `vs-layers conformance` against a bank's workspace: the wait after an upload |

The egress allowlist is the deployment's (`VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`, required in production): it must hold the workspace host and the token URL's host, and nothing else for this instance.

## What it does

**Ship** (called by `vibesoar.layers.ship`, LY-022, every minute):

1. every row through `vibesoar_layers.export.export_row` with the instance's cap: a row above the cap (a `cid` source) or outside the export schema is refused **before any request** and counted (`ShipReport.refused`);
2. rows a recorded file already covers are left out (a file is a contiguous run of its source's spool), so a retry after a partial failure never ships a row twice;
3. one slice per source and UTC hour, cut at `MAX_FILE_BYTES`, named `<first id>-<last id>-<sha256>.ndjson.gz` (the SHA-256 of the NDJSON; deterministic gzip), uploaded to `/Volumes/<catalog>/bronze/landing/<source>/<day>/<name>?overwrite=true` with the file's hash as idempotency key (CG6: a retry overwrites the same content);
4. after each upload, one `layer_shipments` row. A failed upload raises; the task counts it, keeps the rows in the spool (`shipped_at IS NULL`) and retries next minute.

**Reconcile** (`vibesoar.layers.reconcile`, hourly): `bronze.reconcile_hour` returns the count and the root hash over the ordered `(id, payload_sha256)` lines of one source's sealed hour, as `bronze_seals` holds them. A match marks the hour's files reconciled; a difference is the task's `layers.reconciliation_mismatch`. This is how a row altered, lost or added on the lakehouse side is noticed (the mock world's `alter_row` fault is caught, a test).

**Read back** (`read_batches`, replay beyond local retention): `bronze.read_window`, keyset paged; every row re-hashed, and every sealed hour it touches reconciled against its seal before the first batch is returned. A difference raises `BronzeIntegrityError` (`payload_hash`, `seal_count`, `seal_root`).

**Silver history** (`export_silver(since)`): `silver.signals` with the columns of `infra/lakehouse/databricks/tables.json`, at or below the cap, without `ticket_id` (Gold stays home, LG1); `silver.entities_daily`, today's snapshot of entity ids, kinds, sources and attributes without any restricted one (`uebaHr`, every need-to-know envelope), never a display name. Files land under `_silver/<table>/<day>/`. No task calls it yet (a daily task belongs to `vibesoar_worker.layers`).

**Purge.** KNOTS cannot delete what it shipped: the shipper holds no `MODIFY` (LY-033), which is what makes reconciliation meaningful. The bank's `knots-retention` job deletes; `purge(before)` is the probe (`bronze.count_before`) and `vs-layers decommission` prints `purge_statements()` (the `DELETE` and `VACUUM … RETAIN 168 HOURS` the operator runs) and the remaining count (`bronze.count_all`).

**Gaps.** `DatabricksAdapter.record_gaps(session, retention_days=…, before=None)` runs in the local purge's transaction, right before `bronze_purge`, with the same cutoff: unshipped rows at or below the cap of the days the purge drops (and canary rows older than 2 days) are counted in `bronze_counters.gaps`, one `layers.gap_recorded` audit record per source and day, and `knots_layers_gaps_total{backend,source}`. Rows of linked signals are not gaps: the purge keeps them as evidence copies.

**The upload body.** The broker's `HttpTransport` sends JSON bodies only, and the Files API takes the file as the raw body. An upload is therefore sent through the broker as a body-less `PUT` (admission, the rendered and checked path, the OAuth token, the egress guard, retries, redaction and the broker's log line all apply), and `LandingTransport`, the httpx transport under it, puts the file's bytes into exactly that request. When `HttpTransport` gains a raw `content` parameter (the contract change of LY-031), the context goes away; nothing changes on the wire.

**Logs** carry ids, counts, hours, source ids and codes only (LG13), never a payload, an entity id or a token. The broker's line per call is `connector_request connector=layers-databricks request=<name> effect=<read|write> outcome=<…> duration_ms=<n> code=<…>`.

## The canary step `bronze_shipped`

`vibesoar_worker.canary.shipped.bronze_shipped`: while an external backend is active, the canary's Bronze items must have `shipped_at` within the ship interval plus 2 minutes. A failure (late, missing, or the active backend not loaded in this worker) marks the **backend** degraded (`knots_layers_backend_degraded{backend}` = 1), never a flow; a pass clears it. The runner calls it once the step name exists in the contracts (`CanaryStepName.BRONZE_SHIPPED`, the contract change of LY-031).

## Conformance

`DatabricksHarness`: the local part is the built-in store (inside `vs-layers`' rolled-back transaction). The suite's synthetic items are stored under synthetic sources of the run (`conformance-<run>-<case>`) classified at the backend's cap, never under a real source id, so a run in a deployment with live data meets no real seal and ships nothing under a real source (a test runs the suite beside live rows in sealed hours). `backend` records every request that left (host, row ids and the column names read from the uploaded bytes) and waits for the backend's horizon before its reads (`settle`); `held` reads `bronze.held` through a second, unrecorded client; `outage()` makes every request of the recording client answer 503.

- In `make check` the suite runs against the mock world's model (`tests/databricks_backend/test_conformance.py`); the settle step runs the model's ingest job and, after `purge(before)`, its retention job with that horizon.
- Against a bank's workspace (`vs-layers conformance --backend databricks`): run it with the TEST catalog on a TEST deployment. The harness waits `INGEST_WAIT_SECONDS` after each upload. `purge_effective` passes once the bank's `knots-retention` job has run during that wait ("Run now"), since KNOTS holds no `MODIFY`.

## Tests

`tests/databricks_backend/` (a throwaway database, every test in one rolled-back transaction; the mock world in process): the suite and each case alone; only export columns of rows within the cap left (a recording transport over the whole suite); shipping through the worker's `ship_once` (files, `layer_shipments`, a `cid` row refused before any request, the size cut, a retry after a partial failure, the lakehouse down); reconciliation clean and the altered-row fault caught (and a replay stopped at that hour); read back; gaps; the Silver columns against `tables.json`; the statements byte-equal to the model's; the token and the client secret never in an answer, a log, an exception or a `repr` (`leak_secret`); the entry point, the cap and the egress refusals.

```sh
uv run pytest packages/layers-databricks/tests
```
