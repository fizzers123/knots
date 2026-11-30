# The conformance suite and `vs-layers` (LY-022)

Every layer backend proves its guarantees with this suite, for exactly its adapter version and configuration hash ([ADR 0019](../../../../../docs/adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) section 5.3, LAYERS L14). An external backend is activated only with a passing, signed report of a deployment run (LG11).

## Modules

| Module | What |
| --- | --- |
| `suite` | `run_suite(harness, cases=None, now=None)`: every case, in a fixed order, one `ConformanceCaseResult` each |
| `harness` | `ConformanceHarness`: what the suite needs around a backend; `Outbound`, `HeldCopy` |
| `builtin` | `BuiltinHarness` and `rolled_back(engine)`, the transaction the local part of a run lives in |
| `report` | the canonical report, `report_sha256`, `signed_upload`, `check_upload`, `key_id`, `configuration_sha256` |
| `adapters` | `BackendAdapter`, `BuiltinAdapter`, `find_adapter` (entry points `vibesoar.layer_backends`) |
| `grants` | `LAKEHOUSE_GRANTS`, `WORKSPACE_PERMISSIONS`, `PRINCIPAL_NAMES`: what the lakehouse side must grant `sp-knots-shipper`, `sp-knots-ingest` and `sp-knots-retention`, and nothing more (ADR 0019 section 6.1). The reference Terraform (`infra/lakehouse/databricks/grants.json`, LY-033) equals them, a test compares the two |

## The cases

Each case uses its own source (`conformance-<run>-<case>` for `builtin`), so seals never collide. The rows are synthetic and fictional (a documentation address, an `.example` mailbox) and carry marker values in their payload, entity ids and transport ids.

| Case | What the suite does | Passes when |
| --- | --- | --- |
| `ship_idempotent` | records 3 rows, ships them twice (a retry after a crash) | the backend holds each id exactly once |
| `read_back_hash` | records 3 rows in an hour that ended, ships, seals the hour | `read_batches` returns every row with its hash, re-hashed; `reconcile` matches the seal |
| `classification_cap` | ships rows of every classification above the cap | `refused` counts them, no request carries them, the backend holds none |
| `field_allowlist` | ships 2 rows | every request of the run carried export-schema columns only |
| `purge_effective` | records 2 rows older than the retention, ships, `purge` at the retention horizon | the backend holds none and `read_batches` returns none |
| `linked_not_shipped_twice` | ships 3 old rows, links 2 to a work item, purges locally, ships the spool | the evidence rows are not in the spool, and each linked id is held exactly once |
| `outage_bounded` | records rows while the backend is down and tries to ship | recording neither fails, calls the backend nor slows down (at most 3 times the baseline plus 1 s); the spool grows; the local purge counts the unshipped rows as gaps (none for `builtin`) |
| `testing_marked` | records and ships 2 canary rows | the backend holds them with `testing: true` |
| `egress_only_instance` | (after every ship) | every request went to the connector instance's host; `builtin` made none |
| `no_values_in_logs` | (last) | no marker in a structlog entry, a `logging` record or a case message |

A failing case carries a code and counts (`not_held_once (duplicated=1, missing=0)`), never a value. An exception inside a case fails that case as `error:<ExceptionType>`.

**The broken double.** `packages/layers/tests/conformance/fakes.py` is an in-memory external backend. It passes every case, and each of its faults fails exactly one:

| Fault | Fails |
| --- | --- |
| ships the same rows twice as two files | `ship_idempotent` |
| alters the hash on its side | `read_back_hash` |
| ships a `cid` row | `classification_cap` |
| ships `transport_id` | `field_allowlist` |
| keeps purged rows | `purge_effective` |
| puts evidence rows back into the spool | `linked_not_shipped_twice` |
| sits in the intake's path | `outage_bounded` |
| drops `testing` | `testing_marked` |
| logs a payload | `no_values_in_logs` |
| calls another host | `egress_only_instance` |

## The harness

`ConformanceHarness` exposes the backend and what can be observed around it:

- the local store: `record` (as the intake writes), `seal`, `hold` (link to a work item), `purge_local`, `spool`, `mark_shipped`, `gaps`;
- `held(ids)`: what the backend holds, read on its side after its physical horizon (Delta: `VACUUM`);
- `outbound()`: a recording transport in front of the connector instance's broker, with the host, the row ids and the column names of every request, never a value;
- `outage()`: the backend is down inside the context.

**`builtin`.** The local store is the backend: `held` counts an id in `bronze_events` and `bronze_evidence` together, nothing ever leaves, the spool is empty and there are no gaps. `hold` links the rows' signals to a synthetic work item (in a synthetic assignment group), so `bronze_purge` keeps their evidence copies.

**Nothing is left behind.** `rolled_back(engine)` runs the whole local part in one transaction on one connection, as `app_rw` in system scope, and rolls it back: no row, seal, signal, work item or purge of the run stays in the deployment. The purge runs at the retention horizon, which the daily purge drops anyway.

**An external adapter** brings its own harness (LY-031 for `databricks`: the mock world's model in `make check`, the bank's workspace with `vs-layers conformance`). The rows it records must come from a source whose ceiling is at or below its cap, or the cases fail with `no_rows_within_cap`.

## The report

`signed_upload(key, ...)` builds the body of `uploadConformanceReport`:

- **`reportSha256`** is the SHA-256 of the canonical JSON (UTF-8, sorted keys, no insignificant whitespace) of the backend id, the adapter version, the configuration hash, the environment, the cases (sorted by name) and `ranAt`. The backend id is inside, so a report of one backend never passes for another.
- **`signature`** is the base64 HMAC-SHA256, under the deployment's **report key**, of `vibesoar.layers.conformance-report:<reportSha256>`. The report key is its own secret (LY-040): `VIBESOAR_LAYERS_REPORT_KEY_REF`, default `layers/conformance-report-hmac-key`, from the secrets provider (the development provider reads `VIBESOAR_DEV_SECRETS_FILE`), at least 32 bytes, never the database. It is **never the audit checkpoint key** ([ADR 0006](../../../../../docs/adr/0006-signed-audit-checkpoints-outside-the-database.md)): whoever holds that key can also forge checkpoints, so neither the API nor the worker loads it. `vibesoar_layers.conformance.key` loads the report key for `vs-layers conformance` (signing), the API (checking an upload) and the worker's loader (checking the stored report of an activation again). The prefix keeps a report signature apart from a checkpoint MAC even where an operator reused a key.
- **`keyId`** is `hmac-sha256:` and 16 hex digits of a domain-separated SHA-256 of the key: it names the key and reveals nothing of it.

`check_upload(backend_id, upload, key)` recomputes the hash and checks the signature. The API refuses a hash that does not match (`report_mismatch`) and stores an unverifiable signature as `signatureVerified: false`, which no activation accepts (`report_unsigned`). The worker's loader runs the same check on the stored report before it loads an activation, where it has the report key.

**The configuration hash** is `configuration_sha256(adapter.configuration())`: the SHA-256 of the canonical JSON of the adapter's non-secret configuration. The report, the activation and the worker's loader use the same function, so any change of the configuration needs a new report.

## Adapters

An optional backend package registers one entry point, named by its backend id, whose object returns a `BackendAdapter`:

```toml
[project.entry-points."vibesoar.layer_backends"]
databricks = "vibesoar_layers_databricks.adapter:adapter"
```

`BackendAdapter` gives `id`, `version`, `classification_cap`, `configuration()`, `backend(sessions)`, `harness(sessions)`, `purge_statements()` and `remaining(backend)`. `builtin` is always known. `find_adapter(backend_id)` returns `None` for a package that is not installed, does not load, or names another backend: the loader then fails closed and `vs-layers` refuses.

## `vs-layers`

Output is JSON lines with ids, counts, hashes and codes, never a value. Exit codes: 0 success, 1 a check failed, 2 usage, configuration or connection error. The database comes from `VIBESOAR_DATABASE_URL` (or `--database-url`); the commands run as `app_rw`.

| Command | What |
| --- | --- |
| `vs-layers verify --from <iso> --to <iso> [--source <id>]...` | Every seal of the window: rows re-hashed, each hour's count and root compared with its seal. One line per failed hour (`payload_hash`, `payload_bytes`, `seal_count`, `seal_root`, `partition_missing`), one `bronze.integrity_failed` audit record each, and a summary. Exit 1 if an hour failed |
| `vs-layers stats [--from <iso>] [--to <iso>]` | `bronze_stats()` per source and UTC day (default: the last 7 days, at most 92) |
| `vs-layers conformance --backend <id> [--case <case>]... [--environment ci\|deployment] [--output <file>]` | Runs the suite. With every case, writes the report signed with the report key (`VIBESOAR_LAYERS_REPORT_KEY_REF`; without it, exit 2 before the run) (the body of `uploadConformanceReport`, file mode 0600) and a summary. With `--case`, only those cases run and no report is written (the monthly `purge_effective` check). Exit 1 if a case failed; the report is still written and signed, so the failure is evidence too |
| `vs-layers decommission --backend <id>` | For a deactivated external backend: `purge` up to now, the adapter's purge statements and the count of rows it still holds, as one `layers.decommissioned` audit record. Refuses an active backend (`still_active`) and `builtin`. Exit 1 unless the count is 0 |

The upload itself goes through the API (`POST /layers/backends/{backendId}/conformance-reports`), as a `platform_admin`.
