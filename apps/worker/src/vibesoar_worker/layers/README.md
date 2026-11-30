# The layer backends in the worker (LY-022)

The backend loader and the tasks that ship to and reconcile with the active external layer backend ([ADR 0019](../../../../../docs/adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) sections 5 and 6.2). With only `builtin`, nothing here does anything: there is no copy.

## The loader

`BackendLoader` (one per worker process, `vibesoar_worker.layers.loader()`) reads `layer_backends` at most every 5 s. The last row per backend decides; at most one external backend is active. It loads that backend's adapter (`vibesoar_layers.conformance.adapters.find_adapter`, entry points `vibesoar.layer_backends`).

**The activation proves itself (LY-040).** The shared `app_rw` login can write `layer_backends` and `layer_conformance_reports` rows itself, so the loader trusts no row alone. It loads an activation only when:

- **its own audit record** is in `audit_log`: `layers.backend_activated` of `layer_backend:<backend>`, by the row's actor, whose payload names this row (`activationId`) and its report, adapter version, configuration hash and instance, as the API writes it. A record of an earlier activation never counts. While that event is still in the outbox (the audit writer has not chained it yet), the loader **waits**: nothing is loaded, nothing is refused, nothing warns; it loads at the first poll after the record is chained;
- **its report verifies**: the stored report is a passing deployment report of exactly this backend, version and configuration hash, its SHA-256 recomputed from the stored fields and its signature checked again with the report key (`VIBESOAR_LAYERS_REPORT_KEY_REF`, default `layers/conformance-report-hmac-key`, from the secrets provider over `VIBESOAR_DEV_SECRETS_FILE`; never the audit checkpoint key). **Where the worker has no report key configured**, the signature is not checked again and the audit record alone decides (the API checked the signature at upload); the stored report must still match and pass.

**Fail closed.** Nothing is loaded, `/readyz` warns `layers_backend_unavailable` (the worker stays ready) and `knots_layers_backend_loaded{backend}` is 0, when:

| Reason | When |
| --- | --- |
| `audit_record_missing` | no `layers.backend_activated` record names this activation row, and none is pending in the outbox |
| `report_unverified` | the activation's report is missing, does not match it, did not pass, or its hash or signature does not verify with the report key |
| `adapter_missing` | the adapter package is not installed, does not load, or names another backend |
| `version_mismatch` | its version differs from the activated one (the report's) |
| `configuration_mismatch` | the hash of its configuration differs from the activated one |
| `instance_mismatch` | the activation's `instanceId` is not the adapter's configured `instanceId` |
| `several_active` | more than one external backend reads as active |

The intake never asks the loader, so the hot path is unaffected (LG3); the local Bronze rows wait as the spool. An unreadable database keeps the last state.

## The tasks

| Task | When | What |
| --- | --- | --- |
| `vibesoar.layers.ship` | every minute, one job at a time | Per source, the oldest unshipped rows at or below the backend's cap (`VIBESOAR_LAYERS_SHIP_BATCH_ROWS`, 5000), each re-hashed first; `backend.ship(rows)` outside any transaction; after success only, `shipped_at` and `bronze_counters.shipped` |
| `vibesoar.layers.reconcile` | hourly at minute 37 | For the hour before last, every sealed source the backend may hold: its count and root hash against the seal; a difference is one `layers.reconciliation_mismatch` audit record |

- Rows above the cap are never selected, so `cid` never waits in the spool of a `confidential` backend (LG8).
- Broker seals (ADR 0021 ND3, NB-026) take their outcome from `bronze_outcomes` (`vibesoar_layers.export.export_state`, see `packages/layers/README.md`). An `intake` seal still awaiting its outcome waits, and its source ships up to it and no further in that run (`ShipOutcome.waiting` counts such sources; `knots_layers_ship_lag_seconds` keeps growing from it). `request` and `shadow` seals, transport rejects and seals not decided by the end of their UTC day plus an hour never leave and are never marked shipped; `unshipped()` does not count them.
- A row whose payload no longer has its hash is never shipped. It is counted (`knots_layers_ship_integrity_skipped_total`) and logged by source and hour. Its audit record comes from the reads and `vs-layers verify`.
- A failed ship is logged with its error type, counted (`knots_layers_ship_failures_total`) and retried on the next run. The rows stay in the spool.

Metrics: `knots_layers_shipped_rows_total{backend}`, `knots_layers_ship_lag_seconds{backend,source}`, `knots_layers_ship_failures_total{backend}`, `knots_layers_reconciliation_mismatch_total{backend}`, `knots_layers_backend_loaded{backend}`. Logs carry ids, counts, hours and error types only.

Not here: recording files in `layer_shipments` and counting gaps at the local purge belong to the adapter (LY-031).

## Tests

`apps/worker/tests/layer_backends/` (a throwaway database, `app_rw` in system scope): loading, deactivation, each fail-closed reason (an activation without its own audit record, a report whose signature does not verify, another instance), the wait while the record is in the outbox, the 5 s poll, `/readyz`; shipping within the cap only, the outage, a tampered row, reconciliation; broker seals shipped with their recorded outcome, a seal awaiting its outcome holding its source back, and the rows that never leave (NB-026).
