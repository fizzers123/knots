# KNOTS layers: summary of the run (2026-11-04)

The seventh run, after VibeSOAR, KNOTS, KNOTS LIVE, GAPS, CONFIG and CONNECTORS: the flows structured as Bronze, Silver and Gold, and an optional lakehouse backend, as the user asked on 2026-11-02. The plan is [LAYERS_BACKLOG.md](LAYERS_BACKLOG.md), the design [ADR 0019](../../adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) (accepted with LAYERS L1 to L18 as recommended; L9 and L14 amended by BD-001), the run state [BUILD_PROGRESS.md](../build-run/BUILD_PROGRESS.md).

In one sentence: KNOTS now keeps every item its connectors fetched as it arrived, for 14 days, sealed every hour in the audit chain, and links every work item down to it; a bank with a lakehouse can ship a non-CID copy there under four-eyes and the CISO office's approval, and nothing in the SOC depends on it.

## What you get

| Issue | What you get |
|---|---|
| LY-001 Contracts, migration, policy | Migration 0021: `bronze_events` partitioned by day with forced row level security, insert-only content, `bronze_evidence`, `bronze_seals`, `bronze_counters`, the owner's functions (`bronze_stats`, `bronze_lineage`, `bronze_purge`, `bronze_ensure_partitions`); `vibesoar_contracts.layers`; `vibesoar_policy.layers`; the layer derived from the stage (`STAGE_LAYERS`), `ingest` refused for new flows |
| LY-010 The Bronze store | `vibesoar_layers`: the writer (canonical JSON, SHA-256, byte budget), reads that re-hash every row and check the hour's seal, seals, `verify`, purge with evidence copies, source ceilings, the export schema, the built-in backend |
| LY-011 The intake writes Bronze | In the batch's own transaction behind a savepoint, row-for-row equivalence with Bronze on and off, +40 ms p95 at 500 items; seal, partition and purge tasks; the canary step `bronze_recorded` |
| LY-012 Lineage and the raw view | `GET /tickets/{id}/lineage` (ids, versions and states only) and `GET /signals/{id}/raw` (SOC L2 and incident responders, linked items of work items they read, masked by need-to-know, every view audited) |
| LY-020 Recorded shadow and reprocessing | A shadow run on Bronze batches of the last 7 days (sandbox, PROD cap, no lookups, counts and field names only); reprocessing of what an older PROD version rejected, requested by a platform admin and approved by another person as SOC lead |
| LY-021 The UI | Admin → Flows in three bands, counts per layer on the flow page, the Lineage panel and the raw item, Admin → Layers, the recorded shadow and reprocessing dialogs, the topology by layer |
| LY-022 Conformance and activation | The executable guarantees of every backend (10 cases), a signed report per adapter version and configuration, `vs-layers verify|stats|conformance|decommission`, activation by a second admin after the owner's approval, deactivation at once |
| LY-023 The detection tap | VS-020 detection and KNOTS Simple Detection record their polled items in Bronze, behaviour unchanged |
| LY-030, LY-033 | The mock world's Databricks model (Files and Statement APIs, ingest and retention jobs, faults); the reference of the Databricks side (`infra/lakehouse/databricks/`: Terraform, grants, jobs, views) and the outsourcing facts for FINMA and DORA |
| LY-031 The Databricks adapter | `packages/layers-databricks`, only in the image variant `<tag>-lakehouse`: shipping through the ADR 0018 broker (CID refused before any request), reconciliation against the seals, read back, gaps, the canary step `bronze_shipped` |
| LY-032 Databricks as a product | The `databricks-lakehouse` connector with named, parameterised hunt templates (no free SQL), the hunt panel on a work item, UEBA peer baselines as a query kind |
| LY-040 End to end, review, threat model | `e2e/tests/08-layers.spec.ts`; the security review (10 Medium, and a High found by the e2e run in the connectors' rollback, all fixed by the LY-040 contract change, with tests); threat model section 16 (LY-T1 to LY-T16, each mitigation with its test, checked by a contract test); runbook section 16; demo script add-on G and Demo C step 10 |

## Proof

| Where | Result |
|---|---|
| e2e, isolated stack `knots-ly-6` (LY-040) | After a live reset (the repository's isolated overlay, the worker on `-lakehouse`, the LY-040 contract change applied): the whole suite **93 passed**, `08-layers` 12 of 12, `vs-layers verify` and `vs-audit verify` clean; `demo-play` afterwards 0 failed (2 blocked, product rules). Two earlier full runs failed on the connector rollback (LY-R27) and its knock-on effects in `08-layers`, and on two races of `08-connectors` (now polled); `01-demo`'s keyboard step and `11-sign-out` failed once each and passed in the next run |
| `make check` | Passes on `ly-040-layers-e2e` with the contract change applied: Python 14,315 passed (19 skipped), the benchmarks 2 passed, web 1,889 and contracts-ts 351 passed, mypy, ruff, tsc and ESLint clean |
| knots-test, knots-prod | Pending: steps 2 and 3 of "After the issues" (the orchestrator, and production only on the user's word) |
| A real Databricks workspace | Not done, by design: step 4 of "After the issues" is the user's (`infra/lakehouse/databricks/`, `vs-layers conformance --backend databricks`, `docs/lakehouse/measurements.md`) |

## Security review (LY-040)

Ten Medium findings, each fixed with a test in the LY-040 contract change ([threat model section 16](../../threat-model.md), LY-R1 to LY-R10):

- the shared `app_rw` login could forge evidence copies, pre-place seals for open hours, and add rows the seals never covered; the raw view trusted a row's own hash without the hour's seal;
- the daily purge and the partition task could make the intake wait behind a long reader;
- a reprocess run could finish with a version the SOC lead never approved, or with the built-in fallback, after a mid-run change of PROD;
- an owner approval could be reused to reactivate a deactivated backend, and the worker loaded any activation row without its audit record;
- the API held the audit checkpoint key to check reports (now a report key of its own);
- a hunt template could read an undeclared view through a comma join, or purged rows through time travel.

The full e2e run found one **High** outside the layers, fixed in the same change (LY-R27): since CN-040's CN-R1 fix, a connector rollback never took effect, because the loaders looked for the switch's record on the restored version while `connector.rolled_back` is recorded on the version it leaves; every process kept the broken version and marked the restored one degraded.

Migration 0023's first promotion of an optional connector is tightened by migration 0024 (LY-R11). The e2e run found two more defects outside security, fixed in the same change (LY-R26): on every compose stack, flow scenarios run by the worker crashed since CN-021 (the scenario child lost the connector baseline directory), so no new flow version could pass its gate on a stack; and `portal` was missing from `GET /layers`. Open Lows are LY-R12 to LY-R25.

## Open items

- The Lows LY-R12 to LY-R25 of the threat model, among them: no guardrail keeps `bronze.raw_read` and `flow.reprocess_approve` to the ADR's roles in the RBAC document; Bronze write failures other than the budget are metrics only; a deactivation lets a ship run under way finish; LY-020's per-batch audit record, cancel path and stale-run sweep.
- Not built yet: `export_silver` has no task, the UEBA factor does not name the lakehouse as its source, `GET /layers` never fills `goldOpened`, `GET /layers` verified hours stay 0 (LY-022), workload identity federation for the shipper.
- ADR 0017's domain `layers` (CF-056): retention, Bronze per source, the budget and the backend's cap as owner-approved configuration; until then environment settings.
- LAYERS L12: pseudonymised CID for an external backend (LY-051), a sink (LY-050), merging the direct paths into the intake (LY-052).
