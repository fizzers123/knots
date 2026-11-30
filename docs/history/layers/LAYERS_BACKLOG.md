# KNOTS layers backlog: Bronze, Silver, Gold and an optional lakehouse backend

Seventh backlog, after `VIBESOAR_BACKLOG.md`, `KNOTS_BACKLOG.md`, `LIVE_BACKLOG.md`, `SIMPLE_BACKLOG.md`, `GAPS_BACKLOG.md`, `CONFIG_BACKLOG.md` and `CONNECTORS_BACKLOG.md`. `CLAUDE.md`, the NFRs and the earlier decisions still apply. Where this file disagrees with them, this file wins. The design is [ADR 0019](../../adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) (status proposed). **Nothing here starts before the user has accepted the ADR and answered or confirmed its open decisions** (section 1, defaults L1 to L18). Run state will live in `LAYERS_PROGRESS.md`.

The decisions use the prefix L, as the user asked. Outside this file and ADR 0019, write "LAYERS L<n>" so they are not confused with LIVE's decisions L1 to L12 (ADR 0015).

Why, from the user (2026-11-02): they want the flows structured as Bronze (what connectors fetch, raw), Silver (normalised) and Gold (curated, and the alerts). They are considering Databricks, possibly Azure Databricks, as a backend for the flows. Agreed the same day:

- KNOTS adopts the layers;
- KNOTS keeps the operational Gold layer (work items, actions, approvals, audit) in PostgreSQL;
- Bronze and Silver get a pluggable backend, built in on PostgreSQL by default, with Databricks optional for customers who already run a lakehouse;
- otherwise Databricks is integrated like any product, through a connector as a source or a sink, and is never required.

The reasons are NFR-01, NFR-02, FINMA outsourcing, DORA third-party risk, and the flow guarantees. ADR 0019 reads "pluggable backend" as **storage** (a Bronze copy and Silver history). Every flow keeps running in the KNOTS sandbox (L10).

The controls that must hold:

- the 5 s operational path never waits for anything new;
- raw items are tamper-evident, short-lived and never readable by admins;
- no CID leaves the deployment;
- nothing leaves at all without an activated, owner-approved connector instance;
- every guarantee of ADR 0011 and 0015 is unchanged, and every backend proves its guarantees with the conformance suite.

## 0. How the run works

The run follows `scripts/orchestration/README.md` and `AGENT_BRIEF.md`, as in the GAPS, CONFIG and CONNECTORS runs:

- one worktree and one agent per issue (`.worktrees/<branch>`), at most 4 agents at a time on this PC;
- merges one at a time with `scripts/orchestration/mergeseq.sh`;
- at most 3 attempts per issue;
- push only to `origin` and to the bare repository on knots-test, never a force push;
- never weaken a test, an acceptance criterion or a security rule; no real names, customers or credentials;
- agents never touch a stack they did not start.

**No cloud.** No agent creates, changes or calls a real Databricks workspace, Azure subscription or any cloud resource. Everything Databricks-shaped is tested against the mock world's model (LY-030). The measurements in a real workspace are a step for the user (section 4).

**Order against `CONFIG_BACKLOG.md` and `CONNECTORS_BACKLOG.md` (L18).**

- **Waves Y0 to Y2** may start once ADR 0019 is accepted. They are independent of both backlogs: `bronze_events.connector_version` stays `null` until CN-014 and CN-021 fill it, and retention is an env setting until CF-056.
- **Wave Y3**, the lakehouse, starts after these are merged:
  - CONNECTORS' CN-012 (the broker), CN-020 and CN-021 (the life cycle and activation);
  - CONFIG's CF-053 (connector instances), or CONNECTORS K9's env-derived resolver if CF-053 is later.

**Isolated stacks.** Only the issues that need a running stack get a slot. Slot k uses:

- compose project `knots-ly-k`;
- `E2E_IMAGE_TAG=ly-k`;
- the env file `var/isolated-ly-k.env`;
- the GAPS ports shifted by (30 + k) × 100, so they never collide with a GAPS, CONFIG or CONNECTORS slot (`e2e/stack/README.md`, "The isolated stack").

| Slot | Issue |
| --- | --- |
| 1 | LY-011 |
| 2 | LY-021 |
| 3 | LY-023 |
| 4 | LY-031 |
| 5 | LY-032 |
| 6 | LY-040 |

**Frozen paths.** Contracts (`packages/contracts*`), migrations, the API kernel and the policy are frozen unless an issue owns them. A needed change goes into the agent's report under "Contract change needed", and the orchestrator applies it as a `[CONTRACT]` commit.

**The one rule of this backlog.** Until LY-011 is merged, nothing changes what any process stores. After LY-011, the stored signals, counters, cursors and work items stay **row for row equal** with Bronze on or off; the equivalence test of LY-011 is the proof. New behaviour visible to people comes only from new features: lineage, the raw view, replay, reprocessing and Admin → Layers. **No data leaves the deployment** until an external backend is activated with owner approval (LG11), and in this run only the mock world's model is ever activated.

**Migration numbers.** The latest migration on `main` is `0018_topology_counts.py`. `CONFIG_BACKLOG.md` CF-001 still names `0018_config.py`, which clashes; `CONNECTORS_BACKLOG.md` already notes it. Every migration of this backlog takes **the next free number when its issue starts**, never a number fixed in advance: `0019` if LY-001 runs before CF-001 and CN-001, otherwise after theirs. The orchestrator sets `down_revision` to the head at that moment, and the order of merges is the order of the chain.

## 1. Decisions (accepted by the user on 2026-11-02 as recommended; they are ADR 0019's decisions)

| # | Decision | Default |
| --- | --- | --- |
| L1 | Vocabulary | Bronze, Silver, Gold in the UI and docs; the layer is **derived** from the stage (`STAGE_LAYERS` in `vibesoar_contracts.flows`); stage names unchanged |
| L2 | The `ingest` stage | Kept in the enum for compatibility, refused for new flows (`stage_retired`), shown as Silver. Bronze has no flow stage: it is the connector definitions (ADR 0018) and the intake |
| L3 | `enrich`, `correlate`, `route` | Gold. `enrich` enriches work items (`cmdb-service-context`); `correlate` and `route` stay code and configuration (CF-050), reserved as stages. No Silver signal enrichment in v1 |
| L4 | The Bronze store | On for every intake source except `portal`. Unlinked items 14 days (`VIBESOAR_BRONZE_RETENTION_DAYS`, bounds 1 to 90), linked items as long as their work item (evidence copy), `testing` 2 days. A budget of 2 GiB per source and day (`VIBESOAR_BRONZE_MAX_BYTES_PER_SOURCE_DAY`); beyond it, metadata and hash only. An env setting now; the ADR 0017 domain `layers` (CF-056) later, with owner approval for every widening |
| L5 | What Bronze keeps | Every item committed with its batch, including the items the flow ignored or rejected; never the transport rejects (`transport_schema`, `too_deep`, `oversize`); a held batch when it is finally committed |
| L6 | Classification | The source's **ceiling**, declared in code (`vibesoar_layers.ceilings`; `cid` when undeclared), never lowered; forced row level security; no person reads unlinked rows; `platform_admin` counts only (`bronze_stats()`) |
| L7 | Raw view | `incident_responder` and `analyst_l2`, for linked items of work items they can read with sufficient clearance, masked by need-to-know, every view audited (`bronze.raw_viewed`). Auditors see metadata only. Fallback: no human raw view |
| L8 | Recorded shadow | A shadow run may take its batches from Bronze (the last 7 days, at most 50 batches); recorded batches count toward the gate (N = 3) and are shown as recorded. Offline comparison of ADR 0018 mapping-only changes later |
| L9 | Reprocessing | Only items the PROD version rejected, within retention; requested by a `platform_admin` with a change work item, approved by a `soc_lead` who is not the requester; never a rewrite of stored signals; new signals marked `reprocessed` (late) |
| L10 | What a backend may do | **Storage only** in v1: a Bronze copy and Silver history. Every flow executes in KNOTS; the operational Silver set and Gold always in PostgreSQL. Execution on a lakehouse not offered; revisited only for batch flows that feed no Gold record, with a written risk acceptance |
| L11 | Packaging | `packages/layers-databricks` is an optional workspace package installed only in the image variant `<tag>-lakehouse`; the default and air-gapped images carry no lakehouse code. No Databricks SDK: two REST APIs through the ADR 0018 broker |
| L12 | Cap for an external backend | `confidential`. CID never leaves in v1; `cid` sources stay in the built-in Bronze only. Pseudonymised CID later, as its own design |
| L13 | Hosting | Azure Databricks Premium in **Switzerland North** only; storage in Switzerland (ZRS, or GRS with Switzerland West); VNet injection, secure cluster connectivity, Private Link, public access off; customer-managed keys from the bank's HSM; serverless only with restricted egress verified in the region |
| L14 | Activating a backend | A deployment setting plus an activation in KNOTS: a passing conformance report for that adapter version and configuration hash, a second `platform_admin`, owner approval by `ciso-office`, and the bank's outsourcing assessment (FINMA Circular 2018/3, DORA Art. 28 to 30) recorded on the change work item. Deactivation by any `platform_admin` at once |
| L15 | Databricks as a product | A connector definition (ADR 0018) over the SQL Statement Execution API, `INLINE` results only; hunt templates as named, parameterised statements; UEBA peer baselines as a query kind. No free SQL in v1. A sink (`deliver`) later (LY-050) |
| L16 | Bronze integrity | An hourly seal per source (count and root hash) as an audit record; hash checked on every read; `vs-layers verify` |
| L17 | Direct paths | VS-020 detection and KNOTS Simple Detection get a Bronze **tap** in their poll, with behaviour unchanged and proven so; their alerts link to Bronze by the alert key. Merging them into the signal intake is a later design. UEBA and enrichment queries stay live lookups with the connector version in their lineage |
| L18 | Order and numbering | Y0 to Y2 after ADR 0019 is accepted, independent of CONFIG and CONNECTORS; Y3 after CN-012, CN-020, CN-021 and CF-053 (or K9's resolver). Migrations take the next free number when their issue starts |

> **Note (BD-001, 2026-11-03, the user's decision):** change management is external to KNOTS. Wherever L9 and L14 and the issues below name a change work item, read **justification**: plain text, trimmed, 20 to 2000 characters, no control characters (`justification` on `ReprocessRequest`, `ReprocessRun`, `BackendOwnerApproval`, `BackendActivate`, `LayerBackendActivation`, and on `reprocess_runs` and `layer_backends`, migration 0022). The refusals `change_item_missing` and `change_item_closed` are one, `justification_missing`. The outsourcing assessment (L14) lives in the bank's change management, named in the justification and confirmed for the activation (`BackendFacts.outsourcing_assessment`). No work item is read, created or noted: each step writes one audit record, carrying the justification, and no activity entry. ADR 0019 has the amendment.

## 2. Glossary additions

- **Layer**: Bronze, Silver or Gold, derived from a flow's stage or a store's role (ADR 0019 section 1).
- **Bronze item**: one `ConnectorEvent` as the connector produced it and the intake committed it, with its outcome and the versions that produced and read it (`bronze_events`).
- **Evidence copy**: the Bronze item of a signal linked to a work item, kept as long as the work item (`bronze_evidence`).
- **Seal**: per source and hour, the count and a root hash of the Bronze items, written as an audit record.
- **Source ceiling**: the highest classification a source can deliver; the classification of its Bronze items.
- **Raw view**: an audited, masked read of one linked Bronze item by a role allowed by L7.
- **Recorded shadow**: a shadow run whose batches come from Bronze instead of live polls.
- **Reprocessing**: Bronze items the PROD version rejected, sent again through the intake with the current PROD version, after four-eyes.
- **Layer backend**: where the Bronze copy and Silver history are kept. `builtin` always; one external backend at most.
- **Storage mode, execution mode**: a backend that stores (v1), or one that would also run flows (not offered).
- **Conformance suite**: the executable guarantees every backend must pass for its version and configuration (`vibesoar_layers.conformance`).
- **Shipping, reconciliation, gap**: the asynchronous copy to an external backend; the hourly comparison of the backend's count and hash with the seal; a Bronze item purged locally before it was shipped.
- **Tap**: Bronze recording inside a poll that does not go through the signal intake (L17).

## 3. Issues

Every issue: the acceptance criteria below plus the global definition of done (`CLAUDE.md`). "Owns" includes the module's tests. Reports, logs and API answers carry ids, counts, hashes, source ids, versions, reason codes and field names, never a payload, a title or an entity key that the reader could not already see.

### LY-001 Contracts, migration, policy (wave Y0)

- **Owns:**
  - `packages/contracts/` and `packages/contracts-ts/` (regenerate);
  - one new migration `packages/db/src/vibesoar_db/migrations/versions/00NN_layers.py` (the next free number when it starts, section 0) and `packages/db/src/vibesoar_db/models.py`;
  - `packages/policy/src/vibesoar_policy/engine.py` (only the new rows), `packages/policy/src/vibesoar_policy/layers.py` (new), `packages/policy/src/vibesoar_policy/content_tests.py` (only: recorded batches count in the `shadow` check);
  - `packages/knots-sdk/src/knots/notebook.py` (only `RETIRED_STAGES` and the check);
  - `apps/api/src/vibesoar_api/flows/service.py` (only the `stage_retired` refusal at sync);
  - `apps/api/tests/test_contract_routes.py` (`PENDING_ROUTES`);
  - `docs/adr/0019-*` (status accepted, with the user's answers), `docs/adr/0013-*` (only the amended bullet, ADR 0019 section 3.8), `docs/adr/0015-*` (only a pointer in "Alternatives considered" to ADR 0019 LG9);
  - `docs/glossary.md`.
- **Tasks**
  - [ ] **Contracts**, `vibesoar_contracts.flows`: `FlowLayer`, `STAGE_LAYERS`, `SILVER_STAGES`, `GOLD_STAGES`, `RETIRED_STAGES`; a read-only `layer` on `Flow` and `FlowVersion`.
  - [ ] **Contracts**, `vibesoar_contracts.layers` (new):
    - `LayerStatus` (backend, retention, counts per layer and source, seals, gaps);
    - `BronzeStats`, `BronzeItemMeta`, `BronzeRawItem` (masked payload, hash, times, outcome, versions);
    - `Lineage` (signals with their Bronze state, VS-020 alerts, decisions with `inputRefs`, context sections with `connectorVersion`);
    - `LayerBackend`, `LayerBackendActivation`, `ConformanceReport` (cases, pass or fail, environment, hash), `BackendActivate`, `BackendDeactivate`, `BackendOwnerApproval`;
    - `ReprocessRequest` (flow, window, `reasonCode` from a catalog, `changeTicketId`), `ReprocessRun`, `ReprocessDecision`;
    - `FlowShadowStart` gains an optional `recorded: {from, to}` (at most 7 days, at most 50 batches); `ShadowRun` gains `recorded`, `windowFrom` and `windowTo`.
  - [ ] **Contracts**, other modules: `Decision` gains `inputRefs` (ids only, at most 64); `ContextSection` gains `connectorVersion`; `SignalFlowOrigin` gains `reprocessed`.
  - [ ] **Routes:** every route of ADR 0019 section 10, each one in `PENDING_ROUTES`.
  - [ ] **Migration:**
    - `bronze_events`, range-partitioned by day on `received_at`, primary key `(received_at, id)`, `payload` as `text` with `COMPRESSION lz4`; the content columns insert-only (trigger); `app_rw` may update `shipped_at` only and never deletes; forced row level security (system scope; linked rows through the raw-view setting only, `vibesoar.bronze_raw`);
    - `bronze_evidence` (the work item's RLS), `bronze_seals` (append-only), `bronze_counters`;
    - `layer_backends` (append-only), `layer_conformance_reports`, `layer_shipments`, `reprocess_runs`;
    - the new columns on `shadow_runs`, `signal_flow_origins`, `decisions` and `context_sections`;
    - the functions `bronze_stats(from, to)` (counts, like `signal_stats()`, without system scope) and `bronze_purge(before)` (owner role; copies linked rows to `bronze_evidence`, then detaches and drops whole partitions);
    - 7 daily partitions ahead at migration time.
  - [ ] **Policy:**
    - the rows of ADR 0019 section 10 in `engine.RULES` (`layers.read`, `bronze.raw_read`, `flow.reprocess_request`, `flow.reprocess_approve`, `layers.backend_*`);
    - `vibesoar_policy.layers`: `raw_read_allowed(principal, item)` (role, link, clearance, need-to-know), `reprocess_allowed(requester, approver, facts)`, `backend_activation_allowed(subject, facts)` (report for the version and configuration hash, second admin, owner approval, change item), `deactivate_allowed`;
    - `content_tests`: recorded batches count toward `shadow`, and the gate lists them as recorded (L8). Pure functions, like `promotion_allowed`.
- **Acceptance criteria**
  - [ ] `openapi.json` and the generated client are up to date; every new schema has a valid and an invalid fixture test; a test fails if a `FlowStage` has no layer
  - [ ] Migration up and down on a scratch database; `app_rw` cannot update a content column of `bronze_events` or delete a row, cannot write `bronze_seals` or `layer_backends` except by insert, and cannot drop a partition (tests); `bronze_purge` keeps linked rows in `bronze_evidence` (test)
  - [ ] Policy tests: `platform_admin` and `auditor` never get `raw_read_allowed`; an unlinked item is never readable; the requester cannot approve their reprocess; an activation without a matching report, without owner approval or by the requester is refused; a recorded shadow batch counts, a recorded batch older than 7 days does not
  - [ ] The sync refuses a new flow with `stage: ingest` (`stage_retired`), and `make flow-test` names it; no other behaviour changes: the full `make check` passes unchanged

### LY-010 The layers package and the built-in Bronze store (wave Y1a, nothing calls it yet)

- **Owns:** `packages/layers/` (new workspace package `vibesoar-layers`, import `vibesoar_layers`, with `README.md`), its entry in the root `pyproject.toml` workspace members, and `uv.lock`
- **Tasks**
  - [ ] **`backend.py`:** the protocols of ADR 0019 section 5.2 (`LayerBackend`, `BackendCapability` without `FLOW_EXECUTE`, `BronzeRow`, `BronzeBatch`, `Window`, `ShipReport`, `Reconciliation`, `PurgeReport`, `BackendHealth`), frozen and typed.
  - [ ] **`bronze.py`:**
    - `canonical(payload) -> bytes` (UTF-8, sorted keys, no insignificant whitespace) and its SHA-256;
    - `BronzeWriter.write(session, rows)`, a multi-row insert in the caller's transaction that de-duplicates by id within the batch and applies the byte budget per source and UTC day (`payload_dropped: budget`, counted);
    - `read_batches(session, source, window, limit)`, which re-hashes every row and checks it against its seal once the hour is sealed (`bronze_integrity`);
    - the `bronze_counters` upsert.
  - [ ] **`seals.py`:** `seal_hour(session, source, hour)`: count and SHA-256 over the ordered `(id, payload_sha256)` pairs; a `bronze_seals` row and one `bronze.sealed` outbox event (one audit record), idempotent per source and hour; `verify(session, from, to)`.
  - [ ] **`retention.py`:** partition creation 7 days ahead; `purge(before)` through `bronze_purge` with the evidence copy; `testing` rows after 2 days; one `bronze.purged` event per source and day (counts only).
  - [ ] **`ceilings.py`:** the source ceilings (`dlp-gateway` and `report-phishing` `cid`; `sentinel`, `defender-xdr`, `defender-office`, `entra-id-protection`, `fortianalyzer` `confidential`; undeclared `cid`), and the excluded source `portal`.
  - [ ] **`export.py`:** the export schema of ADR 0019 section 6.2 as a model, with the cap check (LG8).
  - [ ] **`builtin.py`:** `BuiltinBackend`, the reference: always active, no copy, local `read_batches` and `purge`.
  - [ ] **`settings.py`:** `VIBESOAR_BRONZE_ENABLED` (default `false` until LY-011), `..._RETENTION_DAYS` (14, bounds 1 to 90), `..._MAX_BYTES_PER_SOURCE_DAY` (2 GiB), each refused outside its bounds at start.
- **Acceptance criteria**
  - [ ] Database tests as `app_rw` under RLS: write and read back, hash equal; a second write of the same id in one batch is stored once; the budget drops payloads and keeps metadata; a tampered payload (SQL as the owner, in the test) fails `read_batches` and `verify`; the purge copies linked rows and drops the partition; `testing` rows go after 2 days
  - [ ] No payload, title or entity key in any log line or exception message (log capture over every test); mypy strict, no `Any`

### LY-011 The intake writes Bronze (wave Y1b, slot 1)

- **Owns:**
  - `apps/worker/src/vibesoar_worker/signals/intake.py`, `store.py`, `retention.py`, `tasks.py`, `backfill.py`, `README.md` (not `phishing_triage.py`);
  - `apps/worker/src/vibesoar_worker/flows/normaliser.py` (only: expose the flow version of the run that decided a batch);
  - `apps/worker/src/vibesoar_worker/canary/` (only the step `bronze_recorded` and the definitions' new step);
  - `apps/worker/tests/signal_intake/` (new modules only, existing ones unchanged).
- **Tasks**
  - [ ] **The write.** In `SignalIntake.ingest`, inside the transaction that stores the signals and the cursor, one `BronzeWriter.write` with the batch's committed items (L5): the outcome per item, its reason code, the flow version or `builtin`, the connector version and the request name when the connector reports them (`null` until CN-014), the source ceiling, and `testing` from the canary classification. `portal` is skipped. A held batch writes nothing.
  - [ ] **`reprocessed`.** A keyword on `ingest` for LY-020: it marks origins `reprocessed`, never writes Bronze again, and never changes the cursor.
  - [ ] **Tasks:**
    - `vibesoar.layers.seal`, hourly at minute 7, for the hour before last, per source;
    - `vibesoar.layers.partitions`, daily;
    - the daily purge also runs the Bronze purge (`signals/retention.py`).

    Each task has its lock and queueing lock.
  - [ ] **Backfill.** `vs-signals backfill` writes Bronze only for its last 14 days (the retention), so the demo has replayable history.
  - [ ] **Canary.** The step `bronze_recorded`: the canary's injected item is in Bronze with the hash of what the intake read, and sealed in the next seal run (checked by the scheduled canary only).
  - [ ] **Metrics:** `knots_bronze_rows_total{source,outcome}`, `knots_bronze_bytes_total{source}`, `knots_bronze_dropped_total{source,reason}`, `knots_bronze_write_seconds`.
  - [ ] **Default.** `VIBESOAR_BRONZE_ENABLED=true` after this issue; `false` is a deployment setting for an emergency, and `/readyz` reports `bronze_disabled` as a warning.
- **Acceptance criteria**
  - [ ] Every existing test of `apps/worker/tests/signal_intake/` (including `test_review.py`), `apps/worker/tests/flow_runs/` and `apps/worker/tests/detection/` passes **unchanged**
  - [ ] **Equivalence:** the same batches with Bronze on and off give identical `signals`, `signal_intake_counters`, `signal_source_cursors`, `signal_flow_origins` and work items, row for row (a new test over the intake's own fixtures, malformed and future items included)
  - [ ] Bronze holds exactly the committed items: a held batch is absent, a transport reject is absent, a flow-rejected item is present with its reason; a re-read is not stored twice in one partition (tests)
  - [ ] **Latency:** a benchmark test on the scratch database shows at most +50 ms (p95) for a batch of 500 items of 3 KiB and at most +200 ms at 2,000 items, against the same batch with Bronze off
  - [ ] On the isolated stack, a live reset gives the same work item ids and sources dashboard as before, the canary passes with `bronze_recorded`, and `vs-layers verify` (LY-022, or the package's verify function until then) reports every sealed hour intact

### LY-012 Lineage and the raw view (wave Y1b, parallel to LY-011)

- **Owns:**
  - `apps/api/src/vibesoar_api/lineage/` (new: `GET /tickets/{ticketId}/lineage`, `GET /signals/{signalId}/raw`, `README.md`);
  - `apps/worker/src/vibesoar_worker/flows/decisions.py` (only: `input_refs` filled at `request()`);
  - `apps/worker/src/vibesoar_worker/enrichment/store.py` (only: `connector_version` on sections, `null` for code connectors).
- **Tasks**
  - [ ] **`input_refs`.** At `decisions.request`, the subject plus every `<kind>:<key>` id found in the decision context (the same extraction as the run scope in `flows/lookups.py`), de-duplicated, at most 64, ids only. No capability changes.
  - [ ] **The lineage route.** Under the caller's row level security, one query per kind: the work item's signals with their source, flow version and `reprocessed`; the Bronze state of each (`recorded`, `sealed`, `retained until`, `expired before the link`, `not recorded`) from `bronze_events`, `bronze_evidence` and `bronze_seals` through a security-definer function that returns metadata only; the VS-020 alert keys from the outbox events, with their Bronze state once LY-023 is merged; decisions with version or fallback and `inputRefs`; context sections with source, connector version and fetch time.
  - [ ] **The raw view.** `vibesoar_policy.layers.raw_read_allowed`; the payload is masked by the existing need-to-know rules (`masking.py`, `need_to_know.py`), the hash is checked (LG5), and one `bronze.raw_viewed` audit record is written per view (the sensitive read of NFR-06). The answer has `Cache-Control: no-store`.
- **Acceptance criteria**
  - [ ] API tests for every role: `analyst_l2` and `incident_responder` read the raw item of a linked signal of a work item they can read; `analyst_l1`, `platform_admin`, `auditor` and `soc_lead` get 403; an unlinked or cross-classification item answers 404, never 403 (no oracle); every successful view writes exactly one audit record
  - [ ] The lineage of `SEC-INC-48213` after a live reset (scratch database with the demo seed) lists its signals and decisions with versions; a history signal shows `not recorded`; the answer carries no payload or title the work item does not already show (a test over every field)
  - [ ] Every decision written in the existing decision tests has `inputRefs` with its subject; the existing tests of `flow_runs` and `enrichment` pass unchanged

### LY-020 Recorded shadow and reprocessing (wave Y2)

- **Owns:**
  - `apps/worker/src/vibesoar_worker/flows/shadow.py` (only: batches from Bronze), `flows/replay.py` (new), `flows/reprocess.py` (new), `flows/tasks.py` (only the reprocess task), `flows/README.md` (the two new sections);
  - `apps/api/src/vibesoar_api/flows/` (only: the `recorded` window of `startFlowShadowRun`, the reprocess routes).
- **Tasks**
  - [ ] **Recorded shadow.** `startFlowShadowRun` with `recorded: {from, to}` reads the window's batches through the backend's `read_batches` (built-in now, external later), re-hashed (LG5). It runs **both** the PROD version and the candidate on each batch in the sandbox, with PROD's parameters, no lookups and PROD's cap, compares, drops the output, and stores counts and field names in `shadow_runs` with `recorded: true`. The PROD-expense rules of `shadow.py` apply unchanged. `flow.replay_started` and `flow.replay_finished` are audited with the window and counts.
  - [ ] **Reprocessing.**
    - The request route: a platform admin names the flow, the window, a reason code and the change work item. It is refused unless the flow's PROD version is newer than the one that rejected the items.
    - The approval route: a SOC lead who is not the requester approves or rejects.
    - The task reads the window's `rejected` items, hashes checked, and hands them to `SignalIntake.ingest(..., reprocessed=True)` in batches of `MAX_BATCH`.
    - Counts go to `reprocess_runs`. Each step writes an audit record and a system note on the change work item.
- **Acceptance criteria**
  - [ ] A recorded shadow of an unchanged candidate over the demo's Bronze reports 100 % `same`; the SM-001 style change (the sample's threshold) reports `changed` with the field name; a run never writes a signal, an entity or a work item (a test counts PROD rows); the gate counts recorded batches and shows them as recorded
  - [ ] A version that rejected items (a test flow that rejects one kind), then a fixed version, then reprocessing stores exactly the previously rejected items once; a second reprocess of the same window stores nothing; the requester cannot approve; nothing outside the window or retention is touched (tests)
  - [ ] A tampered Bronze row stops the replay with `bronze_integrity` and an audit record (test)

### LY-021 UI: layers everywhere (wave Y2, slot 2; starts as the first Y2 issue finishes)

- **Owns:** `apps/web/src/layers/` (new: Admin → Layers), `apps/web/src/flows/` (only: bands by layer, layer labels, counts per layer on the flow page, the recorded window in the shadow dialog, reprocess request and approval), `apps/web/src/admin/` (only: the menu entry, the topology's three bands), `apps/web/src/ticket/` (only: the Lineage panel and the raw view dialog), `apps/web/src/i18n/` (the new keys)
- **Tasks**
  - [ ] **Admin → Flows** in three bands, as in ADR 0019 section 2:
    - *Bronze*: the sources with their Bronze counts, and a link to the connector once CN-030 exists;
    - *Silver*;
    - *Gold*.

    Each flow is labelled "Silver · normalise", for example; the label is derived from the API's `layer`, never from the stage in the client.
  - [ ] **The flow page:** input and output layer; counts per layer for 24 h; the shadow dialog's optional recorded window (at most 7 days); "Reprocess rejected items" for platform admins, with the approval for SOC leads.
  - [ ] **Topology:** three bands left to right, the same nodes, ids checked before they become links (GP-013 rule).
  - [ ] **Lineage panel** on a work item, as in ADR 0019 section 4; the "Raw item" button only when the API says the caller may; the raw view as preformatted text, never rendered HTML, with masked fields marked.
  - [ ] **Admin → Layers:** backend, retention, Bronze volume per source and day, seals verified, evidence copies, drops, and, with an external backend, shipping lag, gaps, the conformance report and the activation history with deactivate.
- **Acceptance criteria**
  - [ ] Vitest for every page and panel, a11y tests, all strings in the catalog, every response validated with the generated zod schemas; the auditor sees no mutating control and no raw button; `analyst_l1` sees the Lineage panel without the raw button
  - [ ] An XSS test: a payload with markup and bidirectional characters renders as inert text in the raw view
  - [ ] On the isolated stack after LY-011, LY-012 and LY-020 are merged: `SEC-INC-48213` shows its lineage, `rkeller` (L2 and incident responder) opens a raw item and the audit trail has it, and Admin → Flows shows the three bands

### LY-022 Conformance suite, `vs-layers` and backend activation (wave Y2)

- **Owns:**
  - `packages/layers/src/vibesoar_layers/conformance/` (new) and `packages/layers/src/vibesoar_layers/cli.py` (new; after LY-010 is merged), plus the `vs-layers` script entry in `packages/layers/pyproject.toml`;
  - `apps/api/src/vibesoar_api/layers/` (new: `GET /layers`, `/layers/bronze/stats`, `/layers/backends`, conformance upload, owner approval, activate, deactivate);
  - `apps/worker/src/vibesoar_worker/layers/` (new: the backend loader from `layer_backends`, polled at most every 5 s, and the `ship` and `reconcile` tasks, which do nothing for `builtin`).
- **Tasks**
  - [ ] **The suite**, every case of ADR 0019 section 5.3, parametrised by backend; `builtin` runs in `make check`.
  - [ ] **`vs-layers`:**
    - `verify --from --to`: the seals;
    - `conformance --backend <id>`: a report signed with the deployment's checkpoint key (ADR 0006), holding the cases, the adapter version and the configuration hash;
    - `stats`;
    - `decommission --backend <id>`: the final purge statements and an empty count, as evidence.
  - [ ] **Activation (LG11).** Upload a report, owner approval by an `approver` of `VIBESOAR_CONFIG_OWNER_GROUP` (not the requester), activation by another `platform_admin` naming the change work item, deactivation by any `platform_admin` at once. Each step is one audit record and one system note on the change work item.
  - [ ] **The loader.** It loads the active external backend in every worker process (at most one). If the adapter package is missing or its version differs from the report, it does not load (fail closed): `/readyz` warns `layers_backend_unavailable`, and the hot path is unaffected.
- **Acceptance criteria**
  - [ ] The suite passes for `builtin`; a deliberately broken fake backend (a test double that keeps purged rows, or ships a `cid` row) fails exactly the right cases
  - [ ] API tests: activation refused without a report for the exact version and configuration hash, without owner approval, by the requester, or without a change item; deactivation is immediate and audited; every mutating route writes one audit record and one system note; readers see counts only
  - [ ] `vs-layers verify` detects a tampered row and an altered seal (tests)

### LY-023 A Bronze tap for detection's direct paths (wave Y2, slot 3)

- **Owns:** `apps/worker/src/vibesoar_worker/detection/service.py` and `detection/simple.py` (only the tap), `detection/README.md` (one section), `apps/worker/tests/detection/` (new modules only)
- **Tasks**
  - [ ] In the VS-020 provider poll and in KNOTS Simple Detection's read of its log sources, the fetched items are written to Bronze in the transaction that handles them, through `BronzeWriter`. Outcome `emitted` for an alert, `ignored` for another kind, `rejected` with the reason for an invalid payload; step `builtin:detection`. The id comes from the same key as the alert (`provider:externalId`).
  - [ ] Nothing else changes: no new signal, no change to correlation, routing or the events.
- **Acceptance criteria**
  - [ ] Every existing test of `apps/worker/tests/detection/` passes unchanged; an equivalence test gives the same incidents, outbox events and entities with the tap on and off
  - [ ] On the isolated stack, the `LAPTOP-ZH-0412` incident's lineage shows its Defender alert with Bronze state `recorded`; the detection latency of the simulator story is unchanged (within one poll)

### LY-030 Mock world: a Databricks model (wave Y3a)

- **Owns:**
  - `apps/mockworld/` (additive: the Databricks routes, per tenant);
  - `packages/connectors-mock/src/vibesoar_connectors_mock/databricks.py` (new: the in-process model);
  - `packages/connectors-mock/src/vibesoar_connectors_mock/remote/wire.py` (server side only: the `databricks-lakehouse` profile).
- **Tasks**
  - [ ] **The Files API:** `PUT` and `GET` on `/api/2.0/fs/files/Volumes/<catalog>/<schema>/<volume>/<path>` into an in-memory volume per tenant, with sizes capped.
  - [ ] **The Statement Execution API:** `POST /api/2.0/sql/statements`, `GET .../{id}` and the result chunks, `INLINE` and `JSON_ARRAY` only (`EXTERNAL_LINKS` answers 400). It is **not** a SQL engine: it answers only the statements registered by name (the adapter's reconciliation and replay reads, the definition's hunt and baseline templates), matched exactly after whitespace normalisation, with typed named parameters, over in-memory tables.
  - [ ] **A modelled ingest job.** It loads landed files into `bronze.events` on a world clock, with a fault switch (delay, drop a file, alter a row) for the conformance and reconciliation tests.
  - [ ] **OAuth M2M:** the token route for the tenant's service principal, the token checked per request through the dev secrets, as for the other products.
  - [ ] **The digest route** of CN-022 for the new tables (per-object hashes, never values).
- **Acceptance criteria**
  - [ ] Route tests: an unregistered statement answers 400 without echoing it; another tenant's volume is unreachable; a token of another product is refused; `EXTERNAL_LINKS` is refused
  - [ ] The fault switch alters exactly one row, which LY-031's reconciliation must catch (a shared fixture)

### LY-031 The Databricks backend adapter (wave Y3b, slot 4)

- **Owns:**
  - `packages/layers-databricks/` (new, optional workspace package `vibesoar-layers-databricks`, with `README.md`) and its root `pyproject.toml` entry as an optional dependency group, plus `uv.lock`;
  - `infra/docker/backend.Dockerfile` (only: a build argument `KNOTS_LAKEHOUSE` that installs the group, default off; the image variant `<tag>-lakehouse`);
  - `apps/worker/src/vibesoar_worker/canary/` (only the step `bronze_shipped`).
- **Tasks**
  - [ ] **`DatabricksBackend`**, implementing `LayerBackend` with `BRONZE_COPY`, `BRONZE_READ` and `SILVER_HISTORY`. Every call goes through a connector instance and its `RequestBroker` (ADR 0018 CG1 to CG5; LG12): no Databricks SDK, no driver, no new HTTP client. The named requests are code-defined, never content, because shipping is the platform's own data path.
  - [ ] **`ship`:** gzipped NDJSON of the export schema (LG8, cap from the instance, default `confidential`), at most 64 MiB per file, named `<first id>-<last id>-<sha256>.ndjson.gz`, uploaded with the Files API, recorded in `layer_shipments`; `shipped_at` set only after success; retries with backoff.
  - [ ] **`reconcile`:** one registered statement per sealed hour and source, comparing count and hash with the seal (`layers.reconciliation_mismatch`).
  - [ ] **`read_batches`:** for replay beyond local retention, rows re-hashed against their seals.
  - [ ] **`export_silver`:** signals at or below the cap without `ticket_id`, and daily entity snapshots without restricted attributes.
  - [ ] **`purge` check:** the `purge_effective` probe.
  - [ ] **Gaps:** the local purge counts rows that were never shipped as gaps (`layers.gap_recorded`).
  - [ ] **The canary step `bronze_shipped`:** the canary item is shipped within the ship interval plus 2 minutes; a failure marks the backend `degraded` on Admin → Layers, never a flow.
- **Acceptance criteria**
  - [ ] The conformance suite passes against the mock world's model in `make check` (`databricks` parametrisation); with the mock world down, the intake's timings and stored rows are unchanged and the spool grows; after the local purge the unshipped rows are counted as gaps (tests)
  - [ ] A `cid` row is refused before any request; only export-schema columns leave (a recording transport over the whole suite); the token never appears in a log, an exception or a `repr` (tests with `leak_secret`)
  - [ ] The default image contains no `vibesoar_layers_databricks` (a CI check over the image's installed packages); the variant passes the SBOM, licence and audit jobs (NFR-10)
  - [ ] On the isolated stack, after an activation with owner approval by `sbrunner` and a second admin: the canary's item arrives in the model's `bronze.events`, reconciliation is clean, and the altered-row fault is caught

### LY-032 Databricks as an integrated product (wave Y3b, slot 5)

- **Owns:**
  - `connectors/databricks-lakehouse/` (new definition, fixtures, scenarios, `README.md`);
  - `packages/connector-sdk/src/vibesoar_connector_sdk/kinds/lakehouse.py` (new: query kinds `lakehouse.hunt` and `ueba.peer_baseline` with their params and result models);
  - `packages/connector-sdk/src/vibesoar_connector_sdk/plan.py` and `broker/` (only: the paging strategy `statement_chunks`, after CN-012 is merged);
  - `packages/connector-sdk/src/vibesoar_connector_sdk/content/` (only: the template check for `statement` bodies);
  - `apps/worker/src/vibesoar_worker/ueba/collect.py` (only: the optional peer baseline source);
  - `apps/api/src/vibesoar_api/lakehouse_hunts/` (new: `POST /tickets/{ticketId}/lakehouse-hunts`);
  - `apps/web/src/ticket/` (only: the hunt section) and `apps/web/src/i18n/` (its keys).

  The contracts of the hunt route are a `[CONTRACT]` commit by the orchestrator before this issue starts: `LakehouseHuntRequest` (template id, typed params) and `LakehouseHuntResult` (rows of the kind's result model, `truncated`).
- **Tasks**
  - [ ] **The definition** (ADR 0018 format):
    - the requests to the Statement Execution API;
    - each hunt template as a named statement with named parameters;
    - `INLINE` and `JSON_ARRAY`;
    - `statement_chunks` paging, same origin and path (CG3);
    - limits below the ceilings.

    The sync refuses a template that is not exactly one `SELECT` over the catalog's views, contains `;`, or interpolates anything but named parameters.
  - [ ] **The templates:** two to start. "Sign-ins of a user in a window" and "proxy hits to an IP in a window" return entity ids, times and counts only. Plus `ueba.peer_baseline` per peer group (counts and percentiles).
  - [ ] **The hunt route:** for `incident_responder` and `analyst_l2` on a `SEC-INC` or `SEC-HUN` work item they can read; the result is validated against the kind (CG8) and stored as a context section of the work item; one audit record and one system note per hunt; rate limited.
  - [ ] **UEBA:** with `ueba.peer_baseline` named in the UEBA step provider, the collector uses it for the peers' baselines, and the factor says which source was used; without it, nothing changes.
- **Acceptance criteria**
  - [ ] The definition passes CN-011's guardrail suite, CN-022's replay tests and generated checks (every statement is a read: purity against the model), and its scenarios; it is promoted through the ADR 0018 life cycle on the isolated stack (`admin1` authors, `admin2` promotes, `sbrunner` approves as owner)
  - [ ] A template with `;`, a second statement, a literal value or a table outside the views is refused at sync with its path (tests); an analyst cannot send SQL through any route (a test over the API)
  - [ ] The UEBA tests pass unchanged without the source; with it, the baseline factor names the lakehouse as its source

### LY-033 Reference infrastructure and the outsourcing facts (wave Y3a, parallel to LY-030; documentation and offline-checked code only)

- **Owns:**
  - `infra/lakehouse/databricks/` (new): Terraform for the workspace settings, Unity Catalog, schemas, volume, tables, grants, service principals, cluster policy, jobs and network; the providers `databricks/databricks` and `hashicorp/azurerm` pinned with `.terraform.lock.hcl`; the SQL of the tables; the reference ingest, retention and optimise job code; `README.md` with the operator's steps;
  - `docs/lakehouse/outsourcing-facts.md` (new): the facts a bank needs for its FINMA Circular 2018/3 and DORA Art. 28 to 30 assessment;
  - `docs/lakehouse/measurements.md` (new): the protocol for the measurements in a real workspace;
  - `.gitlab-ci.yml` (only a job `lakehouse:terraform-validate`, which runs `terraform fmt -check` and `validate` where the provider mirror is reachable, and is skipped, never silently passed, where it is not).
- **Tasks**
  - [ ] **Terraform** exactly as ADR 0019 section 6.1:
    - region `switzerlandnorth`; Premium; VNet injection; secure cluster connectivity; Private Link front end and back end; public network access off;
    - ADLS Gen2 with private endpoint, ZRS or GRS; customer-managed keys from a Key Vault Managed HSM;
    - catalogs `knots_prod` and `knots_test`; the three principals with exactly their grants;
    - Delta table properties; the cluster policy; jobs from a pinned commit;
    - audit log delivery to the bank's SIEM;
    - no personal access tokens.

    Variables only; no real names, subscription ids or tenants.
  - [ ] **The outsourcing facts:** what data (the export schema, the cap, no CID), where (region, storage, keys), who can access (principals, grants, the provider's support access to be confirmed), how KNOTS monitors it (conformance, reconciliation, canaries), what happens in an outage (nothing operational), and the exit (deactivate, decommission evidence). Also the questions the bank must answer itself: audit and inspection rights for the bank, its audit firm and FINMA; sub-outsourcing; the control plane's location; concentration with other services on the same provider; the DORA register entry.
  - [ ] **The measurement protocol:**
    - ship lag;
    - ingest job lag;
    - SQL warehouse cold start;
    - reconciliation duration;
    - for completeness only, a streaming normalise round trip, to back ADR 0019 section 6.4;
    - whether serverless egress control and the needed features are available in Switzerland North.

    Each with the method and a results table for the user to fill.
- **Acceptance criteria**
  - [ ] `terraform fmt -check` passes; `validate` passes where the mirror is reachable; a test over `infra/lakehouse/` finds no real identifiers and only `.example` domains and documentation ranges
  - [ ] The grants in Terraform equal the conformance suite's expectations (a test compares the two lists); the README names every value the bank must decide

### LY-040 End to end, security review, threat model (wave Y4, slot 6)

- **Owns:**
  - `e2e/tests/` (new spec files);
  - `docs/threat-model.md` (a new section 16 "Layers, the Bronze store and the lakehouse backend", rows LY-T1 to LY-T16 from ADR 0019);
  - `docs/runbook.md` (a new section "Layers": retention and the budget, seals and `vs-layers verify`, reprocessing, the emergency switch `VIBESOAR_BRONZE_ENABLED=false`, activation and deactivation of a backend, decommission, encryption at rest for `bronze_events`, separate DBA duties);
  - `docs/customer-demos.md` and `docs/demo-script.md` (one demo step);
  - `LAYERS_SUMMARY.md`.
- **Tasks**
  - [ ] **e2e:**
    - Admin → Flows in three bands; `defender-xdr` with its counts per layer;
    - the lineage of `SEC-INC-48213` down to its Bronze items, and the raw view by `rkeller` (audited) but not by `avogel` (L1) or `admin1`;
    - a recorded shadow of a `defender-xdr` candidate promoted with recorded batches;
    - a reprocess requested by `admin1` and approved by `pfrei`;
    - the mock world backend activated with `sbrunner`'s owner approval, the canary's `bronze_shipped`, deactivated by `admin2`;
    - `vs-layers verify` clean.
  - [ ] **The security review** of the new surface (the Bronze store and its RLS, the raw view, seals and purge, replay and reprocessing, the adapter and its egress, the hunt templates, the activation), with no open High or Medium.
  - [ ] **Demo step:** "where this incident came from": the lineage panel, the raw Defender alert, its seal, and the same alert on the lakehouse (mock world), without client data.
- **Acceptance criteria**
  - [ ] The e2e specs pass on the isolated stack after a live reset; `vs-audit verify` and `vs-layers verify` are OK; every `bronze.*` and `layers.*` event is in the audit trail
  - [ ] Every threat model row LY-T1 to LY-T16 names a test for each mitigation

### Later (outlined only; a later run)

- **LY-050 A sink.** A connector protocol method `deliver(batch)` with an export schema in code, a cap per instance and counts audited. The first export: closed work items and dispositions without CID, for the bank's management reporting. A new kind of egress, reviewed on its own (L15).
- **LY-051 Pseudonymised CID** for an external backend: keyed hashes of entity keys with a key held by the bank, payloads dropped, and a re-identification path only inside KNOTS (L12).
- **LY-052 Merge the direct paths** of VS-020 and KNOTS Simple Detection into the signal intake (L17), with a design for which alerts open incidents.
- **LY-053 A second built-in backend** on an S3-compatible object store for banks that want Bronze outside the database, behind the same interface and suite.
- **LY-054 Execution mode** re-evaluated, only if a bank asks, only for batch flows that feed no Gold record, with a written risk acceptance (L10).

## 4. After the issues

1. **E2E on an isolated stack:** full reset, the e2e suite with the new specs, `demo-play` with 0 failed.
2. **knots-test:** push and deploy with the homelab kit, then run the demo step once.
3. **knots-prod:** propose the tag; deploy only after the user says so.
4. **Real workspace (the user, optional):** if the user wants evidence beyond the mock world, they run `infra/lakehouse/databricks/` in a subscription of their own in Switzerland North, run `vs-layers conformance --backend databricks` and the protocol of `docs/lakehouse/measurements.md`, and fill in its results. Agents do not do this step.
5. Write `LAYERS_SUMMARY.md`.

## 5. Waves

| Wave | Issues | Why |
| --- | --- | --- |
| Y0 | LY-001 | Contracts, migration, policy, ADR 0019 accepted, ADR 0013 amended. One agent |
| Y1a | LY-010 | The package and the built-in store; everything after it builds on them. Nothing calls it yet |
| Y1b | LY-011, LY-012 | The intake writes Bronze (with the equivalence proof), and lineage with the raw view, in parallel (disjoint paths) |
| Y2 | LY-020, LY-022, LY-023, then LY-021 | Recorded shadow and reprocessing, the conformance suite and activation, the detection tap; the UI starts as the first of them finishes (at most 4 agents) |
| Y3a | LY-030, LY-033 | After CN-012, CN-020, CN-021 and CF-053 (L18): the mock world's Databricks model, and the reference infrastructure, in parallel |
| Y3b | LY-031, LY-032 | The backend adapter and the product connector, in parallel, both on LY-030 |
| Y4 | LY-040 | End to end, review, threat model, runbook |

13 issues, plus 5 outlined for later. No two issues own the same path, with three sequenced exceptions that start only after the earlier one is merged:

- LY-022 adds new folders to LY-010's package;
- LY-011 and LY-031 both touch `apps/worker/src/vibesoar_worker/canary/`, each with its own step;
- LY-021 and LY-032 both touch `apps/web/src/ticket/` and `apps/web/src/i18n/`, each with its own section and keys.

LY-011 and LY-012 work in the same worker package but on different files (`signals/*` except `phishing_triage.py`, and `flows/decisions.py` and `enrichment/store.py`).

## 6. Changes needed elsewhere (not owned here; for the orchestrator and the other backlogs)

- **`CONFIG_BACKLOG.md`:**
  - add **CF-056 `layers`** under "Later": retention days within the bounds, Bronze per source, the per-source budget, an external backend's cap and shipped sources; owner approval by `ciso-office` for every widening; LG6 to LG8 stay code;
  - CF-001's migration name `0018_config.py` must become the next free number (it clashes with `0018_topology_counts.py`).
- **`CONNECTORS_BACKLOG.md`:**
  - CN-010's `PagingStrategy` will gain `statement_chunks` (added by LY-032 after CN-012);
  - CN-021's read shadow may later offer an offline comparison over recorded Bronze payloads for mapping-only changes (ADR 0019 section 9);
  - CN-014 and CN-021 should hand the connector version and request name to the intake, so that `bronze_events.connector_version` is filled.
- **`docs/threat-model.md`:** section 16 is reserved for LY-040 (section 14 is CF-040's, section 15 is CN-040's).
- **`GAPS_BACKLOG.md`:** GP-015's checkboxes, ticked by the orchestrator at merge.
