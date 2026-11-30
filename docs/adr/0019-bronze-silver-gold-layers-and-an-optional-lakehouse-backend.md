# ADR 0019: Bronze, Silver, Gold layers and an optional lakehouse backend

- Status: accepted (2026-11-02, the user accepted every open decision as recommended); the change work item of L9 and L14 amended 2026-11-03 (BD-001, see "Amendment" below)
- Amended by: ADR 0021 (accepted 2026-11-05, `docs/adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md`). The bands of section 2 become per capability. In ADR 0021 "seal" is the broker's per-item write into Bronze before a notebook sees it; the hourly root hash of this ADR is the "hourly seal" (`docs/history/notebooks/NOTEBOOKS_BACKLOG.md` ND3, ND4)
- Date: 2026-11-02
- Decided in: `docs/history/gaps/GAPS_BACKLOG.md`, GP-015 (design only); the user's open decisions are at the end
- To be implemented in: `docs/history/layers/LAYERS_BACKLOG.md` (LY-001 to LY-040)
- Builds on: ADR 0011 (flows, the sandbox, four-eyes promotion), ADR 0013 (inventory and the signal store), ADR 0015 (scenarios, shadow runs, canaries, rollback), ADR 0016 (decision flows), ADR 0017 (configuration as versioned content), ADR 0018 (connectors and actions as versioned content), ADR 0006 (signed audit checkpoints)
- Amends (accepted 2026-11-02; LY-001 wrote the first two into those ADRs, the other two come with CF-056 and a later ADR 0018 issue):
  - ADR 0013, "Signals as their own store": the last bullet ("The SIEM stays the system of record for raw events") gets the text of section 3.8 below;
  - ADR 0015, "Alternatives considered", "Replaying PROD records into TEST": still rejected; a replay is a shadow run over recorded batches (section 3.7), never a TEST tenant with PROD data;
  - ADR 0017, section 7: a new domain `layers` (proposed CF-056, section 9);
  - ADR 0018, section 5, step 5: a mapping-only change may also be compared over recorded Bronze payloads (section 9).

## Amendment (2026-11-03, BD-001): a mandatory justification instead of a change work item

As ADR 0017 C7 (same date): change management is external to KNOTS, and a platform admin reads no work item. Wherever L9 and L14 named a change work item, a **justification** is required instead (plain text, trimmed, 20 to 2000 characters, no control characters; `vibesoar_contracts.config.Justification`): a reprocess request (`ReprocessRequest`, stored on `reprocess_runs.justification` and checked again when a SOC lead approves), the owner approval of a backend (`BackendOwnerApproval`) and its activation (`BackendActivate`, stored on `layer_backends.justification`); a deactivation may give one. The refusals `change_item_missing` and `change_item_closed` are now one, `justification_missing`; nothing else in the rules changes. The bank's outsourcing assessment (L14) is recorded in the bank's change management, named in the justification and confirmed for the activation (`vibesoar_policy.layers.BackendFacts.outsourcing_assessment`, refusal `outsourcing_assessment_missing` as before). **No work item is read, created or noted**: requests, approvals, activations and deactivations each write exactly one audit record (carrying the justification) and no activity entry, which answers the global "one activity entry" rule for these admin life cycles.

The sections below are updated to match.

## Context

On 2026-11-02 the user asked for the flows to be structured as a **medallion architecture**:

- **Bronze**: what the connectors fetch, raw;
- **Silver**: normalised;
- **Gold**: curated, and the alerts.

The user is also considering **Databricks**, possibly Azure Databricks, as the backend for all flows. We agreed on these points the same day:

- KNOTS adopts the layers.
- KNOTS keeps the **operational Gold layer** (work items, actions, approvals, audit) in PostgreSQL.
- Bronze and Silver get a **pluggable backend**. The default is built in, on PostgreSQL. Databricks is optional, for customers who already run a lakehouse.
- Otherwise Databricks is integrated like any other product: through a connector, as a source or a sink. It is never required.

The reasons:

- NFR-01: self-hosted and air-gap capable;
- NFR-02: data residency;
- the FINMA outsourcing rules and DORA's third-party risk rules;
- the guarantees of the flows (a sandbox without network or secrets, the 100 % coverage gate, four-eyes promotion, shadow runs, canaries). Any lakehouse backend would have to meet them again.

The rough mapping given to the user was this: Bronze = `ingest`, Silver = `normalise` and `enrich`, Gold = `correlate`, `route`, `detect`, `score`, `triage` and `assess`. Reading the code corrects it in several places. Each finding below shapes the design:

1. **`ingest` is not Bronze.** In code, `ingest` and `normalise` are one slot:
   - `SOURCE_STAGES` in `apps/worker/src/vibesoar_worker/flows/normaliser.py`;
   - `SOURCE_SLOT` in `apps/api/src/vibesoar_api/flows/service.py`: "the intake runs one flow per source".

   A flow of either stage gets a batch of `ConnectorEvent`s and emits `SignalRecord`s, so both turn Bronze into Silver. No flow in `flows/` uses `ingest`. Bronze is produced without any flow:
   - by the connectors (the connector definitions of ADR 0018, `connectors/<id>/`);
   - by the signal intake (`apps/worker/src/vibesoar_worker/signals/intake.py`: the cursor, the per-item checks, `MAX_BATCH`).
2. **Bronze is not stored today.** The intake fetches a batch, validates every item as a `ConnectorEvent`, normalises it, and stores only the signals, the cursor (`signal_source_cursors`) and counts (`signal_intake_counters`), all in one transaction (`SignalIntake.ingest`). The raw item is dropped. A rejected item is "never stored, only counted" (`models.py`, `SignalIntakeCounter`). ADR 0013 says the SIEM is the system of record for raw events.
3. **`enrich` is Gold today.** The only enrich flow, `flows/cmdb-service-context`, gets a **work item** (`{"kind": "ticket", "ticketId", "deviceIds"}`, `flows/enrichment.py`). The worker then links that work item to services (`link_ticket_services`). The context sections (`vibesoar_worker.enrichment`) are live product queries written onto a work item. Nothing enriches a signal before it is correlated.
4. **`correlate` and `route` have no flows.** They are reserved stages. Correlation is code:
   - `SignalCorrelator` in `detection/signals.py`, for signals;
   - `detection/service.py`, for VS-020 alerts.

   Routing and suppressions are data (`routing.yaml`, `suppressions.yaml`), which ADR 0017 turns into the `detection` domain (CF-050).
5. **Some event streams bypass the signal store.** Three paths read connectors directly and never touch the intake:
   - VS-020 detection polls its provider with `fetch_events(now − lookback)` (`detection/service.py`);
   - KNOTS Simple Detection reads the events of its rules' log sources directly;
   - UEBA's `Collector` (`ueba/collect.py`) reads the directory inventory and asks `sign_ins`, `alerts`, `file_activity` and `hr_signals` as queries.

   The inventory sync (`inventory/`) writes the CMDB straight into `services`, `service_instances` and the graph. That is a Silver writer without Bronze, which is fine for reference data.
6. **Gold values are stored on Silver rows.** Two examples:
   - `signals.ticket_id` and `signals.disposition` are Gold decisions (correlation), stored on the Silver row;
   - the UEBA score and a sandbox verdict are stored as **entity attributes** in the graph (`ueba/README.md`, "Stored on the user entity").

   The layers are a property of the data, not only of the tables.
7. **The 5 s operational path runs inside one transaction in PostgreSQL.** The intake polls every 5 s (`vibesoar.signals.poll`). The detection simulator turns the Defender alert for `LAPTOP-ZH-0412` into an incident within one poll. The path is: fetch, then the flow in the sandbox (about a second to start a kernel, ADR 0011), then the signals, the cursor, correlation under the advisory lock and the outbox event. Correlation reads the stored signals and the open work items **under row level security** in the same database. Anything moved off this path adds a network round trip and a second system that must be up for detection to work.
8. **Lineage is half there.** These exist:
   - the signal id is `UUIDv5(source, transport item id)`;
   - `signal_flow_origins` records the flow version and run of each signal (migration 0013);
   - every decision carries its `DecisionRef` (ADR 0016);
   - a context section records its `source` and `fetchedAt`.

   These are missing: a link from a signal to the item it came from (there is no Bronze), the inputs a decision used, and the connector version behind a context section.
9. **ADR 0015 rejected replaying PROD records into TEST.** The reason: it copies client data into a test environment and into failure messages. A Bronze replay must therefore work like a shadow run: in the sandbox, counts and field names only, output dropped. Never like a scenario.

## Decision

### 1. The layers and the mapping

| Layer | Meaning in KNOTS | Written by | Readers |
| --- | --- | --- | --- |
| **Bronze** | each item a connector fetched, as the connector produced it (`ConnectorEvent`), before any flow | the connector (ADR 0018 definition or code) and the intake (code) | the Silver flows (in the sandbox), replay and reprocessing, lineage, the raw view of linked items (section 3.6) |
| **Silver** | what KNOTS made of it: signals, resolved entities and edges, the inventory | Silver flows (`normalise`), the inventory sync, entity resolution (code) | Gold: correlation, decisions, enrichment, the UI under row level security |
| **Gold** | what people work on and what KNOTS decided: work items, dispositions, decisions, context, actions, approvals, provenance, reporting obligations, audit | correlation and routing (code and configuration), decision flows, enrichment, people | analysts, approvers, auditors; reports |

**Flow stages:**

| Stage | Layer (in → out) | Flows today | Where the logic lives | Correction to the rough mapping |
| --- | --- | --- | --- | --- |
| *(no stage)* | → Bronze | — | connector definitions `connectors/<id>/` (ADR 0018), the intake (`signals/intake.py`) | Bronze is not a flow stage |
| `ingest` | Bronze → Silver | none | same slot as `normalise` (`SOURCE_STAGES`, `SOURCE_SLOT`) | was "Bronze"; it is Silver, and retired for new flows (L2) |
| `normalise` | Bronze → Silver | `sentinel`, `defender-xdr`, `defender-office`, `entra-id-protection`, `fortianalyzer`, `dlp-gateway`, `report-phishing`, `portal` | flows; the Python normalisers as fallback (`signals/normalisers/`) | unchanged |
| `enrich` | Silver → Gold | `cmdb-service-context` (input: a work item) | the flow; the context sections in code (`enrichment/`) | was "Silver"; it enriches work items, so Gold (L3) |
| `correlate` | Silver → Gold | none (reserved) | `SignalCorrelator`, `detection/service.py` | unchanged (Gold) |
| `route` | Gold | none (reserved) | `routing.yaml`, `suppressions.yaml` (CF-050) | unchanged |
| `detect` | Silver (or Bronze) → Gold | `simple-detection` | decision flow; reads log source events directly today (finding 5) | Gold; its input is recorded in Bronze with L17 |
| `score` | Silver → Gold | `simple-ueba`, `simple-sample-score` | decision flows; UEBA's context from live queries | Gold |
| `assess` | Silver and Gold → Gold | `simple-sod`, `simple-jml`, `simple-firewall-risk`, `simple-firewall-recert`, `simple-vuln-priority` | decision flows | Gold |
| `triage` | Silver → Gold | `simple-phishing-triage` | decision flow | Gold |

**Stores:**

| Store | Table(s) | Layer | Notes |
| --- | --- | --- | --- |
| Bronze store | `bronze_events`, `bronze_evidence`, `bronze_seals` (new) | Bronze | section 3 |
| Intake state | `signal_source_cursors`, `signal_intake_counters` | Bronze metadata | ids, times and counts only |
| Signal store (ADR 0013) | `signals` (KNOTS columns), `signal_flow_origins` | Silver | `ticket_id`, `disposition`, `integrity_reason` are **Gold columns** on the Silver row |
| Entity graph | `entities`, `entity_aliases`, `edges` | Silver | Gold attributes on Silver nodes: the UEBA score and its envelope, sandbox verdicts, labels (finding 6) |
| Inventory | `services`, `service_instances`, the graph | Silver (conformed reference data) | the CMDB stays the source of truth (ADR 0013) |
| UEBA observations and peer baselines | none: computed per run (`ueba/context.py`) | Silver, transient | a lakehouse may supply baselines as a source (section 8) |
| Decisions | `decisions` | Gold | the point, the subject, the record, the producing version |
| Work | `tickets`, `context_sections`, `ticket_services`, `activity_entries`, `approvals`, `action_runs`, `access_sessions`, `provenance`, `reporting_obligations`, `report_submissions` | Gold | |
| Evidence | `audit_log`, `outbox`, signed checkpoints (ADR 0006) | Gold | never moves |

### 2. What changes in names, contracts and the UI

**Names.** The vocabulary in the UI and the docs:

- **Bronze**: what connectors fetched;
- **Silver**: what KNOTS made of it;
- **Gold**: what people work on and what KNOTS decided.

Stage names stay as they are, because they are referenced by code, by the database enum `flow_stage` and by every flow's `metadata.knots.stage`. The layer is **derived** from the stage, never stored or authored. A flow cannot claim a layer.

**Contracts** (`packages/contracts/src/vibesoar_contracts/flows.py`, LY-001):

```python
class FlowLayer(StrEnum):
    BRONZE = "bronze"
    SILVER = "silver"
    GOLD = "gold"


STAGE_LAYERS: dict[FlowStage, FlowLayer] = {
    FlowStage.INGEST: FlowLayer.SILVER,  # retired for new flows (L2)
    FlowStage.NORMALISE: FlowLayer.SILVER,
    FlowStage.ENRICH: FlowLayer.GOLD,
    FlowStage.CORRELATE: FlowLayer.GOLD,
    FlowStage.ROUTE: FlowLayer.GOLD,
    FlowStage.DETECT: FlowLayer.GOLD,
    FlowStage.SCORE: FlowLayer.GOLD,
    FlowStage.ASSESS: FlowLayer.GOLD,
    FlowStage.TRIAGE: FlowLayer.GOLD,
}
SILVER_STAGES = frozenset(s for s, l in STAGE_LAYERS.items() if l is FlowLayer.SILVER)
GOLD_STAGES = frozenset(s for s, l in STAGE_LAYERS.items() if l is FlowLayer.GOLD)
RETIRED_STAGES = frozenset({FlowStage.INGEST})
```

- `DATA_STAGES` and `DECISION_STAGES` stay. They answer another question: one flow per source and slot, or one per decision point (LR-3).
- `Flow` and `FlowVersion` gain a read-only `layer`, computed from the stage.
- The sync refuses a **new** flow with a retired stage (`stage_retired`). A flow already registered keeps working, though none exists today. `packages/knots-sdk/src/knots/notebook.py` gets the same check, so `make flow-test` says so at once.
- A test fails if a `FlowStage` has no layer.

**The UI** (LY-021):

- **Admin → Flows** groups the flows in three bands:
  - *Bronze*: the sources, each with its connector (a link to Admin → Connectors once CN-030 exists) and its Bronze counts;
  - *Silver*: the source flows;
  - *Gold*: the enrich and decision flows.

  Each flow shows "Silver · normalise" or "Gold · score".
- **Admin → Topology** (GP-011) draws the same three bands left to right: sources and connectors, Silver flows and stores, Gold stores and capabilities. The counts per edge stay those of `topology_counts()`, plus the Bronze counts.
- **A flow page** shows its input and output layer and the counts per layer for the last 24 h. For `defender-xdr`, for example: "Bronze 12,400 items → Silver 11,950 signals, 430 ignored, 20 rejected → Gold 3 work items opened, 41 joined". Counts only, as today.
- **A work item** gets a **Lineage** panel (section 4).
- **Admin → Layers** (new): the backend in use, retention, Bronze volume per source and day, seals verified, evidence copies, shipping lag and gaps to an external backend, and the conformance report.

### 3. The Bronze store

#### 3.1 What it keeps

**One row per item that passed the transport boundary and was committed with its batch.** The row holds the `ConnectorEvent` as the connector produced it (`id`, `kind`, `occurredAt`, `entityIds`, `payload`), plus:

- what the intake knew: the source, the connector version (ADR 0018; `null` for code connectors), the request name, received at;
- the outcome of the Silver step: `emitted`, `ignored`, `rejected` with its reason code, or `duplicate`;
- the flow version that decided the outcome, or `builtin`.

It **includes** the items the flow ignored or rejected. Those are exactly the items a fixed flow should be able to see again (sections 3.7 and 3.8).

It **does not** include:

- items rejected at the transport boundary (`transport_schema`, `too_deep`, `oversize`). They were never valid `ConnectorEvent`s, and the 64 KiB cap is the point;
- batches that were held (`BatchHeld`). Nothing of them is committed, the cursor stays, and they are written when they are finally stored;
- the `portal` source. It is KNOTS itself, and the report is already the work item;
- anything outside the intake: query answers, inventory pages, action results. The one exception is the **tap** of L17: the event streams that VS-020 detection and KNOTS Simple Detection poll directly (finding 5) are written to Bronze by their own poll, through the same store function, with outcome `emitted` and the step `builtin:detection`.

**One transaction.** Bronze rows are written in the transaction of `SignalIntake.ingest` that stores the signals and the cursor. Bronze is therefore complete for every committed batch, by construction. A row is immutable after insert (section 3.5).

**Fidelity.** The payload is stored as canonical JSON (UTF-8, sorted keys, no insignificant whitespace) in a `text` column with `lz4` compression, together with its SHA-256. It is not stored as `jsonb`, which would reorder keys and reparse numbers. A replay gives the flow exactly the item the PROD run got. "As fetched" means as the connector produced it: the wire bytes are parsed by the transport before the intake sees anything (ADR 0018 CG8).

#### 3.2 Keys, size and partitioning

- **Id.** The row id is the signal id: `UUIDv5(source, transport item id)`. A signal and the Bronze item it came from share their id, so lineage needs no extra column.
- **Partitioning.** `bronze_events` is range-partitioned by `received_at`, one partition per UTC day, created 7 days ahead by the purge task. The primary key is `(received_at, id)`, because PostgreSQL requires the partition key in it. A re-read on a later day (rare: the cursor skips the boundary ids it already processed) can therefore store a second row with the same id. Replay and lineage de-duplicate by id and keep the first.
- **Indexes:**
  - `(source_id, received_at)`, for replay windows and stats;
  - `id`, for lineage, created on each partition;
  - nothing on the payload.
- **Size limits:**
  - per item, the intake's 64 KiB;
  - per source and poll, `MAX_BATCH` (2,000);
  - per source and UTC day, a **byte budget** (`VIBESOAR_BRONZE_MAX_BYTES_PER_SOURCE_DAY`, default 2 GiB). Beyond it the row is still written with its metadata and hash, but without the payload (`payload_dropped: budget`). The drop is counted, shown on Admin → Layers, and audited once per source and day (`bronze.budget_exceeded`). The SOC's path never waits for Bronze.
- **Expected volume.** The demo writes about 1,500 items a day; the 30-day backfill wrote about 44,000 signals. Consider a bank with 10 alert-level sources at 50,000 items a day, about 3 KiB of JSON per item, and about 1 KiB after lz4. That is about 0.5 GiB a day, or 7 GiB at 14 days. This is alert volume, not log volume: the raw log stream stays in the SIEM (section 3.8).
- **Purge** drops whole partitions, which is cheap and leaves no vacuum debt. Before a partition is dropped, the rows of linked signals are copied to `bronze_evidence` (section 3.4).

#### 3.3 Classification and CID (NFR-07)

The classification of a raw item is not known until a flow has normalised it. The DLP gateway, for example, marks client data hits as `cid`. A Bronze row therefore carries the source's **ceiling**: the highest classification that source can deliver. It is declared per source in code (`vibesoar_layers.ceilings`, next to `min_classification`). An undeclared source counts as `cid`. In the demo:

- `dlp-gateway` and `report-phishing`: `cid` (client data hits, mail content);
- `sentinel`, `defender-xdr`, `defender-office`, `entra-id-protection`, `fortianalyzer`: `confidential`.

A flow's result never lowers it.

**Who reads Bronze:**

- **Forced row level security**, stricter than for signals:
  - system scope (the worker) reads and writes;
  - a person reads only rows linked to a work item they can read, and only through the raw view;
  - unlinked Bronze rows are never readable by a person;
  - `platform_admin` sees counts through `bronze_stats()`, as for signals (ADR 0013).
- **The raw view** (L7). `incident_responder` and `analyst_l2` can open the raw item of a signal linked to a work item they can read, with clearance at or above the row's classification. Every view is a sensitive read, audited as `bronze.raw_viewed`. Fields under need-to-know (`uebaHr`, the masking rules of ADR 0017 G3 and G13) stay masked. `auditor` sees the metadata (hash, times, outcome, versions), never the payload.
- **Never in logs, run reports, error summaries or notifications.** Only ids, counts, hashes and reason codes (NFR-15).

#### 3.4 Retention

| What | Default | Bounds | Why |
| --- | --- | --- | --- |
| Unlinked items | 14 days (`VIBESOAR_BRONZE_RETENTION_DAYS`) | 1 to 90 days | enough for two weeks of replay and recorded shadow runs. Short, because a raw store of client data is a target. 90 days is the intake's own `too_old` limit |
| Items whose signal is linked to a work item | as long as the work item, like linked signals (ADR 0013) | — | the raw evidence of a case: what the product said, when, and which flow version read it |
| `testing` (canary) items | 2 days | — | they prove the path, not history |
| Seals | 10 years, like the audit trail (NFR-06) | — | hashes and counts only |

**Evidence copy.** At purge time, the purge task copies each row whose signal has a `ticket_id` into `bronze_evidence` (with `ticket_id` and `held_at`), then drops the partition. `bronze_evidence` follows the work item's row level security. A signal linked after the purge has no raw evidence, and its lineage says so ("Bronze: expired before the link"). Each purge is audited (`bronze.purged`: source, day, rows, evidence copies).

**Where retention is configured** (L4): today an environment setting with these bounds. Later it becomes the ADR 0017 domain `layers` (proposed CF-056), where any widening needs owner approval: a longer retention, a source added to Bronze, or a higher cap for an external backend.

#### 3.5 Integrity: append-only and sealed

- **Append-only.** Content columns are insert-only by trigger. `app_rw` may update only `shipped_at`, and never deletes. Partitions are dropped only by the owner role's purge function, as for the other append-only tables (migration 0007).
- **Seals.** Every hour, the seal task writes one `bronze_seals` row per source: hour, row count, and the SHA-256 over the ordered `(id, payload_sha256)` pairs of that hour. It also writes one audit record, `bronze.sealed`, so the seal is in the hash chain and in the signed checkpoints (ADR 0006). With 8 sources that is 192 audit records a day.
- **Checked on every read.** Replay, reprocessing, the raw view and the reconciliation of an external backend (section 6) all recompute the hash of what they read and compare it with the row and with the hour's seal. A mismatch stops the read (`bronze_integrity`), writes an audit record, and shows on Admin → Layers.
- **CLI.** `vs-layers verify --from --to` checks every seal, as `vs-audit verify` checks the chain.

#### 3.6 What Bronze enables

1. **Replay of Silver flows over real history**, as a **recorded shadow** (section 3.7).
2. **Shadow runs without waiting for traffic.** ADR 0015 notes that "a quiet source delays promotion". Recorded batches of the last 7 days count toward the shadow gate (L8).
3. **Reprocessing of what a broken flow rejected** (section 3.7), so a schema change at a vendor no longer means lost signals.
4. **Lineage** from every Gold record down to the raw item (section 4).
5. **Raw evidence for a case** (section 3.3), kept as long as the case.
6. **An ADR 0018 mapping change compared offline.** A connector version that changes only its record mapping can be compared over the recorded payloads, without extra reads on the product, wherever the payload holds the fields the candidate maps (section 9).

#### 3.7 Replay and reprocessing

**Replay is a shadow run whose batches come from Bronze.** Everything of ADR 0015 level 3 and `flows/shadow.py` applies (guardrail LG9):

- it runs in the sandbox with PROD's parameters and **no lookups**;
- it runs at the **PROD version's classification cap** (LR-2);
- the PROD version runs on the same recorded batch as the reference. Stored signals cannot serve as the reference, because the intake has already cleaned and checked them;
- outputs are compared record by record and dropped; `shadow_runs` keeps `same`, `changed` with field names, `new` and `missing`;
- it is never at PROD's expense (the same budgets and fd reserve);
- it is never in a TEST tenant, never written, never shown as values.

`startFlowShadowRun` gains an optional `recorded: {from, to}` window: at most 7 days back, and at most 50 batches, as today's `batches_planned`. Every replay is audited with its window and counts (`flow.replay_started`, `flow.replay_finished`).

**Reprocessing** (L9) sends Bronze items that the PROD version **rejected** back through the intake with the **current** PROD version. The use case: a vendor changed a field, `defender-xdr` v3 rejected 2,000 alerts, v4 is promoted and fixes it.

- **Who.** A platform admin requests it, naming the flow, the window and the reason code, after the fix is in PROD. A SOC lead who is not the requester approves it, because new signals change what the SOC sees.
- **What it touches.** Only rows with outcome `rejected` (or `normaliser_error`) in the window and within retention.
- **No duplicates.** The signal ids derive from the same key, so an item is stored at most once, and a later re-read is a duplicate as usual.
- **What it never does.** It never rewrites or deletes a stored signal.
- **Marking.** New signals carry `reprocessed: true` in their origin, are correlated by the normal rules, and are marked "late" in the lineage. The run writes one audit record per batch and a summary in the audit record of the run, with the request's justification (BD-001: no work item).

#### 3.8 The amendment to ADR 0013

ADR 0013's sentence "The SIEM stays the system of record for raw events. KNOTS keeps the normalized signal, the link to its work item, and the disposition." becomes:

> The SIEM, or the bank's lakehouse, stays the system of record for raw events and their long-term retention. KNOTS keeps a **short-lived Bronze copy** of exactly the items its own connectors fetched (alerts, reports and events at the volume of its intake, not the raw log stream), sealed in the audit chain, for replay, recorded shadow runs, reprocessing and lineage. It keeps the raw items of signals linked to a work item as long as the work item. KNOTS keeps the normalised signal, the link to its work item and the disposition as before (ADR 0019).

The alternative ADR 0013 rejected ("Keep signals only in the SIEM and store references") stays rejected: correlation and air-gapped operation need the Silver data locally.

### 4. Lineage

Every Gold record links to its Silver records, and every signal to its Bronze item. The links are **typed**, not a generic graph table, so each can carry the row level security of its rows:

| From (Gold) | To | Link | New? |
| --- | --- | --- | --- |
| work item | its signals | `signals.ticket_id` | exists |
| work item | its VS-020 alerts and their Bronze items | the alert key in the `ticket.created` and `detection.alert_attached` outbox events; the Bronze id from the same key (the L17 tap) | the tap is new |
| signal (Silver) | its Bronze item | same id; `bronze_events` or `bronze_evidence` | new store |
| signal | the flow version and run that produced it | `signal_flow_origins` | exists; gains `reprocessed` |
| Bronze item | the connector version and request that fetched it | `bronze_events.connector_version`, `.request_name` | new |
| decision (Gold) | the producing flow version | `DecisionRef` | exists |
| decision | the inputs it used | `decisions.input_refs`: ids only (`signal:<uuid>`, `entity:<id>`, `ticket:<id>`, `connector:<id>@<version>`), at most 64 | new |
| context section (Gold) | the product and the connector version asked | `context_sections.source`, `.fetched_at`, `.connector_version` | `connector_version` new |
| work item | its services | `ticket_services` (enrich flow or built-in) | exists |
| action run | the connector version that executed it | `action_runs.connector_version` (CN-001) | ADR 0018 |

**What the UI shows** (LY-012, LY-021):

- **On a work item** (its readers only), a Lineage panel: each signal with its source, connector version, Silver flow version, received and observed times, the Bronze state (`recorded`, `sealed`, `retained until`, `expired before the link`, `not recorded`, the last for history from before Bronze), and the "late" marker of reprocessing. Each decision on the work item shows its version or fallback and its input refs, as links where the reader may follow them. Each context section shows its product, connector version and fetch time. The "Raw item" button appears only for the roles of section 3.3. The panel shows ids and versions, never values a reader could not already see on the work item.
- **On a flow page and in the topology**, admins and SOC leads see **counts per layer and source**, never a work item id, a signal id or a value. This is the "without exposing values to those without need to know" rule: the people who build the pipeline see its shape, and the people who work the case see its contents.
- **Auditors** read the lineage of any work item they may read, without the payload, and the seals.

`GET /tickets/{ticketId}/lineage` builds the panel from the links above in one query per kind, under the caller's row level security.

### 5. The backend interface

#### 5.1 What may move, and what never does

| Data | Built-in backend | External backend (v1) |
| --- | --- | --- |
| Bronze | PostgreSQL (`bronze_events`), always: it is the hot path's write and the spool | a **copy**, shipped asynchronously from the built-in store, kept longer for the bank's own use |
| Silver, operational working set: signals within retention, every linked signal, the entity graph, the inventory, cursors | PostgreSQL, always | **never**: Gold reads it in the same transaction under row level security (finding 7) |
| Silver history (signals and entity snapshots beyond KNOTS' retention) | none: KNOTS purges after retention | a **copy**, for hunting, baselines and long retention |
| Gold | PostgreSQL | **never** (LG1) |
| Flow execution | the KNOTS sandbox | **never in v1** (L10): every flow runs in KNOTS, whatever the backend |

So "Bronze and Silver on a lakehouse" means this in v1: the lakehouse holds the **copy and the history** of Bronze and Silver. KNOTS keeps the **working set** and executes every flow. This is a correction of the agreement, and the honest reading of it. The reasons are the 5 s path (section 6.4), row level security, and the flow guarantees (section 6.3).

#### 5.2 What a backend provides

`packages/layers/src/vibesoar_layers/backend.py` (LY-010), as typed protocols:

```python
class LayerBackend(Protocol):
    id: str  # "builtin", "databricks"
    version: str  # the adapter's release version

    def capabilities(self) -> frozenset[BackendCapability]: ...

    # BRONZE_COPY, BRONZE_READ, SILVER_HISTORY; FLOW_EXECUTE is not defined in v1

    async def ship(self, rows: Sequence[BronzeRow]) -> ShipReport: ...
    # idempotent by (source, first id, last id, sha256); counts only in the report
    async def reconcile(self, source: str, hour: datetime) -> Reconciliation: ...
    # the backend's count and hash for one sealed hour, compared with the seal
    async def read_batches(
        self, source: str, window: Window, limit: int
    ) -> AsyncIterator[BronzeBatch]: ...
    # for replay and reprocessing beyond local retention; every row re-hashed (LG5)
    async def export_silver(self, since: datetime) -> ShipReport: ...
    # signals and entity snapshots at or below the backend's classification cap
    async def purge(self, before: datetime) -> PurgeReport: ...
    # and proof that the data is gone (section 6.2, retention)
    async def health(self) -> BackendHealth: ...
```

**The built-in backend** (`vibesoar_layers.builtin`) is the **reference**:

- Bronze is the local store;
- `ship` and `export_silver` do nothing, because there is no copy;
- `read_batches` reads the local partitions;
- `purge` drops partitions and makes the evidence copies;
- it is always active, and no deployment can switch it off.

An external backend **adds** a copy and never replaces the local store. If the external backend is slow or down:

- the local rows wait as the spool (`shipped_at IS NULL`), so the external backend can never block or fail the intake (LG3);
- an unshipped row is kept up to its local retention. A row purged before it was shipped is a **gap**, counted and listed on Admin → Layers (`layers.gap_recorded`).

#### 5.3 The conformance suite

The guarantees are an executable suite: `vibesoar_layers.conformance`, a pytest module parametrised by backend (LY-022). A backend is accepted only with a passing report for exactly its version and configuration hash (L14).

| Case | Proves |
| --- | --- |
| `ship_idempotent` | shipping the same rows twice stores them once |
| `read_back_hash` | every row read back has the payload hash it was shipped with, and each sealed hour reconciles |
| `classification_cap` | a row above the backend's cap is refused by the adapter before any network call |
| `field_allowlist` | only the columns of the export schema leave (section 6.2) |
| `purge_effective` | after `purge(before)` plus the backend's physical horizon (Delta: `VACUUM` with its retention duration), a read of a purged row returns nothing |
| `linked_not_shipped_twice` | evidence rows are not a second copy |
| `outage_bounded` | with the backend down, the intake's timings are unchanged, the spool grows, and gaps are counted at purge |
| `testing_marked` | canary rows arrive with `testing: true` |
| `no_values_in_logs` | the adapter logs ids, counts and codes only (log capture) |
| `egress_only_instance` | every call goes to the connector instance's host through the broker (ADR 0018 CG2) |

For `builtin`, the suite runs in `make check`. For `databricks`, it runs against the mock world's model in `make check` (LY-030), and against the bank's real workspace with `vs-layers conformance --backend databricks`, whose signed report is uploaded and checked at activation.

#### 5.4 Guardrails that stay in code

No configuration and no backend can switch these off. Each is one function with a test that a violation is refused.

| # | Guardrail | Why |
| --- | --- | --- |
| LG1 | **Gold never moves.** Work items, activity, approvals, action runs, access sessions, provenance, decisions, reporting obligations, the audit trail and the outbox exist only in PostgreSQL. No backend method reads or writes them | NFR-05, NFR-06, NFR-12; the bank's control system stays self-hosted |
| LG2 | **The operational Silver set stays in PostgreSQL**: signals within retention, linked signals, the entity graph, the inventory, cursors | the 5 s path and row level security (finding 7) |
| LG3 | **The hot path never waits for an external backend.** Bronze is written to the local store in the intake's transaction, and shipping reads it later | NFR-12: a lakehouse outage must not blind detection |
| LG4 | **Flows run only in the KNOTS sandbox** (ADR 0011: no network, no secrets, no actions, run-scoped lookups, classification caps) | v1 has no `FLOW_EXECUTE` (L10) |
| LG5 | **Bronze is append-only and sealed**; hashes are checked on every read | NFR-06; raw evidence must be tamper-evident |
| LG6 | **The Bronze classification is the source's ceiling** and is never lowered; forced row level security; no person reads unlinked rows; `platform_admin` counts only | NFR-04, NFR-07 |
| LG7 | **Retention bounds**: unlinked 1 to 90 days, linked as long as the work item, `testing` 2 days; external purge proven by the conformance suite | NFR-07; GDPR and nFADP storage limitation |
| LG8 | **An external backend's classification cap** (default `confidential`) and **field allowlist** (the export schema in code): CID never leaves in v1 | NFR-02, NFR-07, banking secrecy (Art. 47 BankA) |
| LG9 | **Replay is a shadow run**: sandbox, PROD cap, no lookups, output dropped, counts and field names only, never in a TEST tenant | ADR 0015's reason to reject replays into TEST |
| LG10 | **Reprocessing** only of rejected items, four-eyes, ids from the same key, never rewriting Silver | a reprocess must not fabricate or hide cases |
| LG11 | **Backend activation fails closed**: a passing conformance report for the backend version and configuration hash, a second platform admin and owner approval. Deactivation is immediate | NFR-02, NFR-05 |
| LG12 | **Egress to a backend only through a connector instance and the ADR 0018 broker** (CG1 secrets, CG2 egress allowlist, CG3 same origin, CG5 limits). No vendor SDK; credentials never in content or configuration values | NFR-08, NFR-10 |
| LG13 | **Logs and reports carry ids, counts, source ids, hashes and codes**, never a payload, a title or an entity key | NFR-15 |

### 6. A Databricks backend

#### 6.1 What it would need

KNOTS ships the adapter (`packages/layers-databricks/`, LY-031) and a **reference** of the Databricks side (`infra/lakehouse/databricks/`, LY-033: Terraform with the `databricks` and `azurerm` providers pinned, plus the SQL of the tables). The bank applies the reference through its own change process. KNOTS never creates, alters or runs anything in the workspace except the calls below.

| Component | What it must be | Why |
| --- | --- | --- |
| **Workspace** | Azure Databricks **Premium** (Unity Catalog needs it), region **Switzerland North**; VNet injection; secure cluster connectivity (no public IPs); Private Link for the front end (KNOTS to the workspace REST API) and the back end; public network access disabled; IP access lists | NFR-02, NFR-09; the only door is a private endpoint |
| **Storage** | ADLS Gen2 in Switzerland North, hierarchical namespace, private endpoint only, ZRS, or GRS paired with Switzerland West (both in Switzerland); **customer-managed keys** in an Azure Key Vault Managed HSM in Switzerland, or BYOK from the bank's HSM, for managed services, managed disks and the catalog storage | data residency; the provider without the bank's keys sees ciphertext at rest |
| **Unity Catalog** | catalogs `knots_prod` and `knots_test` with their own managed storage location; schemas `bronze`, `silver`, `ops`; owned by a bank group (`knots-lakehouse-owners`), never a person | grants, lineage and audit in one place |
| **Delta tables** | `bronze.events` (the export schema of section 6.2), `silver.signals`, `silver.entities_daily`, `ops.shipments`; liquid clustering on `(source_id, received_date)`; `delta.deletedFileRetentionDuration` = 7 days (the physical purge horizon); change data feed only if the bank's consumers need it. **Not** `delta.appendOnly`, because retention needs `DELETE`; instead, `MODIFY` only for the ingest and retention principals | open format (Parquet and a JSON log): the exit path |
| **Volume** | `bronze.landing`, a UC volume. KNOTS uploads gzipped NDJSON files there through the Files API (`PUT /api/2.0/fs/files/Volumes/knots_prod/bronze/landing/<source>/<day>/<file>`) | a push boundary: KNOTS never writes tables directly, and never holds a storage credential |
| **Principals** | `sp-knots-shipper` (KNOTS' only identity): `WRITE VOLUME` on `landing`, `SELECT` on `bronze.events` and `silver.*` for replay and reconciliation, `CAN USE` on one SQL warehouse, nothing else. `sp-knots-ingest` (the job's run-as identity): `READ VOLUME`, `MODIFY` on the tables. `sp-knots-retention`: `MODIFY` for `DELETE` and `VACUUM`. People: no grants by default; hunting through views with **row filters and column masks** on classification | least privilege; KNOTS cannot alter or delete what it shipped |
| **Authentication** | OAuth machine-to-machine for `sp-knots-shipper` (the ADR 0018 scheme `oauth2_client_credentials`; the token URL is instance configuration), or Entra workload identity federation without a secret where the bank's deployment allows it. The client secret only through the KNOTS secrets provider. Never a personal access token, never a Databricks secret scope holding KNOTS secrets | NFR-08 |
| **Jobs** (Lakeflow Jobs) | `knots-bronze-ingest`: `COPY INTO bronze.events` from the volume every 5 minutes (idempotent by file), or Auto Loader with an `availableNow` trigger. `knots-retention`: daily `DELETE` older than retention, then `VACUUM`. `knots-optimize`: weekly. Defined in the bank's Terraform, code from a **pinned commit** of the reference (a Git folder or `git_source` with `git_commit`), run as the service principals | the Databricks side is the bank's, under its change process |
| **Git folders (Repos)** | only for the reference job code, from the bank's GitLab at a pinned commit. The KNOTS content repository (flows, connectors, configuration) is **not** synced into Databricks in v1, because no flow runs there | one source of truth for flow code |
| **Cluster policies** | job compute only; UC access mode `dedicated` or `standard`; a pinned LTS runtime; no init scripts; libraries only from an allowlisted UC volume, never from the internet; auto-termination; locked `spark_conf`; tags `owner=knots`. **Serverless** only if serverless egress control (network policies restricting outbound traffic) is available and verified in Switzerland North (LY-033); otherwise classic compute in the bank's VNet | no egress, no unreviewed code |
| **SQL warehouse** | one small warehouse for the Statement Execution API (replay reads, reconciliation, the hunt templates of section 8), auto stop after 10 minutes. Results **only** with disposition `INLINE` and format `JSON_ARRAY` (at most 25 MiB per statement). `EXTERNAL_LINKS` would hand out presigned URLs on the storage host, which ADR 0018 CG3 (same origin) refuses | egress stays one host |
| **Network from KNOTS** | the worker's egress allowlist (ADR 0018 CG2, `VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`) holds the workspace host's private endpoint and nothing else; TLS; no redirects | SSRF and exfiltration |
| **Audit on the Databricks side** | audit log delivery and the system table `system.access.audit` go to the bank's SIEM, as for every system; UC lineage on | who in the bank read what KNOTS shipped is outside KNOTS' own chain (section 6.3) |

#### 6.2 What it holds, and how data gets there

- **The export schema** (code, `vibesoar_layers.export`; LG8) of `bronze.events`: `id`, `source_id`, `connector_version`, `request_name`, `event_kind`, `occurred_at`, `received_at`, `received_date`, `entity_ids`, `payload`, `payload_sha256`, `classification`, `testing`, `outcome`, `reason`, `flow_id`, `flow_version`, `seal_hour`.
- **The cap.** Only rows at or below the instance's cap (default `confidential`) are shipped. Rows of `cid` sources stay in the built-in store only (L12). `silver.signals` gets the KNOTS columns of signals at or below the cap, without `ticket_id` (Gold stays home), with the disposition; `silver.entities_daily` gets a daily snapshot of entity ids, kinds and non-restricted attributes (never `uebaHr`).
- **Shipping** (`vibesoar.layers.ship`, every 60 s, its own lock):
  1. select unshipped rows up to 64 MiB per file;
  2. write one file per source and slice, named `<first id>-<last id>-<sha256>.ndjson.gz`;
  3. upload it, record it in `layer_shipments`, set `shipped_at`.

  A failed upload is retried with backoff and counted. The intake never sees it.
- **Reconciliation** (`vibesoar.layers.reconcile`, hourly, for the hour before last): one parameterised statement returns the count and the hash over `(id, payload_sha256)` of a sealed hour and source. It must equal the seal. A mismatch writes `layers.reconciliation_mismatch` and raises a metric alert. This is how KNOTS notices rows that were altered, lost or added on the lakehouse side.
- **Retention on the lakehouse.** The bank's job, configured from the same setting. KNOTS checks it: monthly, `vs-layers conformance --case purge_effective` asks for a row older than the retention and expects nothing.

#### 6.3 The guarantees, one by one

"Storage mode" is the v1 design: Databricks holds the copy and the history, KNOTS executes. "Execution mode" means Silver flows running as Databricks jobs. It is shown only to explain why v1 does not offer it.

| KNOTS guarantee | Built-in (reference) | Databricks, storage mode (v1) | Databricks, execution mode (not offered) |
| --- | --- | --- | --- |
| **Flows have no network** (ADR 0011, KT-N1) | Landlock ABI 6, seccomp without IP sockets, fail closed | **Met, unchanged**: flows still run in KNOTS | **Not met to the same standard.** Egress can be denied for the cluster (VNet rules, serverless network policies). But author code then runs in the job's Python process. Per-process Landlock and seccomp cannot be assumed: customers do not choose the host kernel, and the KNOTS launcher would fail closed |
| **Flows have no secrets** | empty environment, no `/proc`, a run token bound to the run | **Met, unchanged** | **Not met.** The job's identity (its OAuth token, the cluster's managed identity) is reachable from code in the driver. Code can call Unity Catalog with every grant of that identity. Restricting the grants is the only lever |
| **Run-scoped lookups and caps** (KT-N4, LR-2) | only the batch's entities and one hop, at most the run's cap | **Met, unchanged** | **Partly**: UC row filters and column masks per principal, so one principal per flow. There is no scope per run: a flow can read every row its principal can read |
| **No actions** | the SDK has no action call | **Met** | Met only if the job's identity has no grant outside its output tables |
| **100 % line coverage gate** | measured in the sandbox at sync, and in CI | **Met, unchanged** | **Met for the content**, but KNOTS cannot prove that the code that ran is the code it tested. The workspace's admins can change a job, its notebook or its cluster. A check of the job definition's hash before each run narrows that window but does not close it |
| **Four-eyes promotion** | policy and database checks, the audit chain | **Met** for everything KNOTS does. The Databricks side (jobs, grants, policies) is under the bank's Terraform change process | **Not met inside KNOTS**: Databricks workspace admins are a third group of administrators, outside KNOTS' four-eyes and outside its audit chain |
| **Shadow runs** (ADR 0015) | in the sandbox, counts and field names only | **Met, and better**: recorded batches can come from the lakehouse beyond local retention, hashes re-checked (LG5) | Possible as a job, but the "counts only" rule would rest on author code outside the sandbox, so it could not be trusted |
| **Canaries** | every 15 minutes and after each promotion | **Met**, plus a step `bronze_recorded` (local), and `bronze_shipped` with its lag when a backend is active; a shipping gap fails the canary and marks the backend `degraded` (no rollback is needed, the hot path is unaffected) | Would need a canary across two systems; a failed cluster start fails detection |
| **Audit** (NFR-06) | every KNOTS step in the hash chain | **Partly.** Every KNOTS call (ship, read, purge, activation) is audited in KNOTS. Reads on the lakehouse side by the bank's people are in Databricks' audit logs, which go to the SIEM, not KNOTS' chain. Seals and reconciliation detect changes to shipped rows | Partly, as storage mode |
| **Classification and CID** (NFR-07) | forced RLS, raw view rules | **Met by exclusion**: the cap keeps CID home (L12); the views mask by classification | as storage mode |
| **Secrets** (NFR-08) | secrets provider | **Met**: one OAuth client through the provider and the broker (LG12) | the job's secrets would sit in Databricks secret scopes |
| **Retention** | partition drops, evidence copies | **Met with proof**: the bank's job runs `DELETE` and `VACUUM`, and KNOTS checks the result monthly. Time travel keeps purged data until the `VACUUM` horizon (7 days), and clones or exports made by the bank's users are the bank's responsibility (runbook) | as storage mode |
| **Resilience** (NFR-12) | in one transaction | **Met**: asynchronous, bounded spool, gaps counted (LG3) | **Not met**: an outage of the workspace stops Silver for every source |
| **Air-gap** (NFR-01) | yes | no, by definition. That is why the backend is optional and the built-in one complete | no |
| **The 5 s path** | +tens of milliseconds (section 6.4) | **Unaffected** | **Not achievable** (section 6.4) |

**Verdict.** As a storage backend, Databricks can meet every KNOTS guarantee except two:

- NFR-01, by definition;
- auditing reads made on the lakehouse side, which goes to the SIEM instead of KNOTS' chain. Seals and reconciliation keep tampering detectable.

As an execution backend, it cannot meet the sandbox (no network, no secrets, run-scoped lookups), proof of the code that ran, four-eyes over all administrators, or the 5 s path. A bank would have to accept that in writing. v1 does not offer it (L10).

#### 6.4 Latency on the 5 s operational path

The path today:

- poll every 5 s;
- fetch, typically tens to hundreds of milliseconds;
- the flow in the sandbox, about 1 s for the kernel;
- the store and correlation in one transaction, milliseconds.

An item is a work item within about one poll interval plus one to two seconds.

- **Built-in Bronze** adds one multi-row insert per batch to the same transaction: canonical JSON, a SHA-256 and lz4 per item. Budget, checked by a benchmark in LY-011:
  - at most +50 ms at the 95th percentile for a batch of 500 items of 3 KiB;
  - at most +200 ms at `MAX_BATCH` (2,000 items).

  The seal and the purge run outside the path.
- **Databricks in storage mode** adds nothing to the path. The lakehouse copy lags by the ship interval (60 s), plus the ingest job's schedule (5 minutes with `COPY INTO`), plus its run. Minutes is acceptable, because nothing operational reads it.
- **Databricks in execution mode** would put on the path:
  - the file landing;
  - a streaming micro-batch;
  - the way back into KNOTS: either KNOTS polls a Delta table through a SQL warehouse, or Databricks writes into KNOTS' database. The second means an inbound connection from the cloud into the bank's operational database, which the trust model of `docs/threat-model.md` does not allow;
  - cold starts: classic job clusters take minutes, and serverless or always-on compute only shortens them, at the cost of compute running all the time.

  Even with an always-on cluster, end to end lands in the range of tens of seconds, not 5 s. It also couples every source to one more system. LY-033 measures these numbers in Switzerland North before anyone relies on them. The design does not depend on the measurement, because execution mode is not offered.

### 7. The bank's view

- **NFR-01, air-gap.** The built-in backend is complete: Bronze, Silver, Gold, replay, reprocessing, lineage and seals all work offline. The default image and the air-gapped image contain **no lakehouse code** (L11). The Databricks adapter is an optional package in an image variant (`knots-worker:<tag>-lakehouse`), so an air-gapped bank does not carry, scan or patch it.
- **NFR-02, data residency.** Nothing leaves without an explicit, configured connector instance (ADR 0018 CF-053 instance: workspace host, principal, volume path). On top of that:
  - an activation with owner approval (L14);
  - the cap and the field allowlist (LG8);
  - the egress allowlist and the broker (LG12);
  - shipping counts per source and day on Admin → Layers.

  Switzerland North with storage in Switzerland keeps data in the country, including the geo-redundant copy.
- **FINMA outsourcing (Circular 2018/3).** Storing security telemetry on Azure Databricks is an outsourcing that the bank must assess. KNOTS makes the facts easy to state, and the design keeps the function the bank depends on in house: detection, response, approvals and reporting work unchanged without the lakehouse (LG1 to LG3). The circular's points and where the design answers them:
  - **Inventory and responsibility:** the backend activation record names the instance, the data, the cap and the approver.
  - **Selection and monitoring:** the conformance report, reconciliation, canaries and Admin → Layers.
  - **Security and confidentiality:** no CID (banking secrecy, Art. 47 BankA), customer-managed keys, private networking, least-privilege principals.
  - **Audit and supervision rights** of the bank, its audit firm and FINMA: a contractual matter, recorded in the bank's change management and named in the justification before activation (L14, BD-001).
  - **Location:** Switzerland North; the provider's support access and the control plane's location must be confirmed contractually (LY-033).
  - **Exit:** see below.

  FINMA Circular 2023/1 (operational risks and resilience) expects critical operations to keep running through ICT outages. Here the lakehouse is outside the critical path by construction.
- **DORA (the EU subsidiary).** The relevant points:
  - Art. 28: the register of information and the exit strategy (Art. 28(8)).
  - Art. 29: concentration risk, if the group already depends on the same cloud provider.
  - Art. 30: the contractual provisions.

  The design gives the bank a short entry for the register: one provider, one function (an analytical copy), no critical or important function depending on it, a tested exit. Major incident reporting (Art. 19, the `dora` regime in `packages/compliance`) is Gold and never depends on the lakehouse.
- **The BACS reporting path** (Swiss ISG, regime `ch-isg`: report within 24 hours of discovery). The reporting clocks, assessments and submissions are Gold in PostgreSQL (`reporting_obligations`, `report_submissions`). The evidence a report needs is local: the first observation, the discovery time, the affected entities, the linked signals and their raw items in `bronze_evidence`. The same holds for FINMA (24 h and 72 h) and DORA (4 h and 24 h). A lakehouse outage or an exit never stops a report.
- **Exit and lock-in.** KNOTS uses no Databricks-only feature: two REST APIs (Files and Statement Execution) and standard SQL in the reference. No Delta Live Tables, Photon, UC functions or Delta Sharing are needed. Delta is an open format. **Exit** is:
  1. deactivate the backend (one audited step);
  2. KNOTS runs unchanged, because no operational store ever moved;
  3. the lakehouse copy is the bank's to keep, export or delete. For deletion, `vs-layers decommission` produces the evidence: the final `DELETE` and `VACUUM` statements and an empty count.

  Lock-in is low because KNOTS never depends on the lakehouse. The cost of exit is losing history beyond KNOTS' 14 days, which the bank can keep as Parquet.

### 8. Databricks as an integrated product

Independently of the backend, a lakehouse is a product KNOTS integrates through a connector (ADR 0018). The bank's own hunting data, long retention and models are there.

- **The definition** `connectors/databricks-lakehouse/` is declarative content (ADR 0018 K1): the SQL Statement Execution API (`POST /api/2.0/sql/statements` with `warehouse_id`, `statement`, named `parameters`, `wait_timeout`, `disposition: INLINE`, `format: JSON_ARRAY`), with `GET /api/2.0/sql/statements/{id}` and the result chunks for paging.
  - A new paging strategy `statement_chunks` joins the closed set in code (CN-010's `PagingStrategy`). The next-chunk links stay on the same origin and path (CG3).
  - **Statements are named templates in the definition**, with parameters only (`:user`, `:since`). They go through four-eyes like any request, so an analyst can never send free SQL (L15). A template is checked at sync: one `SELECT`, no `;`, only the catalog's views, only named parameters.
- **Query kinds** (code, `vibesoar_connector_sdk.kinds`, LY-032):
  - `lakehouse.hunt`: a template id plus its parameters, returning rows of a declared result model: entity ids, times, counts. It is offered in a work item's hunt panel and in threat hunts (`SEC-HUN`). For example: "sign-ins of `user:jmeier` over 180 days", "proxy hits to `ip:203.0.113.47` over 12 months".
  - `ueba.peer_baseline`: per peer group, counts and percentiles over months. UEBA uses it as an input source for its peer baselines (`ueba/collect.py`), named in its step provider, so KNOTS Simple UEBA gets months of history it does not keep.
- **As a source of events**, the bank's own lakehouse detections (a Gold table on their side) can be read with `fetch_events` from a view with a watermark column. They become signals like any source, through Bronze and a `normalise` flow.
- **As a sink**, a later step (outlined in LY-050): a new connector protocol method `deliver(batch)` with an export schema in code, a cap per instance, and counts audited. The first candidate: closed work items and dispositions without CID, for the bank's management reporting. It is not part of v1, because a sink is a new kind of egress and deserves its own review.
- **Mock world first** (ADR 0018 K13). The mock world gains a Databricks model (LY-030): the Files API into an in-memory volume, and the Statement API answering exactly the adapter's and the definition's named statements over in-memory tables. This is not a SQL engine. The definition can then be tested, scenario-tested and promoted like any connector, offline.

### 9. Relation to ADR 0011, 0013, 0015, 0016, 0017 and 0018

- **ADR 0011.** Flows are unchanged, still executed only in the sandbox. The layer is a derived label, and `ingest` is retired for new flows (L2).
- **ADR 0013.** Amended as in section 3.8. Signals stay the Silver store under row level security. Bronze is a new, short-lived store next to it.
- **ADR 0015.** Shadow runs gain recorded batches (L8). Canaries gain the Bronze steps. The rejection of PROD data in TEST tenants stands (LG9).
- **ADR 0016.** Decisions are Gold. `decisions.input_refs` records what a decision read. Decision flows keep their batch built by the capability.
- **ADR 0017.** A new domain **`layers`** (proposed CF-056; to be added to `docs/history/config/CONFIG_BACKLOG.md`, see the backlog's "Changes needed elsewhere"):
  - **Contents:** retention days within the bounds, Bronze on or off per source, the per-source byte budget, the cap and the shipped sources of an external backend.
  - **Owner approval** (by `ciso-office`) for every widening: a longer retention, a source added to Bronze or to shipping, a higher cap.
  - **Guardrails LG6 to LG8 stay code.**

  The backend's **instance** (workspace host, principal, volume path, warehouse id) is a connector instance in the `connectors` domain (CF-053). The `rbac` domain gains `bronze.raw_read`, which G6 and G7 already keep away from `platform_admin` and `auditor`.
- **ADR 0018.** Bronze is the output of the connector definitions:
  - each Bronze row records the connector version and the request name;
  - the read shadow of a connector version (CN-021) is unchanged;
  - for a **mapping-only** change, the connector page may also show a comparison over the recorded Bronze payloads. This works where the payload holds the mapped fields: not for the baseline v1, which drops `@knots.event` from the payload, but for a native mapping like `defender-xdr` v2;
  - the Databricks backend uses a connector instance and the broker (LG12);
  - Databricks as a product is a connector definition (section 8).

### 10. Concretely: tables, routes, roles, events

**Tables.** One migration, LY-001: the next free number when it starts. The latest today is `0018_topology_counts.py`; `docs/history/config/CONFIG_BACKLOG.md` CF-001 still names `0018_config.py`, which clashes; see L18.

- `bronze_events`, partitioned by day:
  - `received_at`, `id` (primary key together);
  - `source_id`, `connector_version` (null = code), `request_name`, `transport_id`, `event_kind`, `occurred_at`;
  - `entity_ids` (jsonb array);
  - `payload` (text, lz4, null when dropped), `payload_bytes`, `payload_sha256`, `payload_dropped`;
  - `classification`, `testing`;
  - `outcome` (`emitted`, `ignored`, `rejected`, `duplicate`), `reason`, `flow_id`, `flow_version`;
  - `shipped_at`.

  Content columns are insert-only (trigger), with forced row level security (section 3.3).
- `bronze_evidence`: the same columns plus `ticket_id` and `held_at`; row level security follows the work item; deleted with the work item's retention only.
- `bronze_seals`: append-only; `source_id`, `hour`, `row_count`, `root_sha256`, `sealed_at`, `audit_record_id`.
- `bronze_counters`, per source and hour: `stored`, `bytes`, `dropped_budget`, `shipped`, `gaps`. Counts only, no row level security.
- `layer_backends`: append-only activations: backend id, adapter version, instance id, configuration hash, conformance report id, kind (`activate` or `deactivate`), by, approved by, owner approved by, change ticket, reason.
- `layer_conformance_reports`: backend, version, configuration hash, cases with pass or fail, environment, ran at, report hash, uploaded by.
- `layer_shipments`: backend, source, file name, first and last id, rows, SHA-256, shipped at, reconciled at, reconciled rows.
- `reprocess_runs`: flow, version, window, reason code, requested by, approved by, change ticket, status, counts.
- `shadow_runs` gains `recorded` (bool), `window_from`, `window_to`.
- `signal_flow_origins` gains `reprocessed`.
- `decisions` gains `input_refs` (jsonb, ids only, at most 64).
- `context_sections` gains `connector_version`.
- The functions `bronze_stats(from, to)` (counts per source and day, for `platform_admin` without system scope, like `signal_stats()`) and `bronze_purge(before)` (owner role).

**Routes:**

| Route | Who | What |
| --- | --- | --- |
| `GET /layers` | `platform_admin`, `soc_lead`, `auditor` | backend state, retention, counts per layer and source, seals, gaps |
| `GET /layers/bronze/stats?from=&to=` | the same | counts per source and day |
| `GET /tickets/{ticketId}/lineage` | the work item's readers | section 4 |
| `GET /signals/{signalId}/raw` | `incident_responder`, `analyst_l2` (linked, clearance, need-to-know) | the raw item, masked; audited `bronze.raw_viewed` |
| `POST /flows/{flowId}/versions/{version}/shadow-runs` | `platform_admin` | unchanged, plus an optional `recorded` window |
| `POST /flows/{flowId}/reprocess-runs` | `platform_admin` | a request: window, reason code, justification |
| `POST /reprocess-runs/{id}/approve`, `.../reject` | `soc_lead`, not the requester | starts it, or ends it |
| `GET /layers/backends`, `.../{backendId}` | readers | activations, reports, shipping |
| `POST /layers/backends/{backendId}/conformance-reports` | `platform_admin` | upload a signed report (from `vs-layers conformance`) |
| `POST /layers/backends/{backendId}/activate` | another `platform_admin`, after owner approval | LG11 |
| `POST /layers/backends/{backendId}/approve-owner` | `approver` in `ciso-office`, not the requester | owner approval |
| `POST /layers/backends/{backendId}/deactivate` | `platform_admin` | immediate, with a reason |

**Roles and actions:**

- `layers.read`: `platform_admin`, `soc_lead`, `auditor`.
- `bronze.raw_read`: `incident_responder`, `analyst_l2`.
- `flow.reprocess_request`: `platform_admin`.
- `flow.reprocess_approve`: `soc_lead`.
- `layers.backend_activate`, `layers.backend_deactivate`, `layers.conformance_upload`: `platform_admin`.
- `layers.backend_approve_owner`: `approver` in the owner group.

The rules go in the policy tables now (`engine.RULES`), and in the RBAC document once CF-011 has landed.

**Audit events:**

- `bronze.sealed`, `bronze.purged`, `bronze.evidence_held`, `bronze.budget_exceeded`, `bronze.raw_viewed`, `bronze.integrity_failed`;
- `flow.replay_started`, `flow.replay_finished`, `flow.reprocess_requested`, `.reprocess_approved`, `.reprocess_rejected`, `.reprocess_finished`;
- `layers.conformance_uploaded`, `layers.backend_owner_approved`, `layers.backend_activated`, `layers.backend_deactivated`, `layers.gap_recorded`, `layers.reconciliation_mismatch`, `layers.decommissioned`.

Requests, approvals, activations and deactivations carry their justification in their audit record and write no activity entry (BD-001: there is no work item).

**Metrics:**

- `knots_bronze_rows_total{source,outcome}`, `knots_bronze_bytes_total{source}`, `knots_bronze_dropped_total{source,reason}`;
- `knots_bronze_write_seconds` (histogram);
- `knots_layers_ship_lag_seconds{backend,source}`, `knots_layers_gaps_total{backend,source}`, `knots_layers_reconciliation_mismatch_total{backend}`.

### 11. Migration without a behaviour change

1. **Vocabulary (LY-001).** The layer is derived, the UI labels follow it, and `ingest` is refused for new flows. No flow uses `ingest`, so nothing changes.
2. **The store (LY-010).** Tables, functions and the built-in backend, with their own tests. Nothing calls them yet.
3. **The intake writes Bronze (LY-011).** **Proof:**
   - the signal intake suite (`apps/worker/tests/signal_intake/`, including `test_review.py`) and the flow-run suites pass **unchanged**;
   - a new equivalence test runs the same batches with Bronze on and off and compares the stored signals, counters and cursors, which must be equal row for row;
   - the latency benchmark meets the budget of section 6.4;
   - a live reset on an isolated stack shows the same work items, ids and sources dashboard.

   `VIBESOAR_BRONZE_ENABLED` defaults to `true` after this issue. Switching it off is a deployment setting for an emergency, with a banner.
4. **History.** Signals from before Bronze (the seeded and backfilled history) show "not recorded" in their lineage. The 30-day backfill writes Bronze only for its last 14 days, so the demo has replayable history.
5. **Lineage, the UI, replay and reprocessing (LY-012, LY-020, LY-021)** add features and change no existing answer: the existing API tests pass unchanged.
6. **No data leaves** the deployment until an external backend is activated with owner approval (LY-031 and LY-022). The demo never activates one against a real workspace. It activates the mock world's model on an isolated stack in LY-040.

### 12. Threats and answers

These are the proposed entries for `docs/threat-model.md`, a new section 16 "Layers, the Bronze store and the lakehouse backend". Section 14 is reserved for CF-040 and section 15 for CN-040. LY-040 writes them, each with a named test. This ADR does not write them there.

| ID | STRIDE | Threat | Answer | Residual |
| --- | --- | --- | --- | --- |
| LY-T1 | I | **Bronze as a honeypot**: one more store full of raw client data | Short retention (14 days, LG7); the source ceiling as classification (LG6); forced row level security, no person reads unlinked rows; raw view for two roles on linked items, audited; never in logs; encryption at rest by the database and disk (NFR-09, runbook) | A database superuser reads everything, as for signals. Runbook: separate DBA duties, audited superuser access |
| LY-T2 | I | **Replay as an exfiltration channel or oracle**: a candidate flow run over weeks of raw items, leaking through counts | Replay is a shadow run (LG9): sandbox, no network, PROD cap, no lookups, output dropped, counts and field names that must be keys of the item; at most 50 batches per run; every replay audited | A few bits per run through counts (KT-N5), accepted as for shadow runs |
| LY-T3 | I | **PROD data in TEST** through Bronze | Replay never feeds a TEST tenant or a scenario (LG9); scenarios stay synthetic (ADR 0015) | none known |
| LY-T4 | T, R | **Raw evidence altered or deleted** to hide an attack or frame someone | Append-only by trigger; hourly seals in the hash chain and signed checkpoints (LG5); the hash checked on every read; `vs-layers verify`; evidence copies follow the work item | The shared `app_rw` login (LT-C5) could insert false rows before a seal. The seal fixes the hour's set, and the product's own record disagrees |
| LY-T5 | R, I | **Lakehouse administrators or provider staff read or alter shipped data** outside KNOTS | No CID (LG8); customer-managed keys; least-privilege principals (KNOTS cannot modify what it shipped); Databricks audit logs to the SIEM; reconciliation against seals detects altered, lost or added rows | Reads by the bank's own lakehouse admins are visible only in their audit logs. Reviewed by the second line, not by KNOTS |
| LY-T6 | I | **Foreign authority access and data residency** (a US provider) | Switzerland North with Swiss storage; customer-managed keys from the bank's HSM; no CID; the backend is optional and the operational function never depends on it; the bank's FINMA and DORA assessment before activation (L14) | A legal residual that the bank accepts in its outsourcing assessment, or it does not activate the backend |
| LY-T7 | D | **A lakehouse outage or slowness blinds detection** | Never on the hot path (LG3); bounded spool; gaps counted; canary step `bronze_shipped` marks the backend degraded, not the flows | none known |
| LY-T8 | T, D | **Silent loss of Bronze**: a full spool, the byte budget, a failed purge copy | Every drop counted (`dropped_budget`, `gaps`), audited per source and day, shown on Admin → Layers, with metric alerts; the canary checks `bronze_recorded` | An attacker who floods one source can push its payloads past the budget. The metadata and hashes stay, and the flood shows as lag |
| LY-T9 | T | **Poisoned data read back from the lakehouse** (replay beyond local retention, hunt results) | Every Bronze row read back is re-hashed against its seal (LG5); hunt and baseline results are validated against the query kind's result model (ADR 0018 CG8) and go to flows only in the sandbox | none known beyond ADR 0018 CN-T10 |
| LY-T10 | T, I | **SQL injection through hunt templates** | Templates are content with four-eyes; one `SELECT` over the catalog's views; named parameters only, typed by the query kind; no free SQL (L15) | A template that is too wide by design. The owner approves every template change (ADR 0018 K5) |
| LY-T11 | I | **Lineage as an oracle**: an admin learns about a CID work item from counts or ids | Admins and SOC leads see counts per source and layer, never work item or signal ids; the lineage panel only for the work item's readers, under row level security | Counts by source and day, as on the sources dashboard today |
| LY-T12 | I | **Retention not honoured on the lakehouse** (time travel, clones, exports) | `DELETE` and `VACUUM` by the bank's job; KNOTS' monthly `purge_effective` check; the 7-day physical horizon documented; clone and export rights not granted to people by the reference | Copies the bank's users make outside the grants. The bank's data governance |
| LY-T13 | T | **Reprocessing fabricates or duplicates cases**, or reopens closed ones | Only rejected items, four-eyes with a SOC lead; ids from the same key, so de-duplication holds; never a rewrite (LG10); late signals marked; normal correlation rules, which never join closed incidents | A reprocess after a long outage opens several late cases at once. The escalation budget per source and hour still applies |
| LY-T14 | E | **Switching to a weaker backend to bypass controls** | Activation needs a conformance report for exactly that version and configuration, a second admin and owner approval (LG11); the built-in store always stays active; deactivation is immediate | Collusion of two admins and the owner approver. The justification and the audit records of every step |
| LY-T15 | T | **Canary data pollutes analytics, or real data poses as canary** | `testing` is shipped as a column and filtered by the views; it is set only by the intake's registration check (LV-013), never by content | none known |
| LY-T16 | I, E | **The backend's credential is stolen or misused** | OAuth client through the secrets provider and the broker only (LG12); workload identity federation where possible; the principal can write only the landing volume and read the catalog | A stolen secret lets someone read the shipped (non-CID) copy. Rotation and the SIEM's watch on the principal |

## Consequences

- The flows have the structure the user asked for, with names that match what the code does. The UI shows three bands everywhere: Flows, Topology, the flow page, Lineage.
- KNOTS gains a raw store it did not have. That buys:
  - replays and shadow runs without waiting for traffic;
  - recovery of what a broken flow rejected;
  - raw evidence for every case;
  - lineage from every work item and decision down to the item a product sent.

  The price is one more table holding client data for 14 days, with its seals, purges and row level security, and a few tens of milliseconds per poll.
- ADR 0013's line about the SIEM changes: KNOTS keeps a short raw copy of its own intake. The SIEM and the lakehouse stay the systems of record for raw logs.
- A bank with a lakehouse can ship Bronze and Silver history there and hunt over months, through a connector, without making KNOTS depend on it. A bank without one loses nothing. An air-gapped bank does not even carry the code.
- The agreement "Bronze and Silver on a pluggable backend" is honoured as **storage**, not as **execution**: every flow keeps running in the KNOTS sandbox. Running flows on Databricks is written down as not offered, with the reasons, so the question has an answer when a bank asks.
- The guarantees become a conformance suite that any future backend must pass, not a paragraph.
- New work outside this backlog: a `layers` domain for ADR 0017, a paging strategy and two query kinds for ADR 0018, and section 16 of the threat model.

## Alternatives considered

- **Keep the stages, add no layers.** Rejected: the user wants the medallion structure, and the layers make visible the two things the code hides today. Bronze is not stored, and three event streams bypass the signal store.
- **Make the layer a field authors set.** Rejected: a flow could claim to be Silver while acting on Gold. The layer is derived from the stage, which the API already fixes once a flow is registered.
- **Rename the stages to `bronze_*`, `silver_*` and `gold_*`.** Rejected: it breaks the database enum, every notebook's metadata, ADR 0016's decision points and the documentation, and gains nothing a derived label does not give.
- **No Bronze store; keep relying on the SIEM.** Rejected: no replay, no reprocessing, no raw evidence, and no lineage below the signal. It also requires a SIEM query from an air-gapped deployment, which ADR 0013 already rejected for signals.
- **Bronze as long-term raw retention in KNOTS** (months or years). Rejected: that is the SIEM's and the lakehouse's job. It would grow the most sensitive table without bound, and invite KNOTS to become a log platform.
- **Bronze in `jsonb`.** Rejected: key order and number formatting change, so a replay would not see what the flow saw. A GIN index would tempt queries over raw client data.
- **An object store (MinIO, S3-compatible) for the built-in Bronze.** Rejected for v1: another component to run, secure and back up in an air-gapped install, while daily partitions in PostgreSQL meet the volume. It stays possible as a second built-in backend behind the same interface.
- **Kafka or another log for intake** (ADR 0013 already deferred it). Still deferred: the Bronze table gives replay without a new platform.
- **Databricks as the system of record for Bronze and Silver**, with KNOTS reading from it. Rejected: the 5 s path, row level security on the working set, and an outage of the workspace would stop detection for every source (sections 5 and 6).
- **Silver flows executed on Databricks** (execution mode). Not offered in v1: the sandbox, proof of the code that ran and four-eyes over all administrators cannot be met (section 6.3). It may be revisited for batch flows that feed no Gold record, with a written risk acceptance (L10).
- **Lakeflow Declarative Pipelines (Delta Live Tables) as the medallion engine.** Rejected for KNOTS' own data, for the same reasons as execution mode, plus lock-in. A bank may of course use it on its side of the volume.
- **Delta Sharing from KNOTS to the lakehouse**, so KNOTS serves the data instead of pushing it. Rejected: KNOTS would run a sharing server reachable from the cloud, which is an inbound path into the bank. The push through a private endpoint keeps all connections outbound.
- **The Databricks SDK or a JDBC/ODBC driver.** Rejected: large dependencies (NFR-10), credentials handled outside the broker, and features KNOTS does not need. Two REST APIs through the existing broker suffice.
- **Ship CID pseudonymised** (keyed hashes of entity keys, payload dropped). Deferred (L12): it is useful for hunting, but a key management and re-identification design of its own.

## Open decisions for the user

**Answered on 2026-11-02: the user accepted every recommendation below (L1 to L18) as written.** The answer is recorded after each decision; `docs/history/layers/LAYERS_BACKLOG.md` section 1 lists the same decisions as accepted.

Each has a recommendation, which the backlog uses as its default (`docs/history/layers/LAYERS_BACKLOG.md`, decisions L1 to L18). The prefix L is the user's choice. Outside these two files, write "LAYERS L<n>" so they are not confused with LIVE's L1 to L12 (ADR 0015).

1. **L1, vocabulary.** Recommendation: Bronze, Silver and Gold in the UI and the docs. The layer is derived from the stage (`STAGE_LAYERS`), and the stage names stay. **Answer (2026-11-02): accepted as recommended.**
2. **L2, the `ingest` stage.** Recommendation: keep the value for compatibility, refuse it for new flows (`stage_retired`), and show it as Silver. Bronze has no flow stage: it is the connector definitions of ADR 0018. **Answer (2026-11-02): accepted as recommended.**
3. **L3, `enrich`, `correlate` and `route`.** Recommendation: all Gold. `enrich` enriches work items; `correlate` and `route` stay code and configuration (CF-050) and remain reserved. No Silver signal enrichment in v1. **Answer (2026-11-02): accepted as recommended.**
4. **L4, the Bronze store.** Recommendation: on by default for every intake source except `portal`; unlinked items 14 days (bounds 1 to 90); linked items as long as their work item; a 2 GiB budget per source and day, with metadata only beyond it. An env setting now, the ADR 0017 domain `layers` later, with owner approval for every widening. **Answer (2026-11-02): accepted as recommended.**
5. **L5, what Bronze keeps.** Recommendation: every item committed with its batch, including the items the flow ignored or rejected. Never the transport rejects. **Answer (2026-11-02): accepted as recommended.**
6. **L6, classification.** Recommendation: the source's ceiling, declared in code (`cid` when undeclared), never lowered; forced row level security; `platform_admin` counts only. **Answer (2026-11-02): accepted as recommended.**
7. **L7, the raw view.** Recommendation: `incident_responder` and `analyst_l2`, for linked items of work items they can read, masked by need-to-know, every view audited. Auditors see metadata only. The fallback, if you prefer, is no human raw view at all. **Answer (2026-11-02): accepted as recommended.**
8. **L8, recorded shadow.** Recommendation: recorded batches of the last 7 days count toward the shadow gate (N = 3), shown as recorded on the promote page. Offline comparison of ADR 0018 mapping-only changes later. **Answer (2026-11-02): accepted as recommended.**
9. **L9, reprocessing.** Recommendation: only items the PROD version rejected, within retention; requested by a platform admin, approved by a SOC lead who is not the requester; never a rewrite of stored signals; marked late. **Answer (2026-11-02): accepted as recommended.**
10. **L10, what a backend may do.** Recommendation: storage only in v1 (the Bronze copy and Silver history). Every flow executes in KNOTS; the operational Silver set and Gold always stay in PostgreSQL. Execution on a lakehouse is not offered. Revisit it only for batch flows that feed no Gold record, with a written risk acceptance. **Answer (2026-11-02): accepted as recommended.**
11. **L11, packaging.** Recommendation: the Databricks adapter is an optional package in an image variant. The default and air-gapped images carry no lakehouse code. No Databricks SDK: REST through the ADR 0018 broker. **Answer (2026-11-02): accepted as recommended.**
12. **L12, the cap for an external backend.** Recommendation: `confidential`. CID never leaves in v1; it stays in the built-in Bronze store. Pseudonymised CID later, as its own design. **Answer (2026-11-02): accepted as recommended.**
13. **L13, hosting.** Recommendation: Azure Databricks Premium in Switzerland North only, with storage in Switzerland (ZRS, or GRS with Switzerland West), VNet injection, secure cluster connectivity, Private Link, public access off, and customer-managed keys from the bank's HSM. Serverless only with restricted egress verified in the region. **Answer (2026-11-02): accepted as recommended.**
14. **L14, activating a backend.** Recommendation: a deployment setting plus an activation in KNOTS. The activation needs a passing conformance report for that adapter version and configuration hash, a second platform admin, and owner approval by `ciso-office`. Any platform admin may deactivate at once. The bank's outsourcing assessment (FINMA Circular 2018/3, DORA Art. 28 to 30) is recorded on the change work item before activation. **Answer (2026-11-02): accepted as recommended.** **Amended 2026-11-03 (BD-001):** recorded in the bank's change management and named in the activation's mandatory justification; KNOTS reads no work item.
15. **L15, Databricks as a product.** Recommendation: a connector definition (ADR 0018) over the SQL Statement Execution API, `INLINE` results only, with hunt templates as named, parameterised statements, and UEBA peer baselines as a query kind. No free SQL in v1. A sink (`deliver`) later, as its own review. **Answer (2026-11-02): accepted as recommended.**
16. **L16, Bronze integrity.** Recommendation: an hourly seal per source (count and root hash) in the audit chain, with the hash checked on every read and `vs-layers verify`. **Answer (2026-11-02): accepted as recommended.**
17. **L17, the direct paths.** Recommendation: record the event streams of VS-020 detection and KNOTS Simple Detection in Bronze through a **tap** in their poll, with their behaviour unchanged and proven so. Their alerts link to their Bronze items by the alert key. Merging those streams into the signal intake changes which alerts open incidents, so it is a later design of its own. UEBA's and enrichment's queries stay live lookups, with the connector version in their lineage. **Answer (2026-11-02): accepted as recommended.**
18. **L18, order and numbering.** Recommendation: waves Y0 to Y2 start once this ADR is accepted, independently of CONFIG and CONNECTORS. Wave Y3 (the lakehouse) starts after CN-020, CN-021 and CF-053 (or K9's env resolver). Every migration takes the next free number when its issue starts, never a number fixed in advance. **Answer (2026-11-02): accepted as recommended.**
