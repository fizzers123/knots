# Signal intake (`vibesoar_worker.signals`, KN-013)

Every item a source delivers becomes a `Signal` in its own store (ADR 0013), is validated at the boundary, counted, and handed to detection, which correlates it into a work item or records why not.

```
source ─► fetch_events(cursor) ─► per item: ConnectorEvent, depth, size ─► normaliser ─► SignalRecord ─► Signal ─► store ─► detection
          (own timeout, breaker)            (transport_schema, too_deep, oversize)  (per source)  (strict)   (contract)
```

## Tasks

| Task | Schedule | What |
|---|---|---|
| `vibesoar.signals.poll` | every 5 s (lock and queueing lock `signals-poll`) | reads and stores every configured source concurrently, each isolated, then correlates the new signals of all sources in the order they were observed |
| `vibesoar.signals.ingest_reported` | queued by the API (`vibesoar_api.signals.queue_*`, KN-015) | one staff report (`portal`) or reported mail (`report-phishing`), stored linked to the portal's work item |
| `vibesoar.signals.phishing_triage_notes` | every 10 s (lock and queueing lock) | the system note of each recorded phishing triage verdict (see Phishing triage) |
| `vibesoar.signals.purge` | daily at 03:17 (lock and queueing lock `signals-purge`) | deletes unlinked signals older than the retention, and the intake counters of those hours (see Retention); then the Bronze purge (see Bronze) |
| `vibesoar.layers.seal` | hourly at minute 7, queue `layers` (lock and queueing lock `layers-seal`) | seals the hour before last per source, and any earlier hour of the Bronze retention left unsealed (see Bronze) |
| `vibesoar.layers.partitions` | daily at 00:41, queue `layers` (lock and queueing lock `layers-partitions`) | creates the Bronze partitions of today and 7 days ahead |

## The normaliser interface (KN-014 replaces the Python normalisers)

`normalisers.Normaliser` is the only thing the intake depends on:

```python
class Normaliser(Protocol):
    @property
    def source_id(self) -> str: ...
    def normalise(self, batch: Sequence[ConnectorEvent]) -> list[Outcome]: ...
```

- One `Outcome` per item, in order: `EMITTED` with `record` (a JSON object of `SignalRecord`'s fields: `externalId`, `kind`, `severity`, `title`, `observedAt`, `entityRefs`, `classification`, `category`, `techniques`), `IGNORED` (not a signal, for example another event kind), or `REJECTED` with a `reason` code and field names (never values).
- The intake calls `normalise` in a worker thread (`asyncio.to_thread`), so a flow normaliser that runs a sandboxed kernel never blocks the event loop; a normaliser must therefore be safe to call from a thread (the built-in ones are pure functions).
- A record carries no `id`, `sourceId`, `receivedAt`, `ticketId` or `disposition`: the intake sets them, so a normaliser can neither pose as another source nor link or suppress anything.
- `normalisers.register(normaliser)` replaces the built-in one for its source; `normaliser_for(source_id)` is what the intake calls. A KN-014 flow normaliser runs the source's flow on the batch and returns the records it emitted through `knots.emit_signal()`. Nothing else changes.
- Whatever a normaliser returns is validated again: `SignalRecord` (strict, unknown fields rejected), then the contract `Signal`. A broken record is rejected and counted (`record_schema`, `contract`). A normaliser that raises fails closed for the batch (`normaliser_error`); the built-in ones never raise for a bad item.
- Built in: `sentinel`, `defender-xdr`, `defender-office`, `entra-id-protection`, `fortianalyzer`, `dlp-gateway`, `report-phishing`, `portal` (one module each in `normalisers/`). Each parses its product's own shape with a Pydantic model (Sentinel's `Entities` JSON string, Graph `alerts_v2` evidence, O365 timestamps without a zone, FortiAnalyzer epoch seconds, the DLP gateway's local time and numeric severity).

## Boundary rules

- **Per item:** the intake reads a source itself (with its own timeout and breaker per source) and validates every fetched item as a `ConnectorEvent` on its own; a broken one is rejected (`transport_schema`) and the rest go on. Payloads nested deeper than 24 levels are `too_deep`.
- **Size and volume:** a payload over `VIBESOAR_SIGNALS_MAX_PAYLOAD_BYTES` (64 KiB) is rejected (`oversize`) before parsing; at most `MAX_BATCH` (2,000) items per source and poll, the rest waits for the next poll, so a flood or a backlog shows as lag. Embedded JSON strings are capped at 32 KiB; deep nesting rejects that item only.
- **Isolation:** sources are read concurrently, each with `VIBESOAR_SIGNALS_READ_TIMEOUT_SECONDS` (20 s) and a circuit breaker (`BREAKER_FAILURES` 5, `BREAKER_RESET_SECONDS` 30) and a broad `except`, so one hanging or broken source never holds up another beyond its own timeout. Correlation failures are caught per signal and counted (`vibesoar_signals_correlation_errors_total`); the signal stays `new`.
- **Time:** an item seen more than 5 minutes in the future (`future`) or more than 90 days ago (`too_old`) is rejected.
- **Text:** titles are one line of plain text, control and bidirectional characters removed, at most 300 characters: `SignalRecord` cleans whatever a normaliser or flow emits (`detection.text.plain_text`), and VS-020 alert signals are cleaned the same way. Detection escapes them again in markdown; the UI shows them as text.
- **Entities:** only valid `<kind>:<key>` ids (host names, IPs parsed by `ipaddress`, domains, SHA-256, message ids); anything else is left out of the signal. **Users:** only an account in an internal domain (`VIBESOAR_SIGNALS_INTERNAL_DOMAINS`, default `privatbank.example`, `corp.privatbank.example`; `VIBESOAR_SIGNALS_INTERNAL_NETBIOS`, default `PRIVATBANK`) becomes `user:<login>`; other domains stay qualified (`user:<login>@<domain>`); a bare name without a domain is unverified and becomes no entity (the portal's authenticated login is the exception).
- **Reported mails:** each report is its own signal (external id `rpt-` + SHA-256 of Message-ID, reporter and time reported), so two people reporting one mail are two signals; the Message-ID is the `mail:` entity both link to. A "clean" verdict only adds a hint to the title (`Reported mail (looks clean): …`); reports are never closed automatically, because the sender controls SPF, DKIM and DMARC of their own domain.
- **Classification floor:** a source's `min_classification` (`dlp-gateway`: `confidential`) is the lowest a signal of it may carry; DLP hits on client data are `cid`. A normaliser cannot downgrade.
- **Logs:** source id, reason code and field names only, never a payload value (NFR-07, NFR-15).

## Phishing triage (SM-014)

Every **live** reported mail the intake stores (`report-phishing`, kind `reported_mail`, from the mailbox poll or the portal hand-over; not the simulator's history, not canary signals) gets a `phishing_triage` decision request about `signal:<id>` in the transaction that stores it (`phishing_triage.py`), and the decision task `vibesoar.decisions.detection` is queued after the commit. KNOTS Simple Phishing Triage (`capabilities/detection/decide-phishing-triage.ipynb`, which continues the flow `simple-phishing-triage`) decides it; without a promoted flow the verdict is `unknown` (fail closed).

- **The context is KNOTS data only:** `authResults` (SPF, DKIM, DMARC; dropped entirely when one is missing or unknown, so the flow fails closed), `sender` with `senderReputation` (labels and confidence of the domain entity, `internal` entities only), `urls` (link domains with labels, at most 20), `attachments` (file reference, extension, the `verdict` a sandbox recorded on the file entity), `campaign` (other reports of the same Message-ID or attachment in 7 days: counts only). Never the subject line, a file name, a URL path or the reporter's text.
- **Never blocking:** the request runs in a savepoint; if building the context fails, the signal is stored anyway (logged by error class) and a person triages it.
- **The note:** `vibesoar.signals.phishing_triage_notes` writes one `phishing_triage.noted` outbox event per recorded verdict whose report belongs to a work item (its security report or the incident it joined), within 30 minutes of the verdict: one system note ("KNOTS triaged the reported mail as malicious, flow simple-phishing-triage v1 via KNOTS Simple Phishing Triage", or the fail closed reason) and one audit record. The event id is derived from the decision id, so a verdict is noted at most once. Testing (canary) decisions are never noted.
- **A verdict never acts.** Starting the purge playbook on a verdict needs an automation rule condition on it, which is a pending contract change; the built-in rule `phishing-purge-reported` is unchanged.

## Canary signals (LV-013)

`Signal.testing` is set here and only here, by `vibesoar_policy.testing.classify_signal` (security review LR-1): a signal is `testing` only when a canary run **registered** its id before injecting (`canary_runs.registered_signal_ids`, looked up once per batch, valid for `VIBESOAR_SIGNALS_CANARY_REGISTRATION_HOURS`, 24) **and** every entity it names is one of that run's declared canary entities (`canary_runs.canary_entity_ids`). A normaliser or flow cannot set it; names alone never do (an attacker can rename a host `canary-*`), and a real alert that also names a canary address stays real. A signal that looks like a canary without a registration is **real**: `signals.integrity_reason = canary_impersonation`, `vibesoar_signals_canary_impersonation_total{source}` (alert on any increase), a warning log (counts only) and one `signal.canary_impersonation` outbox event once its correlation decided (one audit record and a system note "possible tampering" on the item it opened or joined; ids and entity kinds only). The database refuses `testing` without the registration (migration 0015). The flag is stored with the batch (same transaction) and handed to detection, which keeps test and real data apart. Canary signals are left out of the business metrics (`received`, `correlated`, `suppressed`, `false_positive`, lag) and, in the database, out of `signal_stats()`.

`SignalIntake.read_problem(source, since)` tells the canary runner (LR-4) whether this process's reads of a source failed since a run started (`source_outage`) or its breaker is open (`breaker_open`), so a canary failing during an outage is an `error` and degrades nothing.

## Store

- Signal id = UUIDv5(source, transport item id). Reading an item again (cursor boundary, restart, second worker) conflicts on the primary key and is ignored. A different item with an external id already stored conflicts on `UNIQUE (source_id, external_id)`: a **duplicate**, counted in `signal_intake_counters` and never stored twice. Rejected items are counted there too (by hour of receipt).
- **Cursor per source** in `signal_source_cursors` (migration 0012): the publication time of the last item read and the ids processed at exactly that time (skipped when read again). It is saved in the transaction that stores the batch and only ever moves to an item that was processed, never forward by itself, so after an outage, a restart or a poison item the intake pages through the whole gap (`max_batch` per poll) and nothing is lost. Only a source read for the first time starts `VIBESOAR_SIGNALS_LOOKBACK_MINUTES` (60) back. Two workers on one source move it forward only (`greatest`).
- One advisory lock per source (`vibesoar.signals:<source>`), system scope (the worker is a system writer under RLS).

## Metrics (NFR-15)

Labels are connector ids from the configuration and fixed reason codes only.

| Metric | Meaning |
|---|---|
| `vibesoar_signals_received_total{source}` | signals stored |
| `vibesoar_signals_correlated_total{source}`, `_suppressed_total`, `_false_positive_total` | dispositions |
| `vibesoar_signals_rejected_total{source,reason}` | rejected at the boundary |
| `vibesoar_signals_duplicates_total{source}`, `_ignored_total`, `_refetched_total` | duplicates, non-signal items, items read again (also on the reported path) |
| `vibesoar_signals_correlation_errors_total{source}`, `_escalation_overflow_total{source}` | correlation failures; escalations over the hourly budget |
| `vibesoar_signal_source_errors_total{source}` | failed reads (unreachable, timeout, circuit open) |
| `vibesoar_signal_lag_seconds{source}` (histogram), `vibesoar_signal_source_lag_seconds{source}` | observed to stored |
| `vibesoar_signal_source_poll_lag_seconds{source}`, `_last_success_timestamp_seconds` | grows during an outage |

The metrics live in the default `prometheus_client` registry of the worker process, which the worker's health server serves at `/metrics` (port 8001, next to `/healthz` and `/readyz`). `vibesoar_signals_purged_total` counts the rows the retention purge deleted.

## Retention (ADR 0013)

Signals linked to a work item are kept as long as the work item. Unlinked ones (new, suppressed, false positive) received more than `VIBESOAR_SIGNALS_RETENTION_DAYS` ago (default 90, the same as the intake's `max_age_days`; at least 31, so the 30-day dashboard keeps its history) are deleted daily by `vibesoar.signals.purge` (`retention.py`), in batches of `VIBESOAR_SIGNALS_PURGE_BATCH` (5,000). The intake counters of the same hours go with them. The purge logs the cutoff and counts only.

**Legal holds** (AN-024, ADR 0029 IR7): the purge never selects a signal a hold holds (`legal_hold_active('signal', id)`), linked or not, until the hold is released; the delete guard on `signals` (migration 0053) refuses one anyway. The Bronze purge keeps a held row as evidence (`vibesoar_layers` README, Retention). Tests: `apps/worker/tests/legal_hold_purge/`.

## Bronze (LY-011, ADR 0019)

The intake keeps a short-lived, sealed copy of exactly the items it committed: Bronze, the built-in store of [`vibesoar_layers`](../../../../../packages/layers/README.md) (`bronze_events`, migration 0021).

- **Where.** In `SignalIntake.ingest`, inside the transaction that stores the batch's signals, counters and cursor, after them: one `BronzeWriter.write` with every item that passed the transport boundary (LAYERS L5). Bronze is therefore complete for every committed batch by construction.
- **What each row says.** The connector event as the connector produced it (canonical JSON and its SHA-256), received at, the source's ceiling as classification (`vibesoar_layers.ceilings`), the outcome (`emitted`, `ignored`, `rejected` with its reason code, `duplicate` for an external id the source delivered before), the step (`flow` with the PROD flow id and version that decided it, or `builtin`: the Python normaliser or the intake's own checks such as `future` or `record_schema`), `testing` from the canary classification (a registered canary item, also when it was rejected), and `connector_version` and `request_name` (`null` until CN-021 reports them).
- **What it never holds.** The transport rejects (`transport_schema`, `too_deep`, `oversize`), the `portal` source, and a held batch: nothing of it is committed, and it is written when it finally is. A re-read is not stored twice in one day's partition.
- **The savepoint.** The whole Bronze step (the canary registrations of the items that are no signal, the items, the write) runs in a savepoint after the batch's other changes are flushed. Whatever fails in it is rolled back to the savepoint, counted (`knots_bronze_dropped_total{reason="write_failed"}`) and logged by type, and the batch commits as it would without Bronze. With Bronze on or off, the stored signals, counters, cursors, flow origins and work items are row for row the same (`test_bronze_equivalence.py`).
- **Off.** `VIBESOAR_BRONZE_ENABLED=true` by default. `false` is an emergency setting of a deployment: the worker's `/readyz` then carries `"warnings": ["bronze_disabled"]` and `knots_bronze_enabled` is `0`.
- **Seals.** `vibesoar.layers.seal` (`retention.seal_due`) seals, per source with rows in it, every hour up to the hour before last and from the start of the retention (count and root hash, one `bronze.sealed` audit record each). An hour is never sealed while a commit may still land in it; a late write into a sealed hour is skipped and counted (`hour_sealed`), never stored behind its seal.
- **Retention.** The daily purge also runs `retention.purge_bronze`: whole UTC days older than `VIBESOAR_BRONZE_RETENTION_DAYS` (14) are dropped through `bronze_purge`, after the rows of linked signals were copied to `bronze_evidence`; canary rows go after 2 days; one `bronze.purged` audit record per source and day. It runs whether or not Bronze is on now.
- **`reprocessed`** (for LY-020). `ingest(..., reprocessed=True)` takes items from Bronze back through the intake: the flow normaliser does not record the origins (`FlowNormaliser.decide(record_origins=False)`), the intake records them for the new signals in the batch's transaction with `reprocessed = true`; nothing is written to Bronze again, and passing a `cursor` is refused.
- **The flow version.** `flows.FlowNormaliser.decide(batch, hold=...)` returns the outcomes with the flow version and run that decided them (`DecidedBatch`); `normalise` and `normalise_or_hold` are `decide` without them. Normalisers without `decide` count as `builtin`.
- **Latency.** At most +50 ms (p95) for 500 items of 3 KiB and +200 ms for 2,000 (`test_bronze_latency.py`, measured inside each batch; run it with `-s` for the figures).

| Metric | Labels | What |
|---|---|---|
| `knots_bronze_rows_total` | `source`, `outcome` | rows stored |
| `knots_bronze_bytes_total` | `source` | canonical payload bytes stored |
| `knots_bronze_dropped_total` | `source`, `reason` | `budget` (metadata and hash kept), a writer skip (`hour_sealed`, `outside_partitions`, `unrecordable`, `payload_too_large`), `write_failed`, `invalid_item` |
| `knots_bronze_write_seconds` | | the time the Bronze step adds to a batch's transaction |
| `knots_bronze_enabled` | | `1` while the intake writes Bronze |

## Simulator and history

- `VIBESOAR_SIGNALS_SIMULATOR=live`: the worker registers the eight simulated sources (`vibesoar_connectors_mock.sources`) in a registry of their own and reads them in real time. Default `off`; `make dev` and docker compose (profile `full`) set `live` unless the variable says otherwise, the e2e overlay sets `off` (`E2E_SIGNALS_SIMULATOR`). The simulated sources authenticate like the products: each reads `<source id>/api-token` from the dev secrets file on every call, which `vs-sim dev-secrets` (`make setup`, `make dev`, the compose service `dev-secrets`) fills.
- `uv run vs-signals backfill --days 30` (also `python -m vibesoar_worker.signals`) writes the 30-day history for the dashboard through the same intake (about 44,000 signals, 20 s). Idempotent: re-reads are ignored and each hour's counters are set to the larger value, never added. History dispositions: suppressions as live; older medium-plus alerts and reported mails about half `false_positive`, the rest `new`; nothing correlated, no work item created.
- The backfill writes **Bronze for its last 14 days only** (`VIBESOAR_BRONZE_RETENTION_DAYS`), so the demo has replayable history, and then seals it up to the hour before last, as the seal task would. A second run stores nothing twice in Bronze either.

## Tests (`apps/worker/tests/signal_intake/`)

Database tests as `app_rw` under RLS: a malformed, oversize or future item is rejected, counted and never reaches a work item; duplicates are counted once and re-reads not at all; a FortiAnalyzer outage shows as read errors, growing poll lag, a late backlog and truncated (rejected) items while the other sources keep delivering; suppression and correlation dispositions; the DLP floor; the per-poll volume bound; portal reports linked to their work item; the backfill's rhythm, idempotency and that `signal_stats()` matches the stored rows and counters exactly. From the security review (`test_review.py`): a two-hour outage loses nothing; a 300-level nested item is rejected alone and later items are stored; a `cid` DLP signal never joins a `confidential` case; a burst of 2,000 alerts opens a bounded number of incidents; a hanging source does not hold up another; correlation errors are counted; every report of a mail is its own signal; re-reads on the reported path are counted.

Bronze (LY-011), each on a fresh database of its own (`bronze_support.py`), with a log capture that fails a test if a payload marker reaches a log line:

- `test_bronze.py`: Bronze holds exactly the committed items (transport rejects, a held batch and `portal` absent; a flow-rejected item present with its reason and flow version; a duplicate marked; a re-read stored once); the savepoint keeps a failing write from failing or changing the batch; Bronze off writes nothing; the budget keeps metadata and hash; `reprocessed` marks origins and writes neither Bronze nor a cursor.
- `test_bronze_equivalence.py`: the same scenario (every simulated source's traffic, malformed, oversize, too deep, future and transport-invalid items, a duplicate, a restart, a held batch, a source whose flow decides through the real `FlowNormaliser`, a canary look-alike, a linked report) with Bronze off and on: `signals`, `signal_intake_counters`, `signal_source_cursors`, `signal_flow_origins`, `tickets`, `ticket_tags` and the outbox are equal row for row.
- `test_bronze_retention.py`: seals up to the hour before last, idempotent, and verified intact; the purge with its evidence copy and audit events; the tasks and their locks; the backfill's 14 days.
- `test_bronze_canary.py`: the canary step `bronze_recorded`.
- `test_bronze_latency.py`: the benchmark.
