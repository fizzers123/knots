# Lineage and the raw view (LY-012)

ADR 0019 section 4 (lineage) and section 3.3 (LAYERS L7, the raw view). Two read routes, discovered by convention (`router`, `setup` installs the rate limiter).

| Route | Operation | Who | What |
| --- | --- | --- | --- |
| `GET /tickets/{ticketId}/lineage` | `getTicketLineage` | the work item's readers (full view) | signals with their Bronze state, VS-020 alerts, decisions with their inputs, context sections; ids and versions only |
| `GET /signals/{signalId}/raw` | `getSignalRaw` | `incident_responder`, `analyst_l2` | one linked Bronze item, masked by need-to-know; every view audited (`bronze.raw_viewed`); `Cache-Control: no-store` |

Rate limits per user and minute: 120 lineage reads, 30 raw views (429 `rate_limited`).

## `getTicketLineage`

- **Who.** `ticket.read` on the work item in the full view (`tickets.service.require_readable`). A requester-view caller, a caller who cannot read it and an unknown id all get 404. `platform_admin` reads no business data, so 404 too; admins and SOC leads see counts per layer on Admin → Layers (LY-022), never a work item's lineage unless they read the work item.
- **How.** Under the caller's row level security, one query per kind:
  - the work item's signals (`signals.ticket_id`, linked only: `vibesoar.unlinked_signals` is set empty), so a signal above the caller's clearance is not listed;
  - their flow version and run (`signal_flow_origins`, with `reprocessed`; absent means the Python normaliser);
  - their Bronze metadata through `bronze_lineage(ids)` (migration 0021, `SECURITY DEFINER`, metadata only, at most 500 ids). The API passes only ids it has already read under the caller's RLS;
  - the VS-020 alert keys of the `ticket.created` and `detection.alert_attached` outbox events. An alert's Bronze item is the item of its alert signal: same source, external id `alert:<id>`, the id `signal_id(source, "alert:<id>")` of `record_alert_signal`. LY-023's tap must record the alert under that id for its state to show;
  - decisions whose subject is the work item (`ticket:<id>`) or one of its signals (`signal:<uuid>`), with flow version or fallback reason and `inputRefs`;
  - context sections with source, `connectorVersion` and fetch time, and `bronzeRefs`: the sealed Bronze items a requests notebook answered them from (ND8, NB-024; below).
- **Bronze states.**
  - `retained`: in `bronze_evidence`, kept with the work item.
  - `sealed`: in `bronze_events`, and its hour has a seal.
  - `recorded`: in `bronze_events`, not sealed yet. `retainedUntil` is received plus `VIBESOAR_BRONZE_RETENTION_DAYS`, or plus 2 days for canary items.
  - `expired_before_link`: not found, but Bronze stored items of that source in that hour (`bronze_counters`), and the item is older than the retention. The purge dropped it before the signal was linked.
  - `not_recorded`: anything else, such as history from before Bronze, `portal`, or an item the writer skipped.
  - `awaiting_outcome` (on notebooks, ND3): the broker sealed the item before any notebook saw it, and the intake (or detection's tap) has not written its outcome into `bronze_outcomes` yet. The backlog calls this state "sealed"; the contract keeps `sealed` for "its hour is sealed". Once the outcome is written the item is `recorded`, `sealed` or `retained` with that outcome, as on the legacy path.
- **On notebooks (NB-024).** A signal from the intake has the id of its seal (`UUIDv5(source, transport id)`), so nothing changes for it. A VS-020 alert read through an intake notebook has no Bronze row of the tap's own: its item is the broker's seal of the alert's event, `bronze.seal_id(source, alert id)` (the worker's `signal_id`, the namespace pinned by a test), with detection's outcome (step `builtin:detection`). The alert, and its `alert:<id>` signal, show that seal when the tap's own id has no row; the raw view opens a signal's own item only, so such a signal is not `rawViewable`.
- **Context sections' sealed items (ND8, NB-024).** `context_sections.bronze_refs` (migration 0028) holds the ids a requests notebook cited in the answers a section was built from (the worker's enrichment keeps them). The lineage lists them in that order, at most 64 per section, as `{id, state}` and nothing else: `bronze_ref_states(ids)` (migration 0028, `SECURITY DEFINER`, at most 64 ids per call) answers `retained`, `sealed` or `recorded` for ids some section cites, and the API passes only the ids of sections of this work item. An id it does not answer is `expired_before_link` when Bronze recorded the section's source in the hour of its answer and the answer is older than the retention (request items are never kept as evidence), otherwise `not_recorded`. A section read without a notebook has none.
- **What it never shows.** No payload, title, message, section data, transport id or entity ids. On a `cid` work item read without `cid.reveal` (auditors, masked readers of their own team's case), `inputRefs` are empty, because they may name a client, like the activity's entity refs. `rawViewable` is `vibesoar_policy.layers.raw_read_allowed` for the item and the work item.
- **Masked times (AN-107, `times.py`).** Where the work item's `updatedAt` or `closedAt` is masked for the caller (`vibesoar_policy.masks_dates` on `tickets.service.masked_for`), every time of the lineage is withheld (`null`, named in `maskedFields`, `LineageMaskedField`): the signals' `receivedAt` and `observedAt`, the alerts' `attachedAt`, the Bronze items' `receivedAt`, `occurredAt` and `heldAt`, `retainedUntil`, the decisions' `decidedAt` and the sections' `fetchedAt`. Attaching an alert moves the work item's `updatedAt` in the same instant and its signal arrives seconds before; the rest bound them. Ids, versions, states and the order stay; `generatedAt` is the read's own time. No signal is `rawViewable` then, and `getSignalRaw` answers such a caller 404 before any row is read, as for a signal that is not linked (the raw item carries its times). A cleared reader gets `maskedFields: []` and every time (`tests/lineage/test_masked_lineage_times.py`).
- **Audit.** A `cid` work item's lineage writes one `ticket.read` audit record, like `getTicketContext`.

## `getSignalRaw`

The order is deny by default, with no oracle:

1. **Role, before any read.** `platform_admin` and `auditor` are refused even when they hold a raw-reading role as well (`role_excluded`), and every role without `bronze.raw_read` is refused (`no_rule`): `analyst_l1`, `soc_lead`, `approver`, `employee`. These callers get 403 for every id, known or not.
2. **Signal and work item.** The signal is read under RLS, linked only, and its work item must be readable in the full view. Otherwise 404.
3. **Row.** `vibesoar.bronze_raw` names this one id for the transaction and is cleared straight after the read. The raw-view policy then returns the row only within the caller's clearance and only while its signal is linked to a work item the caller sees. `bronze_evidence` is read first, then the first `bronze_events` row of the id. A canary (`testing`) row is never the raw item: it is outside every seal, so it could not be checked against one. If there is no row (unlinked, expired, never recorded), the answer is 404.
4. **Policy.** `raw_read_allowed(principal, BronzeItemFacts(row classification, work item))`. `not_linked` and `classification` answer 404, never 403.
5. **Hash and seal (LG5, ADR 0019 section 3.5).** `vibesoar_layers.bronze.row_check` re-hashes the stored payload. When the row is in `bronze_events` and its hour is sealed, the hour's count and root hash are recomputed as well (`hour_digest` over the hour's non-canary rows, ids and hashes only) and compared with the seal (`seal_check`). Under the caller's RLS the raw view sees only this one row, so the digest is read in system scope inside a savepoint that is rolled back right after, as `flows.reprocess` counts its rows; the scope never outlives the savepoint. A consistent forgery (payload, size and hash rewritten together) therefore fails as `seal_root`, an added or removed row as `seal_count`. On any mismatch the API writes one `bronze.integrity_failed` audit record (signal, source, hour, check), commits it and answers 409 `{"reason": "bronze_integrity"}`; the item is not shown and no `bronze.raw_viewed` is written. **An evidence copy (`bronze_evidence`) is checked against its own hash only**: its day was purged, so there is no hour left to recompute. Its integrity rests on the purge being its only writer (`app_rw` has no `INSERT` on it, migration 0024). Unsealed rows are checked by their hash; `vs-layers verify` fails an hour that the seal task should have sealed by now (`unsealed_hour`).
6. **Masking** (`masking.py`). `vibesoar_contracts.layers.MASKED` (`[masked]`) replaces each masked value:
   - **CID (ADR 0017 G3).** If the item or its work item is `cid` and the caller has no `cid.reveal` on the work item, every top-level value is masked and the field names stay. A raw payload has no field-level CID marking, so the view fails closed.
   - **Need-to-know (G13).** Any value under `uebaHr`, and any object with `"restricted": true`, at any depth, is shown only when `need_to_know.may_read` allows it: a working business role, the `need-to-know:<topic>` grant and clearance. A malformed envelope is masked for everyone.
   - **Depth.** Anything nested deeper than 32 levels is masked as a whole.
   - **Reporting.** `maskedFields` lists the masked dotted paths, as far as a `FieldPath` can carry them.
7. **On notebooks (NB-024).** A row the broker sealed carries no outcome itself (ND3): the view reads it from `bronze_outcomes` under the item's own raw-view policy (migration 0027) and shows `awaiting_outcome` until the intake wrote one.
8. **Audit.** Exactly one `bronze.raw_viewed` audit record per view. It is an outbox read event, so it never becomes an activity note. It carries the signal, work item, source, classification, payload hash, Bronze state, the number of masked fields, and the paths of need-to-know envelopes shown unmasked. It never carries a value. It is committed before the answer leaves.

Logs carry ids, source ids, hours and check codes only. The tests capture every log line of the raw view and the lineage and look for payload values, the title and the addresses.

## Tests

`apps/api/tests/lineage/`, each against a throwaway database:

- `test_raw.py`:
  - every role;
  - 404 without an oracle;
  - masking: need-to-know at depth, the HR grant, CID without reveal;
  - evidence copies and dropped payloads;
  - a tampered row;
  - one audit record per view;
  - no values in logs.
- `test_raw_review.py` (LY-040 review): a canary row is never the raw item; a consistent forgery of a sealed item (`seal_root`) and a row added to a sealed hour (`seal_count`) answer 409 with one `bronze.integrity_failed` and no `bronze.raw_viewed`.
- `test_lineage.py`:
  - every Bronze state;
  - versions, alerts, decisions and context;
  - `rawViewable`;
  - a walk over every field for payloads and titles;
  - 404 for non-readers;
  - masked readers.
- `test_demo_lineage.py`: SEC-INC-48213 on a database seeded with `vs-db seed demo`. The live part is written as the worker writes it: `BronzeWriter`, `seal_hour`, `decisions.request`. Its history signal shows `not_recorded`. On notebooks (NB-024) it is written with `BronzeSealWriter` and `record_outcomes`: the alert is the broker's sealed item with detection's outcome, and the endpoint section lists its two sealed items, ids and states only.
- `test_notebook_lineage.py` (NB-024): `awaiting_outcome` and then the outcome; an alert found by its seal; a section's refs in every state (`sealed`, `recorded`, `not_recorded`, `expired_before_link`); a walk over every field of the answer for payloads, data, messages and values; the seal id equals the worker's signal id.
