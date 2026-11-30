# Detection intake and correlation (`vibesoar_worker.detection`, VS-020; KNOTS Simple Detection, SM-013)

Polls the detection provider, normalises its alerts, deduplicates them, correlates alerts on the same entities into one incident and routes new incidents to an assignment group. In the simulator the Defender alert for `LAPTOP-ZH-0412` becomes an incident in SOC L1 within one poll (2 s), and a second alert on the same device within 30 minutes is attached to it.

```
provider ─► fetch_events(now − lookback) ─► normalise ─► per alert, one transaction:
   (step_providers)                          (Pydantic)    lock ─► seen? ─► duplicate
                                                                 └► entities ─► open incident on the
                                                                    same device/user within 30 min?
                                                                    ├─ yes ─► detection.alert_attached
                                                                    └─ no  ─► route ─► ticket.created
```

## Provider

The provider is the `step_providers` row for (`detection`, `detect`), else `VIBESOAR_DETECTION_DEFAULT_PROVIDER` (`defender-endpoint`).

- **A connector id** (`defender-endpoint`, ...): its `fetch_events` alerts (`kind == "alert"`) are normalised. `normalize.py` has a Pydantic model per product (`DefenderAlertPayload`) and a generic one (`title`, `severity`) for others. Other event kinds are ignored. A payload that fails validation is counted in `PollReport.rejected` and logged with the field names only, never values.
- **`builtin`** (KNOTS Simple Detection, SM-013): the events of the rules' log sources (in the demo `defender-endpoint` and `entra-id`) go to the decision point `detection_rules`; the PROD version of the Decide notebook `detection/decide-detection-rules` (it continues the flow `simple-detection`; or the KNOTS default, the Sigma-style runner `sigma.py` over `rules/*.yaml`) decides them, and each detection becomes one alert. See "KNOTS Simple Detection" below.

A connector that fails or is not registered is listed in `PollReport.degraded`; the poll goes on and nothing is written for it (NFR-12).

**Rate budget (NB-094).** A source whose events read draws from a declared rate budget (`capability.yaml` `rateLimits`, [`connectors/budgets.py`](../connectors/README.md#rate-budgets-nb-094)) is read only while the poll keeps to `VIBESOAR_DETECTION_POLL_BUDGET_SHARE` (0.75) of every window, spread evenly: Defender for Endpoint's 1,500 an hour gives one read every 3.2 s on the 2 s cron. A skipped read is counted in `vibesoar_detection_poll_skipped_total{source,reason}`: `budget` degrades nothing; `blocked` (the product's `Retry-After` still runs) lists the source in `degraded` as an outage does. Nothing is missed: every poll reads its 2 h lookback, so the next read catches up (`tests/detection/test_poll_budget.py`: one simulated hour of the demo's callers, more than 1,500 requests and throttled without the budget, at most 1,500, no 429 and every alert read with it). A source without a declared budget is read on every poll (2 s, the in-process mock world). The worker's service (`runtime.build_default_service`) follows the process's budgets, the ones its reads draw from; a `DetectionService` built without `budgets` has no gate (a test that moves its own clock is never paced on the real one).

## The alert

`models.Alert` (camelCase JSON, immutable, unknown fields rejected): `provider`, `externalId`, `via` (connector), `capability`, `title`, `severity` (`informational` to `critical`), `occurredAt`, `entityIds` (known kinds only, lower case), `primaryEntityId` (first device, else user, mail, ip, domain, file), `category`, `techniques` (MITRE ids), `ruleId`, and for KNOTS Simple Detection `decisionId`, `decidedBy` (the flow version) and `fallbackReason` (why the KNOTS default decided). The key `provider:externalId` deduplicates. Severity maps to ticket priority (`informational` and `low` to `low`). There is no alert model in `packages/contracts` yet; this one is written to move there unchanged.

## Correlation and deduplication

- **Same alert again** (re-poll, a second worker, a restart): `duplicate`, nothing is written.
- **Correlation keys**: the canonical ids of the alert's `device` and `user` entities (`VIBESOAR_DETECTION_CORRELATION_KINDS`). An alert with neither (only IPs, say) always opens its own incident.
- An alert is **attached** to an incident that is not `resolved` and holds an alert sharing a key whose `occurredAt` is within 30 minutes before or after (`VIBESOAR_DETECTION_WINDOW_MINUTES`). Every attached alert extends the window. Among several candidates the closest in time wins.
- Otherwise a **new incident** is created and routed.
- Each alert is handled in one transaction under the advisory lock `vibesoar.detection`, so concurrent workers never create two incidents for one alert or one device.
- Entities: each alert entity resolves through `entity_aliases` to its node; unknown ones are created (display name = key, `sources` = the connector), known ones get the connector added to `sources` once. Each change emits `entity.upserted` (`source`, `created`, `aliasesAdded`), as `vibesoar_api.entities` does.

There is no alerts table. Each alert is recorded as exactly one outbox event on its ticket, whose payload carries `alertKey`, `alertOccurredAt` and `correlationKeys`; `app_rw` cannot change or delete outbox rows (migration 0007), so deduplication and correlation read them back. A dedicated table with indexes is the proper home (see "Contract change needed" in the PR).

## Routing

`routing.yaml` is the table (data, not code). Rules match on `capabilities`, `severities` and `entityKinds` of the primary entity; an empty list matches anything; the first match wins, else `defaultGroupId`. A rule may override `priority` and `classification`. Groups the table names must be declared under `groups` and are created if missing (never changed). Demo table: critical detection alerts to `soc-l2`, device and user alerts to `soc-l1` ("SOC L1"), default `soc-l1`, classification `confidential` (the analysts' clearance).

## The incident

Same rules as the ticketing core (`vibesoar_api.tickets`), reimplemented because the worker does not depend on `vibesoar-api`:

- ID `TICKET_PREFIX[incident]` + `nextval('ticket_number_seq')` (`SEC-INC-…`; the demo seed sets the sequence to 48213 for `SEC-INC-48213`), state `new`, no assignee, no requester.
- `created_by` is the system actor **`vibesoar`** (`store.SYSTEM_ACTOR_ID`, display name "KNOTS"): a `users` row without roles and inactive, so it cannot be assigned, mentioned or log in. Created on first use.
- `discovered_at` (reporting clocks, NFR-13) is the alert time, `created_at` now. SLA clocks from the first valid policy for the priority (`sla.py`, a copy of the core's rules).
- Title: the product's title plus the device (`... on LAPTOP-ZH-0412`). Description: markdown with alert id, source, severity, time, category, techniques, rule and entities; producer text is escaped, ids are code spans.
- Writes run under `vibesoar.max_classification = 'cid'` (system writer), so row level security never hides an incident from correlation.

## Events

Exactly one outbox event per alert that changes something, aggregate `ticket`, actor `vibesoar`. Payloads hold ids, never titles or descriptions:

| Event | Payload |
|---|---|
| `ticket.created` | the core's keys (`ticketId`, `type`, `state`, `priority`, `classification`, `assignmentGroupId`, `assigneeId`, `parentId`, `slaPolicyId`), plus `routingRule` and the alert keys below |
| `detection.alert_attached` | `ticketId`, `correlatedOn`, plus the alert keys below |

Alert keys: `verb` (`created this ticket from alert` / `attached alert`), `object` (alert id), `via` (connector id, or `detection` for built-in), `viaLabel` (product name; "KNOTS Simple Detection" for built-in, SIMPLE S1), `entityRef` (primary entity), `alertKey`, `alertProvider`, `alertId`, `alertSeverity`, `alertOccurredAt`, `connectorId`, `ruleId`, `entityIds`, `correlationKeys`, and for KNOTS Simple Detection `decisionId`, `decidedBy` (`flowId`, `version`, `commitSha`, or `null`) and `fallbackReason`. The description of such an incident names the producer: "Decided by: KNOTS Simple Detection, flow `simple-detection` v1" or "the KNOTS default (`no_flow`)". The activity consumer writes, for example, "KNOTS attached alert da-… via Microsoft Defender for Endpoint"; the audit writer one record each.

## Sigma-style rules

```yaml
title: Browser credential store read by a non-browser process
id: vs-builtin-0002
level: high
logsource: {product: defender-endpoint, category: device_event}   # connector id, event kind
detection:
  selection:
    actionType: SensitiveFileRead
    fileName: [Login Data, Cookies]          # list = any
  filter_browser:
    initiatingProcessFileName: [msedge.exe, chrome.exe]
  condition: selection and not filter_browser
tags: [attack.t1555.003]
```

Selections are maps (all fields) or lists of maps (any); fields are payload keys, dotted for nesting; strings compare without case; `null` matches a missing field. Modifiers `contains`, `startswith`, `endswith`, `all`; conditions with `and`, `or`, `not`, parentheses, `1 of x*`, `all of x*`, `them`. Regular expressions are not supported on purpose (no ReDoS). A rule is validated when loaded; unknown keys, modifiers or selection names fail the load. Packaged rules: 7-Zip Mark-of-the-Web bypass (CVE-2025-0411), browser credential theft, high-risk sign-in.

## KNOTS Simple Detection (SM-013, `simple.py`, `decision_spec.py`, `flow_rules.py`)

The built-in rules are the Decide notebook `capabilities/detection/decide-detection-rules.ipynb` (the decision flow `simple-detection`, stage `detect`, decision point `detection_rules`; its authoring notes are the legacy [`flows/simple-detection/README.md`](../../../../../flows/simple-detection/README.md)); `rules/*.yaml` and `sigma.py` stay as the **KNOTS default** (S4).

```
poll (builtin) ─► events of the rule sources ─► decisions of these events (one query per 500)
   ├─ none yet   ─► request (pending), at most 200 per poll, oldest first ─► defer
   ├─ pending    ─► wait (defer again; the minute sweep is the backstop)
   └─ decided / fallback ─► each DetectionRecord ─► Alert (category detection) ─► ingest
decision task (queue decisions) ─► PROD flow simple-detection, else the KNOTS default
```

- **Input** (`context_of`): subject `signal:<connector>:<event id>` (hashed when the id does not fit), context `sourceId`, `kind`, `eventId`, `occurredAt`, `entityRefs` (known kinds, at most 50) and `payload`. Only events of `VIBESOAR_DETECTION_RULE_SOURCES` (`<connector>/<kind>`; empty: the packaged rules' sources) are sent. The context is kept on the decision row only while it is pending.
- **Default** (`decision_spec.py`, discovered by `flows.decisions.spec_for`, also in the scenario child): `default_detections`, the packaged rules through `SigmaRunner`; a context that is not an event decides `failed` (no alert). Synthetic TEST inputs: a 7-Zip extraction that fires and a quiet low-risk sign-in.
- **Alerts** (`alert_of`): provider `builtin`, the alert id of before (`<rule>:<connector>:<event id>`, so alerts raised before SM-013 stay duplicates), the event's time, category `detection` (there is no `SignalKind.detection`: the stored signal is an `alert`), the routing capability of the packaged rule with that id (else `detection`), the entities of the detection that belong to the event (others dropped and counted). A rule id that is not a slug or a record the alert refuses is dropped and counted.
- **Failed decisions** raise nothing (`vibesoar_decisions_total{point="detection_rules",status="failed"}`); decided events are never requested again.
- **The rules as files** (`flow_rules.py`): a flow version is its notebook and test, so the flow runs the rules of its parameters cell; `flows/simple-detection/rules/*.yaml` (the legacy flow folder, kept for these files and their tests until NB-090) are the same rules as files. `python -m vibesoar_worker.detection.flow_rules <folder> [--check]` writes the cell from the files and formats the notebook with ruff itself (checks: the content lint's rule KL-30, which `uv run vs-lint check <folder>` also runs, reading the files with the lint's strict YAML loading; AN-073, `tests/detection/test_flow_rules.py`). `tests/detection/test_simple.py` checks that the cell, the files and the packaged rules agree, that flow and default give the same detections on SEC-INC-48213, and that the scenario payloads are KNOTS' context of the story's events.

**Volume and timeouts.** Detection runs on every poll (every 2 s, over the 2 h lookback), so it never waits for a kernel and its database work is bounded:

| Limit | Default | Setting |
|---|---|---|
| Decisions read per query | 500 subjects | `simple.QUERY_CHUNK` |
| New requests per poll (the rest wait for the next poll, counted in `vibesoar_detection_simple_deferred_total`) | 200 | `VIBESOAR_DETECTION_DECISION_REQUESTS_PER_POLL` (1 to 5000) |
| Requests per flow run | 50 | `VIBESOAR_DECISIONS_BATCH` (shared by every decision point; raise it for a busy detection) |
| Flow run | 90 s, 30 s per cell | `VIBESOAR_FLOWS_RUN_TIMEOUT_SECONDS`, `VIBESOAR_FLOWS_CELL_TIMEOUT_SECONDS` |
| Held batch | 3 attempts, 10 s doubling, then the default | `VIBESOAR_DECISIONS_MAX_ATTEMPTS`, `..._RETRY_SECONDS` |
| Context of one event | 64 KiB, else the default decides it in the poll (`vibesoar_detection_simple_oversized_total`, no decision row) | contract |

Latency from an event to its alert: one poll to request, the decision task (a kernel start, about a second), the next poll to ingest: usually 3 to 5 s, at most a minute (the sweep). Throughput is one batch of `VIBESOAR_DECISIONS_BATCH` per decision job; every decision is one row and one `decision.recorded` audit record, so the decided events of the rule sources (not every product event) set the audit volume. Residual: an oversized event's default decision is not recorded as a decision (its alert is).

Metrics: `vibesoar_detection_simple_requests_total`, `..._deferred_total`, `..._oversized_total`, `..._dropped_total{reason}`, plus the runner's `vibesoar_decisions_total{point="detection_rules"}`.

## Bronze tap (LY-023, LAYERS L17)

The poll reads `fetch_events` directly, not through the signal intake, so it records what it fetched in Bronze itself ([ADR 0019](../../../../../docs/adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) section 3), through `vibesoar_layers.bronze.BronzeWriter`, step `builtin:detection`, classification the source's ceiling (`vibesoar_layers.ceilings`), `testing` false (no canary runs through this poll). Nothing detection decides, stores or emits depends on it.

| Fetched item | Bronze id | Outcome | Written in |
|---|---|---|---|
| An alert (VS-020), or the event of a KNOTS Simple Detection alert | the alert signal's id, `signal_id(<connector>, "alert:<external id>")` (`service.alert_item_id`) | `emitted` (opened or joined an incident), `duplicate` (a work item already holds it) | the alert's ingest transaction |
| Another kind (VS-020), an event of a kind the rules do not read, a rules' event decided without an alert | `signal_id(<connector>, "event:<event id>")` (`service.event_item_id`) | `ignored` | one transaction per poll |
| An alert payload that fails its product model | as above | `rejected`, reason `schema` | one transaction per poll |
| A rules' event whose `detection_rules` decision failed | as above | `rejected`, reason `decision_failed` | one transaction per poll |

- A rules' event whose decision is still pending (or left for the next poll by the request budget) is recorded by the poll that finds it decided. An event with two alerts is recorded once per alert. The runner's transport rejects are never recorded (LAYERS L5).
- **Lineage.** `GET /tickets/{id}/lineage` (LY-012) matches an alert key of the work item's `ticket.created` and `detection.alert_attached` events to its alert signal by source and external id, and reads that signal's Bronze item through `bronze_lineage`: the item has the same id, so the alert shows `recorded` (then `sealed`, and `retained` once the purge keeps it as evidence of the work item).
- **Never fails the poll.** Every write runs in a savepoint: whatever fails in it is rolled back to the savepoint, counted and logged by type, and the alert's transaction commits exactly as without the tap; the next poll tries again.
- **Cost.** Items this process recorded are remembered (id and event time) while they are inside the lookback, so a re-poll does no Bronze work; after a restart the writer's de-duplication by id and UTC day stores nothing twice on the same day (a re-read on a later day is a new row of that day, as for the intake).
- `VIBESOAR_BRONZE_ENABLED=false` switches it off with the intake's Bronze.
- Metrics: `knots_bronze_tap_rows_total{source,outcome}`, `knots_bronze_tap_bytes_total{source}`, `knots_bronze_tap_dropped_total{source,reason}` (`budget`, a writer skip reason, `invalid_item`, `write_failed`), `knots_bronze_tap_write_seconds`.
- Tests: `tests/detection/test_bronze_tap.py` (ids, outcomes, the lineage's match, a failing write) and `test_bronze_tap_equivalence.py`: the same story with the tap off, on, and failing in the database gives the same tickets, SLA clocks, outbox events, entities, aliases, edges, signals, decisions and poll reports, row for row.

## Running

- Worker: periodic task `vibesoar.detection.poll` (queue `detection`, cron `* * * * * */2`, lock and queueing lock `detection-poll`, so polls never overlap or pile up).
- Connectors: `runtime.add_connector_factory(...)`, or `VIBESOAR_DETECTION_SIMULATOR=sec-inc-48213` to load the twelve mocks and replay the scenario once at start (demo without products).
- Settings `VIBESOAR_DETECTION_*`: `DEFAULT_PROVIDER`, `WINDOW_MINUTES` (30), `LOOKBACK_MINUTES` (120), `POLL_SECONDS` (2, for `DetectionService.run`), `CORRELATION_KINDS`, `RULE_SOURCES` and `DECISION_REQUESTS_PER_POLL` (KNOTS Simple Detection).
- In code: `DetectionService(sessions, registry).poll_once()` returns a `PollReport`; `ingest(alert)` handles one alert.

## Tests

`apps/worker/tests/detection/`: unit tests for normalisation, routing and the rule runner, and database tests (throwaway database, run as `app_rw` under row level security) for both acceptance criteria (the scenario replayed at 600x with the poller at its 2 s cadence; latency from the alert to the committed ticket under 5 s) and the negative cases: re-polls, after the window, another device, resolved incident, no correlation entities, malformed payloads, provider outage, concurrent ingestion, alias resolution and the RLS scope.

## Signals (KN-013)

Detection also correlates the signals of the signal store (`vibesoar_worker.signals`) and records each one's disposition (`signals.py`, `SignalCorrelator`):

1. **Standing suppression** (KN-013's table; since FT-030 the `standing` document of the configuration domain `detection`, [`config/detection/standing.yaml`](../../../../../config/detection/README.md), the loaded version per job, else the shipped baseline, which is the table of before byte for byte): the first matching rule (source, kind, severity, category, entity prefix, title prefix) sets `suppressed` or `false_positive`. Every rule must name its severities and never `high` or `critical` (enforced when the table loads, and again per signal); a false-positive rule must also name sources and kinds and covers `informational` and `low` only. Packaged rules cover denied perimeter traffic, the EICAR test file, threats the product removed itself, mails blocked before delivery, Entra risk "none", DLP monitoring mode and informational Sentinel rules. Reported mails are never closed by a rule.
1b. **The SOC's suppressions** (FT-030, [ADR 0025](../../../../../docs/adr/0025-soc-suppressions-and-guardrails.md), `suppressions.py`): see "SOC suppressions" below.
2. **Correlation**: an alert or reported mail on a device or user that an open incident holds within the window joins it (`detection.alert_attached`, as above), `correlated`. **Never upwards:** a signal classified above the incident does not join it; it stays `new` or, if it escalates, opens its own case at its classification.
3. **Escalation**: an alert at or above `VIBESOAR_DETECTION_ESCALATE_SEVERITY` (default `high`) opens a routed incident (`ticket.created`), `correlated`; a `cid` signal makes a `cid` incident. Escalations are aggregated by source and signature (category, else title) and, for `VIBESOAR_DETECTION_NETWORK_SOURCES` (default `fortianalyzer`), by IP: within the window a further one joins that case (linked, without an activity note per signal). A source opens at most `VIBESOAR_DETECTION_ESCALATION_BUDGET_PER_HOUR` (10) incidents an hour; the overflow stays `new` and is counted (`vibesoar_signals_escalation_overflow_total`).
4. Otherwise the signal stays `new` (unlinked, for triage).

Only signals that join or open a case create entity nodes. Incidents get `source` = the connector id. Every alert of the VS-020 path that creates or joins an incident is stored as a `correlated` signal too (source = its connector, title cleaned to plain text), so the source statistics include it; the seeded SEC-INC-48213 alert stays a duplicate of the seeded incident and adds nothing. The VS-020 poll still reads through the SDK runner, whose list validation fails a whole read for one invalid item (see "Contract change needed" in the KN-013 review report).

## SOC suppressions (FT-030, ADR 0025)

The suppressions the SOC sets inside the `detection` guardrails (records in `suppressions`, created and approved through the API; step 2b adds the routes) apply in **both** paths, through one pure function, `vibesoar_policy.suppressions.match`:

| Path | Where | `suppress` | `downgrade` |
| --- | --- | --- | --- |
| Signal intake (`SignalCorrelator.correlate`) | after the standing rules, decided before correlation and applied once it is known whether the signal joins an open case | `suppressed`, `suppressionId` set; joins nothing, opens nothing | an incident it opens is created at `low` (`ticket.created` carries `suppressionId` and `priorityBefore`); a signal that opens nothing is only recorded |
| VS-020 poll (`DetectionService.ingest`) | after the duplicate check | no incident; the alert is stored as a `suppressed` signal with `suppressionId`; the next poll's re-read is a duplicate, not a second match | the incident is created at `low` |

- **Never hidden** (floors in code, checked again per signal): `high` and `critical` signals, reported mails and portal reports, the sources `report-phishing`, `portal` and `dlp-gateway`, `cid` signals, hosts of a tier-0 service (from the inventory, SG7), a signal that joins an open incident (it joins, `detection.alert_attached` carries `suppressionId`, SG4), a canary (it gets its item, SG3).
- **Never silent**: every match is one row of `suppression_matches` (insert-only) with its outcome (`suppressed`, `downgraded`, `joined_open_case`, `canary_not_suppressed`), and `knots_suppression_matches_total{source,outcome}` counts it (no suppression id in a label). No audit record per match: step 2b's daily digest chains each day's match ids into the audit trail.
- **The cache**: the active suppressions per source, reloaded when `max(suppressions.revision_seq)` moves, checked at most every `VIBESOAR_SUPPRESSIONS_CACHE_SECONDS` (5, from 1 to 30). Expiry is compared with the clock, never the cache's age.
- **Fail visible**: without a loaded `detection` version no operational suppression applies; `VIBESOAR_SUPPRESSIONS_ENABLED=false` switches matching off (`knots_suppressions_enabled 0`).
- **Version 1 changes nothing**: `tests/detection/test_standing_equivalence.py` (a day of every simulated source: KN-013's table, the compiled baseline, the demo content and the policy's matcher give the same rule for every signal; with no suppression nothing matches) and `tests/signal_intake/test_suppression_equivalence.py` (the Bronze equivalence scenario with the matching step off and on: the same rows).

## Canary signals (LV-013)

A signal is `testing` only when a canary run registered it before injecting and every entity it names is one of that run's declared canary entities (set by the intake, `vibesoar_policy.testing.classify_signal`, security review LR-1). A real alert on a host an attacker renamed `canary-*` is real: it escalates and routes like any other and is flagged `canary_impersonation`. Test data and real data never mix (`vibesoar_policy.testing.may_correlate`): `store.correlated_ticket(..., testing=)` only returns incidents whose `testing` tag matches, and every join is checked again with the ticket's tags (also on the alert-key path). The VS-020 poll passes `testing=False`, so it never joins a canary item.

- A canary alert or reported mail that joins nothing **always** opens a canary item (it is the path the canary checks), in the system team `knots-canary` (never a queue), tagged `testing` in system scope (`create_incident(..., tags=)`), `ticket.created` carrying `tags`.
- A canary item gets **no SLA policy and no clock** (`sla.applies`, `vibesoar_policy.testing.sla_applies`), so it is in no SLA count, at-risk list or breach.
- Canaries are never aggregated by signature (concurrent canaries of different flows stay apart). Each canary run reserves its own slot (LR-4): its registration is the slot, so a canary item is never refused for budget and look-alike alerts (real signals) cannot use canary slots up. The former `VIBESOAR_DETECTION_TESTING_BUDGET_PER_HOUR` is gone. Real escalation budgets count real items only.

Tests: `apps/worker/tests/canary_runs/`.

## Canary items of the poll's sources (NB-037)

The canary of a Silver record notebook or a Gold notebook (`vibesoar_worker.canary`, "Silver and Gold canaries") publishes a registered event into a source this poll reads itself (`defender-endpoint`, `entra-id`), not through the signal intake. The poll never ingests one, on `legacy` and on `gold`: an event that names a canary-format entity is looked up in `canary_runs` (`service.DetectionService._without_canaries`); registered by a run within 24 hours and naming only that run's declared entities (`vibesoar_policy.testing.classify_signal`, LR-1), it is left out before parsing, counted (`vibesoar_detection_canary_items_total{connector}`) and, when sealed, gets the tap's outcome `ignored` under its seal. Everything else is real: a look-alike without a registration, or the run's own event naming an entity it did not declare, opens its incident as today. When the registrations cannot be read every event stays real (a visible false alarm, never a hidden alert). A poll without a look-alike reads nothing more, so the wire and the stores are unchanged (`tests/detection/test_canary_items.py`).

## The Gold read (NB-040, ADR 0021 ND11, ND12)

With Detection's capability switch on `gold` (the latest `capability_switches` row; none is `legacy`, today's behaviour), the poll reads its provider exactly as before: that read is the intake tick that seals the items and feeds the Silver notebooks, and the tap records the same outcomes. What changes is where an alert comes from:

- an `alert` event of a source whose Silver carries endpoint alerts (`defender-endpoint`) is the Gold record `gold.detection.alerts` of its key (`provider:externalId`, made by `capabilities/detection/gold.ipynb`); an event its Silver run rejected (`silver_outcomes`) is `rejected`, reason `schema`;
- KNOTS Simple Detection gives its rules the Gold record `gold.detection.detection_events` of an event of `defender-endpoint`, `threat-intel` or Identity's `entra-id` (the contract's Silver input of `events`, NB2) (`simple.gold_event`); any other source's events are read as before;
- a new item without its Gold record is waited for within the poll (`VIBESOAR_DETECTION_GOLD_WAIT_SECONDS`, 4), else left for the next poll: nothing is written for it, the tap included;
- never blind (NFR-12): an unsealed item (no Bronze notebook, so no Silver), a Gold record that is no valid alert, a rules' event with more than 50 known entities (Silver keeps 50; the poll's own check of a detection's entities reads all of them) or an item still without Gold after `VIBESOAR_DETECTION_GOLD_FALLBACK_SECONDS` (60) is read as with `legacy`.

Gold keeps legacy's rules: the first alert of a key stays (the Gold notebook never overwrites a stored alert, as the poll calls a later one a duplicate), and the rules see the first 50 entities of an event in both modes. Metrics: `vibesoar_detection_gold_items_total{source,outcome}` (`gold`, `rejected`, `pending`, `fallback_unsealed`, `fallback_late`, `fallback_invalid`, `fallback_entities`) and `vibesoar_detection_gold_wait_seconds`. The equivalence consumer `detection-alerts`, the evidence of a switch, compares the alerts and the rules' events of the lookback, legacy against Gold; the worker's own service registers it on its first poll.

**Latency** (slot 6, 2026-11-08; 10 fresh Defender for Endpoint alerts per run injected into the mock world's PROD tenant, the 2 s poll). Every incident is opened by the poll that first fetched its alert, and stays within VS-020's 5 s budget; the Gold read adds the Silver run (a fresh sandbox per batch, about 1 s) and the Gold tick:

| Mode | Alert to incident p50 / p95 / max | First fetch to incident p50 / p95 |
|---|---|---|
| `gold` | 1.92 / 2.83 / 2.83 s | 1.38 / 1.50 s |
| `legacy` | 0.89 / 0.99 / 0.99 s | 0.06 / 0.07 s |
| `gold` again | 2.91 / 3.34 / 3.34 s | 1.40 / 1.77 s |

Proof: `tests/detection/test_gold_equivalence.py`: the simulator story and the seeded world with `legacy` and with `gold` on the notebook runtime (real kernels, seals, Silver and Gold), row for row with the Bronze lineage; the fallbacks; the limits above.
