# ADR 0021: Capabilities as data products, built by Bronze, Silver and Gold notebooks

- Status: accepted (2026-11-05). The user decided NB1, NB3 and NB6 as recommended, NB5 differently (separate kernels for scheduled intake and for on-demand requests, section 4), and left the rest to the recommendation
- Date: 2026-11-05
- To be implemented in: a backlog written after acceptance (`docs/history/notebooks/NOTEBOOKS_BACKLOG.md`)
- Supersedes, once accepted: ADR 0018 sections 1, 2 and 4 (the declarative connector definition as the unit of content) and its alternative "Sandboxed code for everything, reads included"
- Amends: ADR 0011 (flow stages become layers), ADR 0016 (decision flows become the capability's Decide notebooks), ADR 0019 section 2 (the bands become per capability), ADR 0020 (the Platform group of the sidebar)
- Keeps unchanged: the life cycle of ADR 0011 and 0015 (git, 100 % coverage, TEST, scenarios, shadow, four-eyes, canaries, rollback), the broker's transport and egress rules of ADR 0018 sections 4 and 6, the action and query kinds of ADR 0018 section 3, the Bronze store of ADR 0019 section 3, and the policy of ADR 0017

## Context

On 2026-11-05, looking at the admin pages, the user said:

- the connectors are not Jupyter notebooks, and neither is Gold; "everything should be Jupyter notebooks";
- "a capability is the final normalised data KNOTS needs. It should be clearly defined what data it needs";
- "each capability has then 3 Jupyter notebooks prefixed with Bronze / Silver / Gold to get the data to this form in the capability (like in a data lake platform)".

Today the same data passes through three kinds of content and some code:

| Step | Today | Example |
|---|---|---|
| Fetch | a declarative `connector.yaml` (ADR 0018) | `connectors/defender-xdr/connector.yaml` |
| Normalise | a notebook flow, but only for 8 of the 17 products (ADR 0011) | `flows/defender-xdr/flow.ipynb` |
| Normalise, the other 9 products | the `events.record` and `inventory.record` mappings of the connector, read by Python consumers (VS-020 detection, the inventory sync, UEBA, the firewall module) | Defender for Endpoint's alerts and machines |
| Curate (Gold) | Python: correlation, routing, the work items | `vibesoar_worker.signals`, `enrichment` |
| Decide | decision notebooks (ADR 0016) | `flows/simple-ueba/flow.ipynb` |

Nowhere does KNOTS state what data a capability needs, and the admin pages show the same product three times (Sources, Connectors, Layers). The user expects the model of a data lake platform: a medallion of notebooks per data product.

ADR 0018 rejected code for reads for three reasons. This ADR must answer each of them:

1. **Polls every 5 s at volume, and a kernel start costs about a second.**
2. **Every product today is one paged request**, which a definition expresses.
3. **Code that reads at volume is the widest channel for hiding a drop.**

## Decision

### 1. A capability is a data product with a contract

Each capability declares, in code (`vibesoar_contracts.capability_data`), the **Gold datasets** it needs. A dataset has:
- a name;
- a Pydantic record model (fields, types, required or not);
- the classification of every field;
- the entity kinds it references;
- its freshness target.

The contract is what a bank reviews as "the data KNOTS needs", and what every Gold notebook must emit. A new field is a release, as a new action kind is today (ADR 0018 section 3).

First draft of the contracts (NB9). The fields are written in the first issue, from today's consumers:

| Capability | Gold datasets | Fed by today |
|---|---|---|
| Detection | `alerts` (today's `Signal`); `detection_events` (the events the Simple Detection rules read); `indicators` | Sentinel, Defender XDR, Defender for Office, Defender for Endpoint, Entra ID Protection, FortiAnalyzer, DLP gateway, Report phishing, Threat intelligence |
| Identity | `identities` (people and accounts, with their state); `memberships` (groups, roles, applications); `sessions` | Active Directory, Entra ID, Citrix |
| Firewall policy | `firewall_rules` (with provenance links); `zones`; `nac_hosts` | FortiGate, FortiNAC |
| UEBA | `user_activity`; `peer_baselines` | Entra ID, the optional lakehouse |
| Sandbox | `sample_verdicts` | ANY.RUN |
| Ticketing | `services` (service, owner, criticality); `vulnerabilities` | ServiceNow CMDB, Tenable |
| Orchestration | none: it works on KNOTS' own work items | — |

Entities (users, devices, IPs and the rest) stay **resolved once by KNOTS code** into the entity graph. Silver notebooks emit entity observations, Gold datasets reference entity ids, and the resolution is not content.

### 2. Every step is a notebook, named by its layer

A capability's folder in the content repository holds all of its notebooks:

```
capabilities/<capability>/
  capability.yaml               # owner team, the contract's datasets, step providers
  bronze-<source>.ipynb         # scheduled intake: how one product is fetched (one per source, NB1)
  bronze-<source>-requests.ipynb  # on demand: the queries KNOTS asks of the product (NB5)
  silver-<source>.ipynb         # what KNOTS makes of it: records of the Silver schemas
  gold.ipynb                    # Silver to the capability's Gold datasets
  decide-<point>.ipynb          # optional: today's decision flows (NB7)
  act-<source>-<action>.ipynb   # optional: an action's implementation (NB6)
  tests/                        # test_<notebook>.py, 100 % line coverage each
  scenarios/                    # effects, as today
  fixtures/                     # synthetic product responses for the replay tests
```

- **The notebook names say their layer**, as the user asked. The UI shows them in three columns: Bronze, Silver, Gold.
- **One home per source (NB2).** A product that feeds two capabilities, such as Entra ID (Identity and UEBA), is fetched once, by the Bronze notebook in its home capability. The other capability's Gold notebook declares that Silver dataset as an input. A product is never fetched twice.
- **Each notebook declares its inputs and outputs** in `metadata.knots`: its layer, its capability, its source, the datasets it reads and the datasets it emits. The lineage of ADR 0019 section 4 is drawn from these declarations, and the sync refuses a notebook that emits something it did not declare.

### 3. Bronze notebooks fetch, but KNOTS keeps what comes back

This section answers ADR 0018's third reason, the risk of hiding a drop.

A Bronze notebook decides **what to ask for**: which request, with which cursor, page after page, and the follow-up requests per item (fan-out). A requests notebook decides how one query kind is answered. Neither decides **what is kept**:

- **The requests are still declared.** `metadata.knots.requests` holds the named requests as data: method, path template, effect, envelope and paging strategy, with today's `connector.yaml` syntax. The notebook calls `knots.fetch("alerts", since=knots.cursor())`. The broker refuses an undeclared request, so the review still shows a structural diff of what a version may send.
- **No network, no secrets in the kernel**, as for every flow (ADR 0011). The broker attaches the credential from the instance's slot, checks the egress allowlist, follows the paging strategy's checks and applies every ceiling (ADR 0018 sections 4 and 6). None of that moves into content.
- **The broker seals every item it receives into Bronze before the notebook sees it.** It splits each page by the declared envelope and stores every item with its hash. The notebook then gets the items read only. A notebook can therefore not drop, rewrite or hide an item it fetched.
- **A filter in a request** (for example `$filter=severity ne 'Low'`) is visible in the declared request. The read shadow compares the candidate's item counts with PROD's before promotion (ADR 0018 section 5).
- **The cursor is KNOTS'.** `knots.cursor()` and `knots.advance(to)` are stored by the intake, never in kernel memory, so a restart loses nothing.

### 4. Bronze runs in long-lived sandboxed kernels, one for the schedule and one for requests

This section answers the first reason, 5 s polls at about a second per kernel start.

A source has up to two Bronze notebooks, and each runs in a kernel of its own (NB5, the user's decision):

- **scheduled intake** (`bronze-<source>.ipynb`): what the product delivers on its own, polled every interval;
- **on-demand requests** (`bronze-<source>-requests.ipynb`): the queries KNOTS asks of the product, the 27 query kinds behind a work item's context sections, the firewall module's rule reads and the JIT lookups.

The split keeps the two paths apart. A stuck intake poll never delays an analyst's lookup, a burst of lookups never delays the intake, each is reviewed, versioned and promoted on its own, and each kernel only declares the requests it needs.

- Each enabled PROD **intake** notebook runs in **one kernel per source that stays alive** (NB3), in the flow sandbox: Landlock, seccomp, no network, an empty environment, and a memory limit.
- The intake sends it a tick every poll interval (5 s, as today). Each tick has the same timeout as today's fetch. A kernel that misses two ticks, exceeds its memory or crashes is killed and started again. The intake's breaker and the "a source outage degrades one section" rule (NFR-12) stay as they are.
- A new PROD version, a rollback or the emergency stop replaces the kernel. Kernels are also restarted every 24 h, so no state lives longer.
- Each enabled PROD **requests** notebook runs in **its own kernel per source**, started at the first request and kept warm. It is stopped after 15 minutes idle (configurable), so the next request after a quiet period pays one kernel start (about a second, within today's context section timeout).
  - The kernel answers one request at a time; further requests queue up to a small per-source limit, and beyond that they fail fast as "busy", which degrades one context section (NFR-12).
  - Each request has the query kind's timeout. Its answer is validated against the query kind's result model (ADR 0018 CG8), and it is sealed in Bronze like intake items. That gives context sections a lineage too.
  - The same restart rules apply as for intake kernels: new version, rollback, emergency stop and 24 h.
- Cost: 17 intake kernels plus up to 13 warm request kernels, at about 60 MiB each, about 1.8 GiB at most and less when idle. It fits the 7 GiB homelab VMs, and the first issue measures it.

### 5. Silver, Gold, Decide and Act notebooks

- **Silver** notebooks are today's normalise flows, per source. They read Bronze items and emit records of the Silver schemas (`SignalRecord`, entity observations, events and the inventory). Defender for Endpoint, Active Directory, Entra ID, FortiGate and the other products that had a connector mapping get a Silver notebook. The Python consumers then read Gold instead of calling the connector.
- **Gold** notebooks (one per capability) read Silver datasets and emit the capability's Gold datasets, validated strictly against the contract. Correlation, routing and the work items stay KNOTS code. They read Gold.
- **Decide** notebooks are today's decision flows (ADR 0016), unchanged: the points, catalogs, fallbacks and outcome rules stay (NB7). They move into their capability's folder.
- **Act** notebooks implement an action of a product (NB6). The action kind stays code: params, targets, risk floor, blast-radius ceiling, dry run. Approvals still bind to the kind and its params, never to the notebook. An Act notebook calls only the declared requests of its source, through the broker, with the write budget, the dry-run proof and the timeout of ADR 0018. It replaces both the declarative action requests and the action scripts.

### 6. One life cycle for every notebook

Every notebook goes through the life cycle of ADR 0011 and ADR 0015:

- versions are git commits;
- a test at 100 % line coverage;
- deploy to TEST, where it runs on synthetic batches or the TEST tenant of the mock world;
- scenarios;
- a shadow run: a read shadow for Bronze, a record shadow for Silver and Gold, a decision shadow for Decide;
- four-eyes promotion, canaries and rollback.

The owner approval of ADR 0018 K5 applies to every notebook of a source that holds named statements.

### 7. What stays code

The items below are the boundary a bank's CISO and FINMA rely on. They are not content:

- the broker:
  - transport, TLS and timeouts;
  - auth schemes and secret slots;
  - the egress allowlist;
  - the paging strategies and their checks;
  - the ceilings;
  - **sealing what was fetched**;
- the sandbox and the SDK;
- the data contracts (Silver schemas, Gold datasets) and the action and query kinds;
- entity resolution, correlation, routing, the action engine, the approval gate and the intake's checks;
- the tier-0 products (CyberArk, Entra PIM) and KNOTS' own portal source (ADR 0018 K3).

### 8. The admin pages

Platform › **Capabilities** becomes the place for all of it: one page per capability.

- **Data contract:** the Gold datasets with their fields and classification, and their freshness against the target.
- **Pipeline:** three columns, literally headed Bronze, Silver and Gold.
  - The Bronze column shows each source as a card, with its health, last item, lag and volume per day as a small grid.
  - Every notebook links to its notebook page, with its versions, tests, scenarios and TEST and PROD.
- **Decide and Act:** the decision points and actions with their notebooks.
- **Connection** per source: the instance's base URL, its egress entry and its slot names, never the secret. Platform admins only.

What happens to today's pages:

- Sources, Connectors and Flows disappear as separate pages. Their URLs redirect to the capability page of the source or notebook.
- Platform › Pipeline (today's Layers page) keeps the platform view: the backend, seals, retention and evidence. Every source on it links to its capability page.
- The sidebar's Platform group then reads: Capabilities, Pipeline, Topology, Access configuration, Automation rules, Tag catalog.

### 9. Migration without a behaviour change

1. Generate the 17 Bronze notebooks from today's `connector.yaml` files. **They must reproduce the golden wire log byte for byte** (`packages/connectors-mock/tests/remote/golden/wire-2026-11.jsonl`, the CN-014 equivalence test) before anything else changes.
2. Move today's 8 normalise flows into their capabilities as Silver notebooks. The equivalence test (`test_equivalence.py`) must stay green.
3. Write the 9 new Silver notebooks and the Gold notebooks, and prove them equal to the Python consumers' output on the demo world. Then switch each consumer to Gold, one capability at a time, behind a flag.
4. Act notebooks reproduce the action wire bytes of the golden log.
5. The demo reset commits `capabilities/` instead of `flows/` and `connectors/`. The old folders are removed once every proof is green.

## Consequences

- One mental model: "a capability is a data product, and its notebooks are Bronze, Silver and Gold." A bank's data engineers know it from their lakehouse.
- The admin pages collapse into one page per capability. The user's questions "what is the difference between sources and connectors" and "where is the Defender flow" have one answer.
- **Fetching becomes code, so reviews grow.** A Bronze notebook is a code review, not only a structural diff. The declared requests keep a structural diff of what may be sent, and the broker keeps every egress and secret rule. Sealing by the broker keeps the drop risk where ADR 0018 had it.
- **Memory:** up to about 1.8 GiB for the long-lived Bronze kernels (intake, plus the request kernels while warm).
- **Scale of the change:** much of the CONNECTORS work stays, namely the broker, kinds, life cycle, checks, read shadow, canaries and the mock world. What changes is the unit of content and its runtime. The equivalence proofs make the switch safe.
- ADR 0020's Platform pages (RD-024 and RD-025) are replaced by the capability page of section 8.

## Alternatives considered

- **Exactly three notebooks per capability** (one Bronze for all its sources). This is the user's literal wording. It is not recommended:
  - one product's outage or bug would stall the capability's whole intake (NFR-12);
  - one notebook would hold the slots of many products;
  - a review would mix vendors;
  - a product feeding two capabilities would be fetched twice.

  Kept as NB1 option (b).
- **Notebooks as the authoring form only**, compiled to today's declarative definition at sync. This would keep ADR 0018's runtime unchanged, but the notebook could hold no logic, so it would only be YAML in a notebook. Kept as NB3 option (c).
- **A fresh kernel per poll.** About a second per source every 5 s is too costly on 4 vCPUs; it would need a 60 s interval. Kept as NB3 option (b).
- **Keep connectors declarative, and add only Bronze and Gold notebooks around them.** This was the first proposal on 2026-11-05. The user rejected it: "everything should be Jupyter notebooks".

## Decisions (2026-11-05)

NB1, NB3, NB5 and NB6 by the user; NB2, NB4, NB7, NB8, NB9 and NB10 as recommended ("the rest decide what's best").

| # | Question | Recommendation | Other options |
|---|---|---|---|
| NB1 | How many notebooks per capability | **decided (a):** Bronze and Silver per source, one Gold per capability | (b) exactly one Bronze, one Silver and one Gold per capability |
| NB2 | A product that feeds two capabilities | fetched once, in its home capability; the other reads its Silver | fetched by each capability |
| NB3 | How Bronze runs | **decided (a):** one long-lived sandboxed kernel per source, ticked every 5 s | (b) a fresh kernel per poll, at a 60 s interval; (c) notebooks compiled to declarative definitions, no logic |
| NB4 | What stays code | section 7 as written | — |
| NB5 | The on-demand queries of work item context | **decided by the user, differently:** a separate requests notebook and kernel per source, warm while used, sealed in Bronze (section 4) | served by the intake kernel; a fresh kernel per query |
| NB6 | Actions | **decided:** Act notebooks per action, with the kinds and approvals unchanged | keep ADR 0018's declarative actions and scripts |
| NB7 | Decision flows | become Decide notebooks in their capability, otherwise unchanged | leave them in `flows/` |
| NB8 | Migration | section 9, with the golden wire and flow equivalence proofs first | — |
| NB9 | The Gold datasets per capability | the draft table of section 1, refined in the first issue | — |
| NB10 | Order with the redesign | first a mockup of the capability page, then the backend issues in parallel with redesign R2 (disjoint folders); RD-024 and RD-025 are dropped | finish the redesign first |

## Amendment (2026-11-05): corrections from writing the backlog

Writing `docs/history/notebooks/NOTEBOOKS_BACKLOG.md` against the code found places where this ADR is wrong or silent. The backlog settles them as ND1 to ND17 (its section 1.2). They are binding with this ADR:

- **Counts.**
  - `connectors/` holds 18 definitions: the 17 of the golden wire log plus `databricks-lakehouse` (LY-032), which records its own golden file first.
  - Eight of today's normalise flows belong to products; `portal` is KNOTS itself, stays code and has no Bronze (LAYERS L4). So 10 products need a new Silver notebook, not 9.
  - 12 definitions have query kinds, so there are at most 12 request kernels, not 13.
- **The source manifest** (auth scheme and slot, headers, base paths, limits) lives in `capability.yaml` under `sources.<id>`. Each notebook declares only its requests (ND1).
- **The record mapping** (id, kind, time, entity ids) stays declared and is applied by the broker, because Bronze's columns, de-duplication and the cursor need it before a notebook runs (ND2).
- **Sealing.**
  - A transport reject is sealed as metadata only.
  - The outcome moves to an insert-only `bronze_outcomes` table.
  - With Bronze recording off, the broker still writes metadata-only seals.
  - A failed seal write fails the tick (ND3).
  - "Seal" in this ADR is the per-item write; ADR 0019's hourly root hash is the "hourly seal" (ND4).
- **A tick** is one call of an existing caller (the intake's cursor, VS-020's lookback, an inventory read); the intake still commits the cursor (ND5).
- **The kernel host.** One worker process holds a lease per kernel. Other workers and the API reach it through a `kernel_calls` queue. The API never runs a kernel (ADR 0018 K4), and the memory budget holds with any number of worker processes (ND6).
- **Health** stays a declared request the broker sends directly, so `/readyz` and the topology never wait on a kernel (ND7).
- **Requests notebooks** cite the sealed items their answer was made from (ND8) and get a request shadow.
- **Act notebooks** run in a fresh kernel per action run.
  - Their responses stay in the run's redacted result and are not sealed.
  - ADR 0018's plan shadow is kept: the candidate replays PROD's redacted responses in memory, and its requests are compared, never sent (ND9).
- **Signals stay Silver** (ADR 0019). Detection's Gold `alerts` is the record correlation reads (ND12). The Silver schemas move into `vibesoar_contracts.silver`.
- **Gold kernels.** Gold runs in one long-lived kernel per capability, behind a per-capability switch (`legacy` or `gold`), with a 250 ms p95 budget on the detection path (ND11). The kernel measurement issue sizes Bronze and Gold kernels together. The 60 MiB per kernel in section 4 is an estimate, and the sandbox's limit is 1 GiB of address space.
- **The read shadow** compares items by id, as CN-021 does, not only counts.
- **Owner approval** applies where ADR 0018 K5 triggers it, today only `databricks-lakehouse`.
- **Names.**
  - Test files use underscores (`tests/test_bronze_defender_xdr.py`).
  - The CMDB enrich flow becomes `capabilities/ticketing/enrich-service-context.ipynb`.
  - The portal's normaliser becomes `capabilities/detection/silver-portal.ipynb`.
  - Act notebooks are named `act-<source>-<action id>` (ND14, ND15).
- **The redesign.** RD-025 still restyles `src/config/`; only its connector pages are replaced.

## Amendment (2026-11-08): ND11a Gold reads changes or a window

ND11 put each capability's Gold in one long-lived kernel with a budget of 250 ms p95 after the Silver commit on the detection path. NB-034 measured that a Gold tick which re-reads and re-emits its whole input costs about 0.17 ms per stored record. The budget then holds only below about 1,000 records, and 90 days of Detection signals are tens of thousands. On 2026-11-07 the user chose **"both"**: incremental reads for the Gold that follows its input item by item, and windows for the periodic summaries. Batched emits come on top. NB-035 implements it.

**Two read modes** (`DatasetInput.read`, `vibesoar_contracts.notebooks.InputRead`, Gold notebooks only):

- **`changes`** (Silver inputs only). A tick gets the Silver records committed since the capability's last committed tick, in commit order: at most 5,000 per source and tick (`VIBESOAR_GOLD_CHUNK_RECORDS`). A full chunk ticks again after the debounce, so a backlog drains in bounded ticks. A Gold notebook reads its own current records by key with `knots.gold_records(dataset, keys)` and `knots.gold_record(dataset, key)`; what the tick emitted is not among them until it is committed.
- **`window`** with an ISO 8601 duration (PT1M to P90D). The records observed within the window before the tick, recomputed in full on the schedule or on a change. Gold records outside the window are kept: the store never deletes.
- `all` stays the default.

**The watermark rule.** Every Silver row carries `change_seq` (migration 0030). Its trigger hands the number out under a transaction-scoped advisory lock, whatever the writer sends. Silver write transactions therefore take their numbers one after the other, and **a visible number means every lower number is visible, or rolled back**. A reader's watermark is the highest number it read; the next tick reads the numbers above it. A transaction still in flight during a tick has a higher number than anything that tick saw, so the next tick takes it: no record is missed and none is read twice (a test commits Silver during a tick).

Rejected alternatives:

- Wall clock and `observed_at`: late observations and clock steps.
- Transaction ids against the snapshot horizon: the horizon is cluster-wide, and any long write transaction on the server holds it back. A first implementation measured exactly that on the shared test server.

The price of the lock: Silver writers serialise among themselves (never readers, never other tables), so Silver write transactions stay short.

**The runtime owns the watermarks.**

- The port only proposes the next watermarks. The runtime keeps them once the tick's records are committed, so a failed, cut or lost tick reads the same records again (NFR-12).
- They live in the runtime's memory: a restart, a new version, a rollback or a lease that comes to the process starts without them.

**Bootstrap.** Without a watermark, a `changes` input recomputes once, then follows the changes above that point:

- it reads the records at or below the dataset's watermark of that moment, in key order;
- one chunk per tick and commit, bounded by the tick's emit budget;
- a record written during the bootstrap leaves the key-ordered read and arrives as a change.

The bootstrap is off the 250 ms path, and a Silver commit never starts one. The ticks of a bootstrap delay the commits that arrive during it until the first change tick after it: seconds at 50,000 records. The candidate's equivalence run (`gold_equivalence_runs`) bootstraps the same way in its fresh kernel and keeps the records in memory.

**Deletion.** Silver records are never deleted, so `changes` carries no tombstones, and Gold keeps every record it wrote. A product's removal reaches Gold only as a field that its Silver notebook emits (a state, a closed time). A changed Gold record is never written with an older observation than its stored one, so the later tick always wins.

**Batched emits.**

- A host that announces `emit_records` in its `hello` gets a Gold tick's records in messages of up to 1,000 records: one round trip for a usual tick.
- Each record is still validated and accepted on its own; `knots.flush()` returns the flags.
- A host that announces nothing gets one message per record, as before.
- The host side is a change to NB-014's `kernels/`.

**Measured** (development machine, shared, scratch database; `tests/capability_data/test_gold_volume_latency.py`):

| Shape | p95 after the Silver commit |
| --- | --- |
| `all`, 500 records (NB-034), one source / nine sources | 143–236 ms / 150–265 ms; about 0.17 ms per stored record and tick |
| `changes`, 5,000 stored, one source per commit | 20–23 ms |
| `changes`, 50,000 stored, one source per commit | 25 ms (one run 72 ms right after a 45,000-record catch-up; 25 ms again alone) |
| `changes`, 50,000 stored, nine sources in one 5 s poll | 169 ms (the debounce window is most of it) |

The cost follows the changes: one record per tick at 5,000 and at 50,000 stored, and the tick plus its commit took 14–15 ms at both. Three statements had cost that grew with the store, and each now has a plan that does not depend on the table's statistics:

- a quiet source scanned every newer change of the other sources; its watermark now moves to the dataset's watermark taken before the read;
- `max()` under row-level security scanned the whole dataset; the watermark query is now bounded below by the lowest watermark held;
- the stored-hash lookup filtered every Gold record after a bulk load; it is now part of a "latest wins" upsert on the unique key.

The bootstrap of 50,000 records took 11.6 s with one message per record (0.23 ms per record, read and commit included) and 6.9 s with batched emits (0.14 ms). It is off the 250 ms path, but it delays the commits that arrive during it.

## Amendment (2026-11-13): ND14 tier folders inside each capability (FT-012)

The user asked for sub-folders, "so they are not all in one big list ... maybe tier makes more sense": the editor opens one capability folder, and Detection held 31 notebooks side by side. Section 2's layout and ND14 change as follows; nothing else of this ADR does.

```
capabilities/<capability>/
  capability.yaml
  bronze/bronze-<source>.ipynb, bronze/bronze-<source>-requests.ipynb
  silver/silver-<source>.ipynb
  gold/gold.ipynb
  decide/decide-<point>.ipynb
  act/act-<source>-<action>.ipynb
  enrich/enrich-<name>.ipynb
  tests/, scenarios/, fixtures/           # unchanged, at the folder's root
```

- **The folder follows from the kind** (`vibesoar_contracts.notebooks.KIND_FOLDERS`): both Bronze kinds in `bronze/`, and one folder per other kind. `enrich/` is the sixth folder (one notebook today, ticketing's CMDB service context): an Enrich notebook is neither Gold nor a decision.
- **Ids and file names do not change.** `detection/bronze-defender-endpoint` is the file `bronze/bronze-defender-endpoint.ipynb`. Flows, canaries, promotions, approvals, the history and every hash (the notebook, its test, its compiled definition, its scenarios, the manifest) are keyed by the id and by bytes, never by the folder.
- **One resolver** maps ids to paths and paths to ids: `vibesoar_connector_sdk.content.layout`. A notebook at the flat path or in another kind's folder is refused as `folder_rules` with the reason `flat_layout` or `wrong_tier_folder`. The sync reads the flat layout only until the content has been moved (until the first commit with a notebook in its folder); a version committed before the move is read where its commit holds it.
- **The tests are unchanged** and find their notebook next to `tests/` (`parents[1] / "<stem>.ipynb"`): every runner builds that flat copy (`layout.flat_test_copy`); a run inside the repository's folder is not a supported path. Editing the 88 tests would have changed every `test_sha256`, so each installation would have registered 88 new versions for a move.
- **The move of an installation** is one commit of renames, by the KNOTS release identity, audited (`notebook.layout_moved`), idempotent, refused while the sync is behind (`vs-notebooks move-tiers`, runbook section 18). It needs no owner approval: no bound hash changes. `flows.repository_path` names the file in its kind's folder (migration 0041 allows both paths; the sync updates the row, as it moved a flow's row from `flows/<id>/`).
