# KNOTS notebooks backlog: capabilities as data products, built by Bronze, Silver and Gold notebooks

Ninth backlog, after `VIBESOAR_BACKLOG.md`, `KNOTS_BACKLOG.md`, `LIVE_BACKLOG.md`, `SIMPLE_BACKLOG.md`, `GAPS_BACKLOG.md`, `CONFIG_BACKLOG.md`, `CONNECTORS_BACKLOG.md`, `LAYERS_BACKLOG.md` and `REDESIGN_BACKLOG.md`. `CLAUDE.md`, the NFRs and the earlier decisions still apply. Where this file disagrees with them, this file wins. The design is [ADR 0021](../../adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md) (accepted 2026-11-05, decisions NB1 to NB10 settled). Run state will live in `NOTEBOOKS_PROGRESS.md`.

Why, from the user (2026-11-05): "everything should be Jupyter notebooks"; "a capability is the final normalised data KNOTS needs. It should be clearly defined what data it needs"; "each capability has then 3 Jupyter notebooks prefixed with Bronze / Silver / Gold".

What changes:

- the unit of content: one folder per capability, `capabilities/<capability>/`, with Bronze, Silver, Gold, Decide and Act notebooks, instead of `connectors/<id>/` and `flows/<id>/`;
- its runtime: long-lived sandboxed kernels for Bronze (one for intake and one for requests per source), and per capability for Gold;
- the data contract: every capability declares its Gold datasets in code (`vibesoar_contracts.capability_data`);
- the admin pages: one page per capability.

The controls that must hold:

- the broker keeps auth, egress, paging checks and ceilings, and **seals every fetched item into Bronze before a notebook sees it**;
- a notebook can send only the requests its metadata declares;
- no network, no secrets and no environment in any kernel;
- every gate of ADR 0011, 0015 and 0018 stays, none is weakened;
- the 5 s operational path never gets slower than the budgets below;
- behaviour stays identical until a proof says otherwise: byte for byte on the wire, row for row in the stores.

## 0. How the run works

The run follows `scripts/orchestration/README.md` and `AGENT_BRIEF.md`, as in the CONNECTORS, LAYERS and REDESIGN runs:

- one worktree and one agent per issue (`.worktrees/<branch>`);
- **at most 4 agents at a time on this PC, shared with the REDESIGN run**;
- merges one at a time with `scripts/orchestration/mergeseq.sh`;
- at most 3 attempts per issue;
- push only to `origin` and to the bare repository on knots-test, never a force push; knots-prod only with the user's OK;
- never weaken a test, an acceptance criterion or a security rule; no real names, customers or credentials;
- agents never touch a stack they did not start, never the `vibesoar-*` containers, never the `vibesoar` database.

**Order against `REDESIGN_BACKLOG.md` (NB10).**

- NB-003 (kernel measurement) and NB-004 (the mockup) may start at once. They own only new folders.
- NB-001 starts after the user has accepted the mockup (NB10) and after RD-001 is merged (both regenerate `openapi.json` and `packages/contracts-ts`).
- Waves J1 to J5 run in parallel with redesign R1 and R2. Their paths are disjoint from the redesign's (section 6).
- NB-070 (the capability pages) starts after RD-003 and RD-004 are merged: it uses `src/ui/` and the tokens, and edits the Platform entries of `src/home/menu.ts` and `src/shell/` after RD-003.
- NB-071 (e2e) starts after RD-030 is merged. NB-072 (docs) starts after RD-031 is merged.

**Stop and ask.** Four points stop the run until the user answers:

1. after NB-004: the user accepts the mockup (NB10);
2. after NB-003: the kernel measurements, if any threshold of NB-003 is crossed;
3. in NB-034: if a Gold tick cannot stay within 250 ms p95 on the detection path;
4. in NB-041: if the scheduled Entra ID reads and the per-user `sign_ins` query give different UEBA observations on the demo world.

**Isolated stacks.** Only the issues that need a running stack get a slot. Slot k uses:

- compose project `knots-nb-k`;
- `E2E_IMAGE_TAG=nb-k`;
- the env file `var/isolated-nb-k.env`;
- the GAPS ports shifted by (50 + k) × 100, so they never collide with a GAPS, CONFIG, CONNECTORS, LAYERS or REDESIGN slot (`e2e/stack/README.md`, "The isolated stack").

| Slot | Issue | Why it needs a stack |
| --- | --- | --- |
| 1 | NB-003 | kernels measured inside the backend image, with Landlock and seccomp as in compose |
| 2 | NB-014 | two worker processes sharing the kernel lease |
| 3 | NB-021 | the intake, detection and inventory on notebooks against the mock world |
| 4 | NB-024 | the demo end to end on notebooks (wave J2 proof) |
| 5 | NB-070 | the capability pages against a live API; `demo-showcase` |
| 6 | NB-040 | the demo end to end with every Gold switch on (wave J4 proof) |
| 7 | NB-060 | the new demo reset (wave J5 proof); the removal of the old folders moved to NB-090 (2026-11-11) |
| 8 | NB-071 | the full e2e suite |
| 9 | NB-080 | the security review's checks |

**Frozen paths.** Contracts (`packages/contracts*`), migrations, the API kernel and the policy are frozen unless an issue owns them. A needed change goes into the agent's report under "Contract change needed", and the orchestrator applies it as a `[CONTRACT]` commit. The golden wire log `packages/connectors-mock/tests/remote/golden/wire-2026-11.jsonl` is frozen for the whole run: no issue may change a byte of it.

**The one rule of this backlog.** Until a proof says otherwise, nothing changes what KNOTS sends or stores:

- **Bronze, requests and Act:** the requests are byte for byte those of the golden wire log (method, raw path and query, every header with its value, the body), and the answers are equal.
- **Silver:** `apps/worker/tests/flow_runs/test_equivalence.py` stays green and unchanged.
- **Gold:** each consumer's output with its capability's switch on equals its output with the switch off, on the demo world.
- **Decide:** the same decisions for the same inputs.

Every new runtime is behind a switch whose default is today's behaviour, until NB-060 changes the defaults.

**The demo keeps working.** `make demo-reset`, `make demo-play` (0 failed), `make demo-showcase` and the operators in `e2e/operators/` pass at the end of every wave that changes runtime behaviour:

| Wave | Runtime change | Proof |
| --- | --- | --- |
| J0, J1 | none: nothing calls the new code | `make check` only |
| J2 | Bronze on kernels, behind `VIBESOAR_CONNECTOR_SOURCE=notebooks` (default stays `content`) | NB-024 on slot 4 with `notebooks` |
| J3 | Silver and Decide moved, the capability pages | NB-070 on slot 5: `demo-showcase` and `connectors.op.ts` pass through the redirects and the kept names. If a name must change, NB-070 says so under "e2e change needed", NB-071 restores the demo (wave J6), and the orchestrator does not deploy knots-test between J3 and J6 |
| J4 | Gold switches and Act notebooks (defaults off) | NB-040 on slot 6 with every switch on and `notebooks` |
| J5 | defaults switched (the old folders stay until NB-090) | NB-060 on slot 7 |
| J6 | e2e specs | NB-071 on slot 8 |

**Migration numbers.** The latest migration on `main` is `0024_layers_review.py`. RD-001 takes `0025_team_topics.py`. Every migration of this backlog takes **the next free number when its issue starts**, never a number fixed in advance. The orchestrator sets `down_revision` to the head at that moment.

## 1. Decisions

### 1.1 ADR 0021 (settled 2026-11-05)

| # | Decision |
| --- | --- |
| NB1 | Bronze and Silver per source, one Gold per capability |
| NB2 | A product that feeds two capabilities is fetched once, in its home capability; the other reads its Silver |
| NB3 | One long-lived sandboxed kernel per source for intake, ticked by the intake |
| NB4 | What stays code: ADR 0021 section 7 |
| NB5 | A separate requests notebook and kernel per source, warm while used, sealed in Bronze |
| NB6 | Act notebooks per action; kinds and approvals unchanged |
| NB7 | Decision flows become Decide notebooks in their capability, otherwise unchanged |
| NB8 | Migration as ADR 0021 section 9, the proofs first |
| NB9 | The Gold datasets of ADR 0021 section 1, refined in NB-001 |
| NB10 | A mockup of the capability page first, then the backend in parallel with redesign R2; RD-024 dropped |

### 1.2 Backlog decisions

ADR 0021 leaves these points open or does not fit today's code on them (see the run's final report for the ADR amendments). The backlog decides them as below. They prefix `ND`, so they are not confused with NB1 to NB10.

| # | Topic | Decision |
| --- | --- | --- |
| ND1 | The source manifest | `capability.yaml` holds `sources.<id>`: product, home capability, auth scheme and slot, headers, base paths, limits. It is today's `connector.yaml` without `requests`, `actions` and `queries`. Each notebook of the source declares only its `requests` in `metadata.knots.requests`. The sync compiles manifest plus one notebook's requests into one `CompiledDefinition` (CN-010's type) and refuses a request name that two notebooks of one source declare differently (`request_conflict`) |
| ND2 | The record mapping | `requests.<name>.record` (today's `events.record` and `inventory.record`: id, kind, time, entity ids) stays declared and is applied by the broker after sealing. Bronze's columns, the item id, the de-duplication and the cursor need it before any notebook runs. The intake keeps receiving `ConnectorEvent` and `InventoryItem` |
| ND3 | Sealing | The broker splits every page by the declared envelope, runs today's transport checks (`ConnectorEvent` validation, depth 24, 64 KiB), and writes every item with its SHA-256 to Bronze **before** any item reaches the kernel. A transport reject is sealed as metadata only (hash, size, reason), never its payload. The outcome moves to an insert-only table `bronze_outcomes`, written by the intake later. A held batch is sealed and has no outcome until it is decided. With `VIBESOAR_BRONZE_ENABLED=false` the broker writes metadata-only seals (hash and size); there is never no seal. A failed seal write fails the tick: nothing is delivered, the cursor does not move |
| ND4 | "Seal" | In this backlog "seal" is the per-item write of ND3. ADR 0019's hourly per-source root hash is the "hourly seal" (`vibesoar_layers.seals`, unchanged) |
| ND5 | The tick | A tick is one call of an existing caller: operation `events` with `since` (the signal intake's cursor, or VS-020's `now − lookback`), or `inventory`. `knots.tick()` returns it, `knots.cursor()` returns the caller's `since`. `knots.advance(to)` only proposes: the intake commits the cursor with the batch, as today, and refuses `to` beyond the newest cursor value the tick sealed (`cursor_ahead`). From NB-034 on, `metadata.knots.schedule` adds ticks the kernel host makes itself, for Silver and Gold |
| ND6 | The kernel host | One worker process holds a lease per kernel (`kernel_leases`, a PostgreSQL advisory lock plus a heartbeat, TTL 15 s). Calls from other worker processes and from the API go through `kernel_calls` with `NOTIFY`, and the caller waits up to the operation's timeout. The API never runs a kernel (ADR 0018 K4). The memory budget therefore holds with any number of worker processes |
| ND7 | Health | `health` stays a declared request that the broker sends directly, in the API and the worker, without a notebook. The topology probe and `/readyz` never wait on a kernel |
| ND8 | Requests | A requests notebook answers one query kind at a time. Its answer is validated against the kind's result model (CG8) and must cite the sealed item ids it was made from (`answer_ref_unknown` otherwise). The sealed responses carry step `request` |
| ND9 | Act | An Act notebook runs in a fresh kernel per action run, in the action mode of the sandbox (CN-023). Its responses are not sealed in Bronze: they stay in the run's redacted result. The plan shadow of ADR 0018 K7 stays: the candidate runs against PROD's redacted responses, replayed in memory, and its requests are compared, never sent |
| ND10 | Silver | The 8 moved normalise flows keep their runtime (a fresh kernel per batch, `FlowNormaliser`). New Silver notebooks emit records of `vibesoar_contracts.silver` into `silver_records`. The Python normalisers stay the fallback |
| ND11 | Gold | Each Gold notebook runs in one long-lived kernel per capability (Detection's is on the 5 s path). It emits `gold_records`, validated against `vibesoar_contracts.capability_data`. Consumers read through typed readers. A switch per capability (`capability_switches`: `legacy` or `gold`) needs a second platform admin, a justification and a passing equivalence shadow. `legacy` stays the rollback |
| ND12 | Detection's Gold `alerts` | Signals stay Silver (ADR 0019). Gold `alerts` is the record correlation reads: today's `vibesoar_worker.detection.models.Alert` plus the signal's correlation fields |
| ND13 | Identity and history | A notebook's id is `<capability>/<stem>`. A moved flow keeps its `flows` row and gets the next version with its new path, so "one flow per source" (LR-3) never sees two. The generated Bronze, requests and Act notebooks are the next version of their connector definition. History stays readable |
| ND14 | Folder rules | `tests/test_<stem with dashes as underscores>.py` (a Python module name); `scenarios/<stem>/<id>.yaml` with `payloads/`; `fixtures/<source>/<request>.json`. Two notebooks ADR 0021 has no name for: `capabilities/ticketing/enrich-service-context.ipynb` (the `cmdb-service-context` enrich flow) and `capabilities/detection/silver-portal.ipynb` (no Bronze: the portal stays code, K3, and is excluded from the Bronze store, LAYERS L4). The automation rules' scenarios go to `capabilities/orchestration/automations/<rule>/scenarios/` |
| ND15 | Act notebook names | `act-<source>-<action id with "." and "_" as "-">.ipynb`, for example `act-defender-endpoint-endpoint-isolate.ipynb` |
| ND16 | Life cycle routes | A new module `vibesoar_api.notebooks` serves the life cycle of every notebook. It reuses `vibesoar_api.flows` and `vibesoar_api.connector_content` by import. After NB-060 their mutating routes answer 409 `moved_to_notebooks`; their read routes stay for history |
| ND17 | Switches | `VIBESOAR_CONNECTOR_SOURCE` gains `notebooks` and `notebooks-baseline` (default `content` until NB-060). `content` stays a break-glass rollback for one release |

### 1.3 The content after the migration

| Capability | Home sources | `bronze-*` | `bronze-*-requests` | `silver-*` | `gold` | `decide-*` | `act-*` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `detection` | sentinel, defender-xdr, defender-office, defender-endpoint, entra-id-protection, fortianalyzer, dlp-gateway, report-phishing, threat-intel | 9 | 3 (defender-office, defender-endpoint, threat-intel) | 10 (8 moved, incl. portal; defender-endpoint, threat-intel new) | 1 | detection-rules, phishing-triage | 6 |
| `identity` | active-directory, entra-id, citrix | 3 | 3 | 3 new | 1 | identity-sod, identity-jml | 10 |
| `firewall_policy` | fortigate, fortinac | 2 | 2 | 2 new | 1 | firewall-change-risk, firewall-recertification | 5 |
| `ueba` | databricks-lakehouse (requests only) | 0 | 1 | 0 (reads `identity/silver-entra-id`) | 1 | ueba-user-risk, sample-score | 0 |
| `sandbox` | anyrun | 1 | 1 | 1 new | 1 | — | 1 |
| `ticketing` | servicenow-cmdb, tenable | 2 | 2 | 2 new | 1 | vulnerability-priority | 1 |
| `orchestration` | — | 0 | 0 | 0 | 0 (ADR 0021: none) | — | 0 |
| **Total** | 18 definitions | **17** | **12** | **18** | **6** | **9** | **23** |

Plus `enrich-service-context` and the automation rules' scenarios (ND14). 86 notebooks, each with a test at 100 % line coverage. `cyberark`, `entra-pim` and `portal` stay code connectors (K3).

## 2. Glossary additions

- **Capability folder**: `capabilities/<capability>/`, with `capability.yaml`, the notebooks, `tests/`, `scenarios/` and `fixtures/`.
- **Data contract**: the Gold datasets a capability needs, in code (`vibesoar_contracts.capability_data`): record model, field classification, entity kinds, freshness target.
- **Intake notebook, requests notebook**: `bronze-<source>.ipynb` (scheduled reads) and `bronze-<source>-requests.ipynb` (the query kinds KNOTS asks).
- **Declared request**: a named request in `metadata.knots.requests`, in today's `connector.yaml` syntax; the only thing a notebook can ask the broker to send.
- **Seal**: the broker's write of a fetched item with its hash into Bronze, before a notebook sees it (ND3, ND4).
- **Tick**: one call of a caller into an intake kernel (ND5).
- **Kernel host**: the worker process that holds a kernel's lease (ND6).
- **Kernel call**: a request from another process to a kernel, through `kernel_calls`.
- **Capability switch**: `legacy` or `gold`, per capability; whether consumers read Gold (ND11).
- **Request shadow**: a candidate requests notebook answering a sample of PROD's queries; compared by item id, never returned.
- **Unaccounted item**: a sealed intake item without an outcome after 10 minutes.

## 3. Issues

Every issue: the acceptance criteria below plus the global definition of done (`CLAUDE.md`). "Owns" includes the module's tests, unless a test folder is named. Reports, logs and API answers carry ids, counts, hashes, request names, dataset and field names, versions and reason codes, never a payload, a rendered path, a query string, a title or an entity key the reader could not already see.

### Wave J0

#### NB-001 Contracts: data contracts, notebook metadata, routes (wave J0, after NB-004 is accepted and RD-001 is merged)

- **Owns:**
  - `packages/contracts/` and `packages/contracts-ts/` (regenerate);
  - `apps/api/tests/test_contract_routes.py` (`PENDING_ROUTES`);
  - `docs/glossary.md` (section 2's entries);
  - `docs/adr/0011-*`, `docs/adr/0016-*`, `docs/adr/0018-*` and `docs/adr/0019-*` (only a status note pointing to ADR 0021).
- **Tasks**
  - [ ] **`vibesoar_contracts.capability_data`** (new): `GoldDataset` (name, record model, field classifications, entity kinds, freshness target) and `CapabilityContract`, one per capability of section 1.3. Write the fields from today's consumers and name the source of each field in its docstring:
    - `detection.alerts` from `vibesoar_worker.detection.models.Alert` and the `Signal` contract; `detection.detection_events` from what `detection/simple.py` and `sigma.py` read; `detection.indicators` from the `indicator` and `indicators` query kinds;
    - `identity.identities`, `identity.memberships`, `identity.sessions` from `ueba/collect.py` (directory users, Entra accounts), `enrichment/sections.py` (`_shares`, the `access` section) and the `sessions` kind;
    - `firewall_policy.firewall_rules`, `zones`, `nac_hosts` from `vibesoar_api.firewall.gateway` (`InventoryPolicy`, `FortiGateZone`), the provenance contract and the `host` kind;
    - `ueba.user_activity`, `ueba.peer_baselines` from `ueba/collect.py` (`Observations`) and `ueba.peer_baseline`; the HR fields carry the restricted classification of `ueba/restricted.py`;
    - `sandbox.sample_verdicts` from the `analysis` kind;
    - `ticketing.services` from `vibesoar_worker.inventory.models`; `ticketing.vulnerabilities` from `asset_vulnerabilities`.
  - [ ] **`vibesoar_contracts.silver`** (new): `SilverSignal` (the fields of `SignalRecord` in `vibesoar_worker.signals.normalisers.base`, which stays where it is), `EntityObservation`, `InventoryObservation`, `SilverEvent`, and one Silver dataset per new Silver notebook.
  - [ ] **`vibesoar_contracts.notebooks`** (new):
    - `NotebookKind` (`bronze_intake`, `bronze_requests`, `silver`, `gold`, `decide`, `act`, `enrich`) with its layer and file prefix;
    - `NotebookMeta` (`metadata.knots`: kind, capability, source, inputs, outputs, requests, schedule, decision point, action);
    - `CapabilityManifest` (`capability.yaml`, ND1);
    - `Notebook`, `NotebookVersion` (with `legacyFlowId` and `legacyConnectorId`, read only), `NotebookPromotionGate` (the checks of section 5, with refusal codes from `PromotionRefusal` and `ConnectorGateRefusal` unchanged, plus `equivalence_missing`, `request_conflict`, `output_undeclared`, `cursor_ahead`);
    - `NotebookDeploy`, `NotebookPromote`, `NotebookRollback`, `SourceStop`, `SourceResume`, `CapabilitySwitch` (each with `justification`, BD-001);
    - `CapabilityPage` (contract with freshness, pipeline cards with health, last item, lag and volume per day, Decide and Act), `SourceConnection` (base URL, egress entry, slot names, never a secret), `KernelStatus`.
  - [ ] **Other modules:** `BronzeStep` gains `request` and `shadow`; `BronzeState` gains `sealed` (no outcome yet); `Flow` and `FlowVersion` gain read-only `notebookId` and `capabilityId`; `ContextSection` gains `bronzeRefs` (ids only, at most 64).
  - [ ] **Routes** of the life cycle (ND16) and the capability page, every one in `PENDING_ROUTES`.
- **Acceptance criteria**
  - [ ] `openapi.json` and the generated client are up to date; every new schema has a valid and an invalid fixture test
  - [ ] A test fails if a capability of `Capability` other than `orchestration` has no contract, if a field has no classification, or if a Gold dataset names an entity kind outside `EntityKind`
  - [ ] A test compares `SilverSignal` with `SignalRecord` field by field and fails on any difference
  - [ ] No other behaviour changes: the full `make check` passes unchanged

#### NB-002 Migration and policy (wave J0, after NB-001)

- **Owns:**
  - one new migration `packages/db/src/vibesoar_db/migrations/versions/00NN_notebooks.py` (next free number, section 0) and `packages/db/src/vibesoar_db/models.py`;
  - `packages/policy/src/vibesoar_policy/engine.py` (only the new rows), `packages/policy/src/vibesoar_policy/notebooks.py` (new).
- **Tasks**
  - [ ] **Migration:**
    - `bronze_outcomes` (item id, received at, outcome, reason, step, flow id and version), insert-only, forced RLS like `bronze_events`;
    - `bronze_events`: the new `BronzeStep` values; `outcome` becomes nullable for rows written by the broker (rows of the legacy path keep it); a check that a broker row has no outcome;
    - `kernel_leases` (kernel id, holder, heartbeat), `kernel_calls` (id, kernel, operation, params hash, status, answer reference, times; insert plus one status update by the holder), with a `NOTIFY` trigger;
    - `silver_records` and `gold_records` (dataset, key, record, its SHA-256, classification, version, notebook version, observed at), forced RLS by classification as `signals`;
    - `capability_switches` (append-only), `gold_equivalence_runs`;
    - `flows`: `capability_id`, `notebook_kind`, `notebook_stem`, `moved_from_path` (ND13); `flow_versions`: `requests_sha256`, `manifest_sha256`.
  - [ ] **Policy:** the `notebook.*` and `capability.*` rows in `engine.RULES`; `vibesoar_policy.notebooks`:
    - `notebook_promotion_allowed(subject, facts)` composes `content_tests.promotion_allowed` and `connectors.connector_promotion_allowed` per kind (section 5), never with a weaker check;
    - `owner_approval_required(kind, diff)`: every change of an Act notebook, a changed request effect, and every notebook of a source with named statements (ADR 0021 section 6);
    - `capability_switch_allowed` (second platform admin, justification, an equivalence run of the PROD Gold version within 24 h);
    - `source_stop_allowed`, `source_resume_allowed` (K18: anyone of `platform_admin` or `soc_lead` stops, another person resumes).
- **Acceptance criteria**
  - [ ] Migration up and down on a scratch database; `app_rw` cannot update or delete `bronze_outcomes`, `capability_switches` or `gold_equivalence_runs`, cannot update a content column of `bronze_events`, and cannot set an outcome on a broker row (tests)
  - [ ] **Gate parity:** for every value of `PromotionRefusal` and of `ConnectorGateRefusal`, a policy test builds a notebook of a kind where it applies and gets that exact refusal from `notebook_promotion_allowed`; a test fails if a new refusal value has no case
  - [ ] Policy tests: the author, a contributor and the deployer cannot promote; an Act change without owner approval is refused; a Bronze read-only change needs none; a switch to `gold` without an equivalence run, by the requester, or with a run older than 24 h is refused; the person who stopped a source cannot resume it; an auditor reads and cannot mutate
  - [ ] The full `make check` passes unchanged

#### NB-003 Measure the kernels (wave J0, slot 1; parallel to NB-001 and NB-004)

- **Owns:** `scripts/kernel_bench/` (new: the benchmark, its README and `run.sh`), `docs/notebooks/kernel-measurements.md` (new).
- **Tasks**
  - [ ] **The benchmark** starts sandboxed kernels exactly as `vibesoar_worker.flows.sandbox` does (`python -I -m knots.sandbox run`, Landlock, seccomp, the empty environment, `RLIMIT_AS`), keeps them alive, and sends ticks over one Unix socket per kernel. It does not change any module: it imports what exists and adds a keep-alive loop of its own.
  - [ ] **What it measures**, inside the backend image on slot 1 (4 vCPU assigned with `--cpus 4`, 7 GiB with `--memory 7g`):
    - PSS and RSS per kernel, idle and after 1,000 ticks, for 17 intake, 12 requests and 6 Gold kernels (35);
    - tick round trip, empty and with one sealed page of 500 items of 3 KiB, p50, p95, p99;
    - cold start until the first tick is answered, p50 and p95;
    - CPU of all idle kernels together;
    - growth of RSS and open descriptors over one hour of 5 s ticks.
  - [ ] **The report** in `docs/notebooks/kernel-measurements.md`: method, machine, numbers, and how to run it on knots-test. Agents do not run it there; the user may.
- **Stop and ask** if any of these is crossed. The run does not start J1 until the user answers:
  - total PSS of the 35 kernels above 2.5 GiB, or one kernel above 100 MiB;
  - empty tick p95 above 50 ms, or the 500-item tick p95 more than 300 ms above today's fetch of the same page through `DeclarativeConnector`;
  - cold start p95 above 2 s;
  - idle CPU of all kernels above 10 % of one vCPU;
  - RSS growth above 10 % in one hour, or any descriptor growth.
- **Acceptance criteria**
  - [ ] The report has every number above with its method, and says for each threshold "within" or "crossed"
  - [ ] The benchmark is marked `benchmark` (runs only in `make py-bench`) and leaves no kernel, socket or container behind (a check at the end of `run.sh`)

#### NB-004 Mockup of the capability page (wave J0; parallel)

**Done 2026-11-05 by the orchestrator's design pass:** screens 5 (Capabilities), 6 (Detection), 7 (Notebook) and the reworked Pipeline screen in `docs/design/workstation/mockups.html`, renders in `docs/design/workstation/shots/` (`capabilities-*`, `detection-*`, `notebook-light`, `pipeline-grid-light`). Shown to the user as artifact version 4 and **accepted on 2026-11-06** ("yes that is exactly what i had in mind for the capabilities page"). What follows is the original specification, kept for reference.

- **Owns:** `docs/design/capabilities/` (new: `mockup.html`, `shots/`, `README.md`).
- **Tasks**
  - [ ] One static page in the Workstation style of `docs/design/workstation/mockups.html` (its tokens, fonts falling back to system fonts, no network), for the Detection capability as `admin1` and as `auditor1`:
    - the list of capabilities;
    - **Data contract:** the Gold datasets with fields, classification and freshness against the target;
    - **Pipeline:** three columns headed Bronze, Silver and Gold; a card per source with health, last item, lag and volume per day as a small grid;
    - **Decide and Act**, **Connection** (platform admins only);
    - a notebook page: versions, tests, scenarios, TEST and PROD, the gate.
  - [ ] Renders at 1440 × 900 and 390 × 844, light and dark, in `shots/`.
- **Acceptance criteria**
  - [ ] The README lists what each demo role sees and where today's Sources, Connectors and Flows pages land
  - [ ] **Stop and ask:** the user accepts the mockup before NB-001 starts (NB10)

### Wave J1a (after J0; nothing calls the new code)

#### NB-010 The notebook SDK

- **Owns:** `packages/knots-sdk/` except `packages/knots-sdk/src/knots/sandbox.py`.
- **Tasks**
  - [ ] **`knots.notebook`:** reads the new `metadata.knots` keys of `NotebookMeta`; the lint checks the file prefix against the kind (`bronze-` and intake, `bronze-…-requests` and requests, `silver-`, `gold.ipynb`, `decide-`, `act-`, `enrich-`), and that every `knots.fetch(...)` call names a declared request as a string literal (`request_name_not_literal`, `request_undeclared`).
  - [ ] **Bronze:** `knots.tick()`, `knots.fetch(name, **params)` (read-only sealed items: frozen mappings with `id` and `sha256`), `knots.cursor()`, `knots.advance(to)`.
  - [ ] **Requests:** `knots.request()` (kind and params), `knots.answer(records, refs, truncated=False)`.
  - [ ] **Silver and Gold:** `knots.read(dataset)`, `knots.emit(dataset, record, *, item=None)`; today's `emit_signal`, `emit_entity` and the rest unchanged.
  - [ ] **Act:** the CN-023 `knots.connector` context, usable from a notebook.
  - [ ] **Channel messages** for the new calls in `knots/protocol.py`, each with a size limit and a budget per tick, as today's run channel.
  - [ ] **`knots.testing`:** `BronzeReplay`, `RequestsReplay` and `ActReplay`, answered from `fixtures/<source>/`; `Flow` extended to every kind.
- **Acceptance criteria**
  - [ ] Every existing test of `packages/knots-sdk/tests` passes unchanged
  - [ ] A notebook that calls `knots.fetch(name)` with a variable, or with an undeclared name, is refused by the lint with the cell and line (tests)
  - [ ] Mutating an item that `knots.fetch` returned raises in the kernel (test); no SDK error message carries a value

#### NB-011 Declared requests and the capability folder

- **Owns:** `packages/connector-sdk/src/vibesoar_connector_sdk/content/` (new modules `notebooks.py` and `capability.py`, additive edits to the folder rules and `README.md`).
- **Tasks**
  - [ ] **The compiler:** `capability.yaml` (ND1) plus one notebook's `metadata.knots.requests` → `CompiledDefinition`, reusing today's schema, safe loader, compiler, guardrail suite and kinds check unchanged. The record mapping stays declared (ND2).
  - [ ] **Conflicts:** two notebooks of one source that declare one request name differently are refused (`request_conflict`); a request declared by an intake notebook with a non-read effect is refused (`write_in_read_mode`, as CG6).
  - [ ] **The folder rules** of `capabilities/<capability>/` (ND14): allowed files, sizes (256 KiB per `capability.yaml`, 2 MiB per notebook, 8 MiB per folder), no symbolic links, no other folders; one home per source across all capabilities (`source_homed_twice`).
  - [ ] **The structural diff** of two notebook versions: today's request diff plus inputs and outputs, schedule, and for Act notebooks the code hash; the summary `vibesoar_policy.notebooks.owner_approval_required` reads (NB-002).
- **Acceptance criteria**
  - [ ] Every guardrail refusal of CN-011's tests is reproduced for a request declared in notebook metadata, with the metadata path (`metadata.knots.requests.alerts_v2.path`) (tests)
  - [ ] A `$filter` added to a declared request shows in the diff as `narrower` with its path; a changed effect is `owner_approval_required` (tests)
  - [ ] Every existing test of `packages/connector-sdk/tests` passes unchanged

#### NB-012 The broker seals what it fetches

- **Owns:**
  - `packages/connector-sdk/src/vibesoar_connector_sdk/broker/` (new `seal.py`; the paging path of `DeclarativeConnector` calls the sink; `README.md`);
  - `packages/layers/src/vibesoar_layers/bronze.py` (the seal writer) and `packages/layers/src/vibesoar_layers/sealing.py` (new), `packages/layers/README.md`.
- **Tasks**
  - [ ] **`SealSink`** (protocol in the SDK) and `BronzeSealWriter` (in `vibesoar_layers`): the broker hands every item of a page to the sink after the envelope split and the transport checks, and returns items only after the sink confirmed the write. The writer stores ND3's rows (step `intake`, `request` or `shadow`; outcome empty), de-duplicates by id and payload hash per UTC day, applies the byte budget and the source ceiling unchanged.
  - [ ] **Metadata-only seals** for transport rejects, for the budget, and when `VIBESOAR_BRONZE_ENABLED=false`.
  - [ ] **Fail closed:** a sink error returns no item and raises `seal_failed`; nothing is retried with a fresh budget.
  - [ ] **The sealed set** of a call is a value the caller gets from the broker (ids and hashes), so the intake can deliver what was sealed without asking the notebook.
- **Acceptance criteria**
  - [ ] **Sealing before the notebook:** with a recording sink and a channel spy, every item of a page is written before the first item reaches the channel; with the sink made to fail, the channel receives nothing and the call raises `seal_failed`. Both tests fail against a broker that returns before sealing
  - [ ] An oversize item, a too-deep item and an item that fails `ConnectorEvent` validation are sealed with hash, size and reason and without payload (tests)
  - [ ] With Bronze disabled, every item still gets a metadata-only seal (test)
  - [ ] The latency benchmark (`benchmark` marker, as `apps/worker/tests/signal_intake/test_bronze_latency.py`) shows sealing plus the later outcome write within LY-011's budget: at most +50 ms p95 for 500 items of 3 KiB and +200 ms at 2,000, against Bronze off
  - [ ] Every existing test of `packages/connector-sdk/tests`, `packages/layers/tests` and `packages/connectors-mock/tests` passes unchanged

#### NB-013 Silver and Gold stores and the kernel call queue

- **Owns:** `packages/layers/src/vibesoar_layers/datasets/` (new: `silver_records` and `gold_records` writers and typed readers, `README.md`) and `packages/layers/src/vibesoar_layers/calls.py` (new: `kernel_calls` client and server side).
- **Tasks**
  - [ ] **Writers** validate every record strictly against its contract before the write (unknown fields refused); upsert by key with a version; classification from the contract, never lowered.
  - [ ] **Readers** return typed models, under the caller's RLS; a reader for a dataset outside the caller's capability inputs is refused (`input_undeclared`).
  - [ ] **Calls:** `submit(kernel, operation, params, timeout)` inserts a row, `NOTIFY`s and waits; `serve(kernel)` claims, answers and updates the status. A call past its timeout is `expired` and never answered late.
- **Acceptance criteria**
  - [ ] Database tests as `app_rw` under RLS: a record above the caller's clearance is invisible; a record with an unknown field is refused; a call answered after its timeout is not delivered (tests)
  - [ ] A call round trip on the scratch database stays below 20 ms p95 (`benchmark` marker)

### Wave J1b (after J1a)

#### NB-014 The kernel host (slot 2)

- **Owns:**
  - `apps/worker/src/vibesoar_worker/kernels/` (new: host, lease, tick, restart rules, metrics, `README.md`);
  - `packages/knots-sdk/src/knots/sandbox.py` (only a mode `kernel`: the run mode's confinement, a channel kept open across ticks);
  - `apps/worker/src/vibesoar_worker/flows/sandbox.py` (only new functions shared with the host; run mode unchanged);
  - `apps/worker/src/vibesoar_worker/health.py` (only the `kernels` part of `/readyz`).
- **Tasks**
  - [ ] **Lease** per kernel (ND6); a host serves the `kernel_calls` of the kernels it holds.
  - [ ] **Intake kernels:** one per enabled PROD intake notebook; a tick has the timeout of today's fetch (`VIBESOAR_SIGNALS_READ_TIMEOUT_SECONDS`); two missed ticks, memory over the limit or a crash kill and restart it with a backoff. The intake's breaker and NFR-12 stay where they are.
  - [ ] **Requests kernels:** started at the first call, stopped after `VIBESOAR_KERNELS_IDLE_MINUTES` (15); one call at a time, a queue of `VIBESOAR_KERNELS_QUEUE` (4) per source, beyond it `kernel_busy`.
  - [ ] **Restarts:** a new PROD version, a rollback, a source stop and every 24 h (`VIBESOAR_KERNELS_RESTART_HOURS`) replace the kernel; a call in progress finishes or fails, never moves to the new kernel.
  - [ ] **Limits:** `VIBESOAR_KERNELS_MEMORY_MB` (`RLIMIT_AS`, default 512), an RSS kill limit from NB-003's numbers, the descriptor budget of `flows/sandbox.py`.
  - [ ] **Metrics:** `knots_kernels_running{kind}`, `knots_kernel_restarts_total{kernel,reason}`, `knots_kernel_tick_seconds`, `knots_kernel_rss_bytes{kernel}`.
- **Acceptance criteria**
  - [ ] A kernel in mode `kernel` cannot open an IP socket, read the secrets file, `/proc`, the repository or an environment variable, start a process or signal another, also after 1,000 ticks; it fails closed without Landlock ABI 6 (tests, as `apps/worker/tests/flow_runs/test_sandbox.py`)
  - [ ] **Isolation:** a notebook that sleeps in its tick delays neither another source's tick nor a requests call of the same source (test with two sources and a clock)
  - [ ] Two missed ticks, a memory overrun and a crash each restart the kernel; a 24 h restart happens with an injected clock; a promotion, a rollback and a stop replace the kernel within one poll interval plus one start (tests)
  - [ ] **Lease:** on slot 2, two worker processes run exactly one kernel per source; killing the holder moves the kernel within 15 s (test on the stack)
  - [ ] Descriptors and RSS stay flat over 10,000 ticks (as `test_fd_leaks.py`)

#### NB-015 The notebook life cycle in the API

- **Owns:** `apps/api/src/vibesoar_api/notebooks/` (new: sync, validation queueing, deploy to TEST, owner approval, promote, degraded, rollback, source stop and resume, capability switch, evidence, `cli.py` for `vs-notebooks check|activate|stop`, `README.md`), `apps/api/pyproject.toml` (only the `vs-notebooks` script entry). Tests in `apps/api/tests/notebooks/`.
- **Tasks**
  - [ ] **Sync** of `capabilities/` from the content repository (`VIBESOAR_FLOWS_REPOSITORY`, `ContentRepository.read_path`), by mapped authors only, files hashed at the commit; NB-011's compiler and folder rules; a removed scenario is refused (`scenario_removed`). A moved flow continues its history (ND13).
  - [ ] **Deploy, owner approval, promote, degrade, rollback, stop and resume** through `vibesoar_policy.notebooks`, with the confirmations of today's flow and connector gates (hashes, `restorePrevious`).
  - [ ] **Capability switch** (ND11) with its evidence.
  - [ ] **Baseline activation** of the shipped notebooks on a fresh database (actor KNOTS, `notebook.baseline_activated`), as CN-020's `ensure_baseline`. On a database with PROD connector versions, the generated notebooks are proposed as the next version (`notebook.upgrade_proposed`) and go through the gate.
  - [ ] **Audit:** one audit record per mutating route with the justification, no activity entry (BD-001).
- **Acceptance criteria**
  - [ ] API tests (a temporary git repository per test) reproduce every refusal of `apps/api/tests/flows/` and `apps/api/tests/connector_content/` for the matching notebook kind, with the same code
  - [ ] The sync refuses a notebook whose prefix and kind disagree, a second home for a source, an output outside its declaration (`output_undeclared`), a Gold output outside its capability's contract, and a request conflict (tests)
  - [ ] Every mutating route writes exactly one audit record; every answer carries no secret, rendered path or response content (a test over every route and role)

#### NB-016 Notebook tests, replays and scenarios in the worker

- **Owns:** `apps/worker/src/vibesoar_worker/notebooks/` (new: the jobs that test a version, replay its declared requests, run generated checks and scenarios, and run the TEST pipeline per kind, `README.md`); tests in `apps/worker/tests/notebook_jobs/`; the `Makefile` target `notebooks-test` and its addition to `check`; `.gitlab-ci.yml` (only a job `notebooks:test`).
- **Tasks**
  - [ ] **Tests** of every notebook in the sandbox, `tests/test_<stem>.py`, coverage of every code cell, 100 % (`# pragma: no cover` not honoured), as `FlowRunner.test`.
  - [ ] **Replays and generated checks** for every notebook with declared requests, reusing `vibesoar_worker.connectors.replay` and `.scenarios` by import: replay from `fixtures/`, read purity, target confinement and idempotency for Act notebooks, error mapping, in a fresh TEST tenant.
  - [ ] **Scenarios:** connector scenarios for Bronze, requests and Act notebooks, flow scenarios for Silver, Gold and Decide.
  - [ ] **TEST pipeline** per kind: Bronze against a TEST tenant of the mock world; Silver, Gold and Decide on synthetic batches, as `flows/pipeline.py`.
- **Acceptance criteria**
  - [ ] A notebook below 100 %, one whose declared read writes (a mock route that changes state), and an Act notebook that changes a non-target each fail with the check named (tests)
  - [ ] The jobs write nothing to PROD tables but their run rows (a test counts PROD rows)

#### NB-017 The capability page API

- **Owns:** `apps/api/src/vibesoar_api/capabilities/` (new: `GET /capabilities`, `GET /capabilities/{capabilityId}`, `GET /capabilities/{capabilityId}/sources/{sourceId}/connection`, the legacy mapping of flow and connector ids, `README.md`).
- **Tasks**
  - [ ] **The page:** the contract with freshness per dataset; per source the card (health, last item, lag, volume per day from `bronze_counters` and `signal_stats()`); the notebooks with TEST and PROD versions; Decide and Act.
  - [ ] **Access does not widen:** each section is shown only to a caller who could read the page it replaces (`flow.read`, `connector.read`, `layers.read`, today's capabilities page). Connection for `platform_admin` only.
  - [ ] **Legacy mapping:** a flow id or connector id (with an optional action id or version) to its notebook, for the redirects of NB-070.
- **Acceptance criteria**
  - [ ] A property test over every role combination of the realm: a section is in the answer only if the caller could read its old page; `auditor` gets no Connection; nobody gets a secret or a slot value
  - [ ] Ids from the mapping match the contract's patterns before they are returned (test)

### Wave J2 (after J1b): Bronze on notebooks, ADR 0021 section 9 step 1

#### NB-020 The Bronze baseline and its byte-exact proof

- **Owns:**
  - `capabilities/` (new): `capabilities/README.md`, `capabilities/ruff.toml`, every `capability.yaml`, every `bronze-*.ipynb` and `bronze-*-requests.ipynb`, their `tests/test_bronze_*.py`, `fixtures/` and `scenarios/bronze_*` (copied from `connectors/*/`);
  - `scripts/capabilities_baseline.py` (new: writes the notebooks from `connectors/` once, and compares them);
  - `packages/connectors-mock/tests/remote/test_notebook_equivalence.py` (new), `packages/connectors-mock/tests/remote/golden/wire-lakehouse-2026-11.jsonl` (new);
  - `.gitlab-ci.yml` (only a job `notebooks:equivalence`).
- **Tasks**
  - [ ] **First commit: record the lakehouse.** `databricks-lakehouse` is not in the golden log. Record its wire log from today's `DeclarativeConnector` on `connectors/databricks-lakehouse/` against the mock world model, in the golden format, before anything else.
  - [ ] **Generate** the 17 intake and 12 requests notebooks and the 6 `capability.yaml` with sources (section 1.3), each reproducing its definition: the same declared requests, the same record mapping, a tick that sends exactly what `fetch_events(since)` and `fetch_inventory()` send today, and a requests notebook that answers each query kind as `query(kind, params)` does today.
  - [ ] **The proof:** every case of `test_content_equivalence.py` (the mock world cases and the scripted cases) through `DeclarativeConnector` on `connectors/` and through the notebook runtime on `capabilities/` (a `NotebookConnector` in process, with the real sandbox).
  - [ ] **CI:** `notebooks:equivalence` runs the proof and `apps/worker/tests/{signal_intake,detection,inventory_sync,enrichment,ueba,actions}` and `apps/api/tests/{firewall,topology,actions_api}` with `VIBESOAR_CONNECTOR_SOURCE=notebooks-baseline` (works once NB-021 and NB-022 are merged; allowed to be skipped until then, never to fail silently).
- **Acceptance criteria**
  - [ ] The two recordings are equal byte for byte (method, raw path and query, every header with its value, the body), the answers are equal, and the golden projection equals `wire-2026-11.jsonl` byte for byte, for every `health`, `fetch_events`, `fetch_inventory`, `query` and `scripted` case; the lakehouse cases equal `wire-lakehouse-2026-11.jsonl`
  - [ ] `git diff --exit-code packages/connectors-mock/tests/remote/golden/wire-2026-11.jsonl` passes in CI
  - [ ] Every notebook passes its test at 100 %, its replay and its scenarios; all data is fictional (`test_fictional_data.py` style check over `capabilities/`)

#### NB-021 The worker runs Bronze notebooks (slot 3)

- **Owns:**
  - `apps/worker/src/vibesoar_worker/connectors/loader.py`, `activation.py` and a new `notebooks.py` (`NotebookConnector`: the `Connector` protocol over kernel calls; `health` broker-direct, ND7);
  - `apps/worker/src/vibesoar_worker/signals/intake.py` (only: outcomes to `bronze_outcomes` for sealed items, the `cursor_ahead` check, delivery of the sealed set);
  - `apps/worker/src/vibesoar_worker/detection/service.py` and `detection/simple.py` (only the tap: outcomes for sealed items);
  - `apps/worker/src/vibesoar_worker/signals/runtime.py` (wiring only);
  - `apps/worker/tests/signal_intake/`, `apps/worker/tests/detection/` and `apps/worker/tests/connectors/` (new modules only).
- **Tasks**
  - [ ] **The loader** builds a `NotebookConnector` for each source with an active PROD intake or requests notebook when `VIBESOAR_CONNECTOR_SOURCE=notebooks`; otherwise nothing changes. No fallback to the declarative connector when a notebook is unavailable: the source is `unavailable`, its sections degrade (CG18, NFR-12).
  - [ ] **The intake** delivers the broker's sealed set of the tick, never what the notebook returns; writes the outcomes into `bronze_outcomes` in the batch transaction; refuses `cursor_ahead`. A held batch writes no outcome.
  - [ ] **The detection tap** (LY-023) writes outcomes for sealed items and no second Bronze row.
- **Acceptance criteria**
  - [ ] Every existing test of `apps/worker/tests/signal_intake/`, `detection/`, `connectors/`, `flow_runs/`, `inventory_sync/`, `enrichment/` and `ueba/` passes **unchanged** with `content`, and with `notebooks-baseline` (the CI job of NB-020)
  - [ ] **Equivalence:** the same batches through `content` and `notebooks` give identical `signals`, `signal_intake_counters`, `signal_source_cursors`, `signal_flow_origins`, work items, incidents, outbox events and entities, row for row (new tests over the intake's and detection's fixtures)
  - [ ] **The notebook cannot drop:** a notebook that returns half of its fetched items still has every sealed item delivered to Silver; a notebook that advances its cursor by a day is refused with `cursor_ahead` and the cursor stays (tests that fail without the fix)
  - [ ] On slot 3, a live reset with `notebooks` gives the same work item ids and sources dashboard as with `content`; the `LAPTOP-ZH-0412` incident's lineage shows its Defender alert as `sealed` then `emitted`

#### NB-022 The API calls the kernel host

- **Owns:** `apps/api/src/vibesoar_api/connector_runtime/` (a `KernelBridgeConnector` through `vibesoar_layers.calls`; `health` broker-direct, ND7; `README.md`).
- **Tasks**
  - [ ] With `notebooks`, every content product the API calls (firewall, JIT's EDR lookups in `access/pam.py`, lakehouse hunts, the action catalog) goes through kernel calls; `cyberark` and `entra-pim` stay code (K3). The API starts no sandbox (K4).
  - [ ] A call that times out or finds no host fails as `connector_unavailable (kernel_unavailable)`, one section degrades (NFR-12).
- **Acceptance criteria**
  - [ ] Every existing test of `apps/api/tests/firewall`, `access`, `lakehouse_hunts`, `topology` and `actions_api` passes unchanged with `content` and with `notebooks-baseline`
  - [ ] A test proves no module of the API imports the sandbox or starts a process; the topology probe answers while every kernel is down

#### NB-023 Shadows and drop controls for Bronze

- **Owns:** `apps/worker/src/vibesoar_worker/connectors/shadow.py` (only notebook candidates), `apps/worker/src/vibesoar_worker/kernels/shadow.py` and `kernels/accounting.py` (new files, after NB-014 is merged).
- **Tasks**
  - [ ] **Read shadow** of an intake candidate in TEST: at most every 4th PROD tick of the source also runs the candidate (K7), its fetches sealed with step `shadow` and never delivered to Silver; items compared by id (`same`, `changed` with field names, `new`, `missing`), counts to `connector_shadow_runs`. A candidate error never affects the PROD tick.
  - [ ] **Request shadow** of a requests candidate: every 4th PROD call is also answered by the candidate; answers compared by item id; never returned to the caller.
  - [ ] **Unaccounted items:** every sealed intake item without an outcome after 10 minutes is counted (`knots_bronze_unaccounted_total{source}`) and warned in `/readyz` (`bronze_unaccounted:<source>`).
  - [ ] **Stale source:** a source with no sealed item and no successful empty fetch for 3 ticks is `stale` (freshness on the capability page, `knots_source_stale{source}`).
- **Acceptance criteria**
  - [ ] An unchanged candidate reports 100 % `same`; a candidate with an added `$filter` reports `missing`, and the gate refuses it without the reviewer's confirmation (`shadow_missing_unconfirmed`); the product sees at most 25 % more reads (counted at the mock world)
  - [ ] A shadow tick creates no signal, entity or work item (a test counts PROD rows)
  - [ ] A Silver step that loses one item raises `bronze_unaccounted`; a notebook that stops fetching becomes `stale` (tests that fail without the fix)

#### NB-024 Canaries, lineage and the wave proof (slot 4; starts as the first J2 issue finishes)

- **Owns:** `apps/worker/src/vibesoar_worker/canary/` (only: step `bronze_sealed`, a request canary `request_answered` on a canary entity, the canary round after a notebook promotion or rollback); `apps/api/src/vibesoar_api/lineage/` (only: context sections with their `bronzeRefs`, the `sealed` state).
- **Tasks**
  - [ ] **Canaries:** the canary item is sealed with the hash the intake read; one canary query per requests notebook; a failure marks the version degraded.
  - [ ] **Lineage:** a context section answered by a requests notebook lists its sealed items (ids and states only).
- **Acceptance criteria**
  - [ ] On slot 4 with `VIBESOAR_CONNECTOR_SOURCE=notebooks`: `make demo-reset`, the e2e suite, `make demo-play` with 0 failed, `make demo-showcase` and the connector operator pass; `vs-audit verify` and `vs-layers verify` are OK
  - [ ] The lineage of `SEC-INC-48213` lists its context sections with sealed items; no answer carries a payload (a test over every field)

### Wave J3 (after J2): Silver, Decide, the Gold runtime and the pages, ADR 0021 section 9 steps 2 and 3a

At most 4 at a time; NB-070 starts as one finishes.

#### NB-030 The 8 normalise flows become Silver notebooks

- **Owns:**
  - `capabilities/detection/silver-{sentinel,defender-xdr,defender-office,entra-id-protection,fortianalyzer,dlp-gateway,report-phishing,portal}.ipynb`, their tests and `scenarios/silver_*`;
  - `capabilities/ticketing/enrich-service-context.ipynb` with its test and scenarios; `capabilities/orchestration/automations/`;
  - `apps/worker/tests/flow_runs/test_silver_equivalence.py` (new module).
- **Tasks**
  - [ ] Copy each flow's notebook with its code cells byte for byte; only `metadata.knots` changes (kind, capability, inputs, outputs). Tests and scenarios move with their content unchanged.
  - [ ] Each is registered as the next version of its flow (ND13), so `FlowNormaliser` runs it unchanged.
- **Acceptance criteria**
  - [ ] `apps/worker/tests/flow_runs/test_equivalence.py` stays green and **unchanged**; `test_silver_equivalence.py` runs its three checks (per item, end to end with `signal_stats()`, the native Defender XDR records) over the moved notebooks and passes
  - [ ] A test proves every code cell equals its source in `flows/` byte for byte
  - [ ] A shadow run of each moved notebook against its PROD flow reports 100 % `same` (scratch database, the flows' own fixtures)

#### NB-031 New Silver notebooks: detection, sandbox, ticketing

- **Owns:** `capabilities/detection/silver-{defender-endpoint,threat-intel}.ipynb`, `capabilities/sandbox/silver-anyrun.ipynb`, `capabilities/ticketing/silver-{servicenow-cmdb,tenable}.ipynb`, their tests and scenarios; tests in `apps/worker/tests/silver_detection/` (new).
- **Tasks**
  - [ ] Each emits the Silver datasets of NB-001 from its sealed items: what today's record mapping and its consumers' parsers keep (`detection/normalize.py`, `inventory/models.py`).
- **Acceptance criteria**
  - [ ] On the demo world (mock world in process, fixed clock): the Silver records equal the projection of today's mapped `fetch_events` and `fetch_inventory` output and of what each consumer's parser accepts and rejects, malformed items included (tests per source)

#### NB-032 New Silver notebooks: identity, firewall policy

- **Owns:** `capabilities/identity/silver-{active-directory,entra-id,citrix}.ipynb`, `capabilities/firewall_policy/silver-{fortigate,fortinac}.ipynb`, their tests and scenarios; tests in `apps/worker/tests/silver_identity/` (new).
- **Tasks**
  - [ ] As NB-031, against `ueba/collect.py`, `enrichment/sections.py` (`_shares`) and `vibesoar_api.firewall.gateway.parse_policy`.
- **Acceptance criteria**
  - [ ] As NB-031, per source; `parse_policy`'s rejects are rejected by the Silver notebook with the same count

#### NB-033 Decide notebooks

- **Owns:** `capabilities/*/decide-*.ipynb` (the 9 of section 1.3), their tests and scenarios; `apps/worker/tests/decision_flows/test_moved_notebooks.py` (new module).
- **Tasks**
  - [ ] Copy each decision flow, code cells byte for byte, registered as the next version of its flow (ND13). Points, catalogs, fallbacks and outcome rules unchanged (NB7).
- **Acceptance criteria**
  - [ ] For every input of the existing decision tests (`apps/worker/tests/decision_flows`, `identity_decisions`, `firewall_decisions`, `vulnerability_priority`, `ueba/test_flow_in_prod.py`, `detection/test_simple.py`), the moved notebook gives the same decision, verdict, score and factors (one parametrised test)
  - [ ] A decision shadow of each against its PROD flow reports 100 % same

#### NB-034 The Gold runtime and scheduled ticks

- **Owns:** `apps/worker/src/vibesoar_worker/capability_data/` (new: runs Gold notebooks in a long-lived kernel per capability through the host, writes `gold_records`, the equivalence shadow, `README.md`); `apps/worker/src/vibesoar_worker/kernels/schedule.py` (new file).
- **Tasks**
  - [ ] **Gold kernels** (ND11), ticked after a Silver change of an input, debounced per capability (`VIBESOAR_GOLD_DEBOUNCE_MS`, 200); the same restart rules as NB-014.
  - [ ] **Scheduled ticks** from `metadata.knots.schedule` (bounds: 5 s to 24 h) for sources that feed Silver datasets and have no caller today.
  - [ ] **Equivalence shadow:** a hook each Gold issue of J4 registers for its consumer. While a capability is `legacy`, the consumer's output is computed both ways on PROD data and compared (counts and field names); the result is a `gold_equivalence_runs` row (the evidence of the switch).
- **Acceptance criteria**
  - [ ] A Gold record that fails its contract is rejected and counted, never stored (test); a Gold kernel failure leaves the capability on its last Gold state and degrades only its datasets' freshness (NFR-12)
  - [ ] With a test capability: the Gold tick adds at most 250 ms p95 after the Silver commit (`benchmark` marker); stop and ask if the detection path cannot hold it

#### NB-070 UI: the capability pages (slot 5; after RD-003, RD-004, NB-004 accepted and NB-017)

- **Owns:**
  - `apps/web/src/admin/`, `apps/web/src/layers/`, `apps/web/src/flows/`, `apps/web/src/connectors/` (the redesign no longer touches them);
  - `apps/web/src/home/menu.ts` and `menu.test.ts` (only the Platform entries), `apps/web/src/shell/` (only the Platform sub-heading rule), `apps/web/src/i18n/catalog/en.ts` (only removing the unused nav keys); each after RD-003 is merged.
- **Tasks**
  - [ ] **Platform › Capabilities:** the list, and one page per capability as section 8 of ADR 0021 and NB-004's mockup, built with `src/ui/` (`Window`, `PageHeader`, `Layer`, `Classification`, `DataTable`) and the tokens; strings in each feature's `messages.ts`.
  - [ ] **The notebook page:** versions, diff (the structural request diff and the code diff), tests, scenarios, shadow, the gate with confirmations, owner approval, degrade, rollback, source stop and resume, evidence for auditors; Act pages with the kind's contract.
  - [ ] **Redirects:** `/admin/sources` to `/admin/capabilities`; `/admin/flows`, `/admin/flows/$flowId` (and its versions and diff) and `/admin/connectors`, `/admin/connectors/$connectorId` (and its versions, evidence and actions) to the capability or notebook page, through NB-017's mapping; ids checked with their patterns before they become links (GP-013).
  - [ ] **Platform › Pipeline** (`/admin/layers`) keeps backend, seals, retention and evidence; every source links to its capability page.
  - [ ] **The sidebar's Platform group:** Capabilities, Pipeline, Topology, Access configuration, Automation rules, Tag catalog.
  - [ ] **Keep the names the e2e specs and operators use** (`grep -rn` in `e2e/` for the Flows and Connectors pages): every heading, button, link and tab name they click exists on the notebook page. Report any that cannot under "e2e change needed".
- **Acceptance criteria**
  - [ ] Vitest for every page, a11y tests, every response validated with the generated zod schemas; the auditor sees no mutating control; the SOC lead sees degrade and stop only
  - [ ] RD-003's property test still passes (no page added or removed for any role, except the three pages merged into Capabilities)
  - [ ] An XSS test: a notebook cell, a field name and a request path with markup render as inert text
  - [ ] On slot 5: every old URL redirects to the right page; `make demo-showcase` and `e2e/operators/connectors.op.ts` pass, or the report names the steps NB-071 restores
  - [ ] Renders at 1440 and 390, light and dark, against the mockup, in `var/screens/NB-070/`

#### NB-073 The editor image and service (ADR 0022 E1, E2, E4; after NB-014)

- **Owns:** `infra/editor/` (new: Dockerfile, settings, kernel spec, `.vsix` list with versions and SHA-256), the `editor` service in `infra/docker-compose.yml`, its SSO guard in `infra/docker/nginx.conf` (the `/editor/` location only), `scripts/homelab/` (the editor in the homelab kit).
- **Tasks:** code-server pinned, with the Jupyter, Python and Claude Code `.vsix` bundled; gallery, updates and telemetry off; one kernel spec, `KNOTS sandbox (fixtures)`, which starts `knots.sandbox` against the draft's fixtures; a container with no route to the API's database, the broker or the mock world's TEST tenant; behind the KNOTS session (platform admins only), idle stop after 15 minutes; `frame-src 'self'` for the edit page only.
- **Acceptance criteria:**
  - [ ] the image builds offline from pinned inputs and is in the SBOM
  - [ ] a test proves that the editor container cannot reach the database, the broker or the TEST tenant, and that the kernel has no network
  - [ ] a non-admin gets 403 on `/editor/`

#### NB-074 Draft workspaces in the API (ADR 0022 E3; after NB-015)

- **Owns:** `apps/api/src/vibesoar_api/notebook_drafts/` (new), plus a `[CONTRACT]` commit: `NotebookDraft`, `AiAssistantStatus`, `NotebookVersion.assistedBy`, and the routes open, get, submit and discard.
- **Tasks:** a draft is a git worktree of `capabilities/<capability>/` on `draft/<user>/<capability>-<date>`; open and reopen; submit turns its head commit into a TEST version through `NotebookDeploy` with a justification; discard; one audit record and one activity entry for open, submit and discard; auditors list drafts read only.
- **Acceptance criteria:**
  - [ ] the gate of section 5 runs unchanged on a submitted draft (test); a draft never deploys or promotes by itself
  - [ ] only someone who may author the notebook opens a draft; four-eyes is unchanged when the author accepted Claude edits

#### NB-075 Claude in the editor (ADR 0022 E5, E6; after NB-073)

- **Owns:** `infra/editor/claude/` (managed settings), the `ai-assistant` switch in `apps/api/src/vibesoar_api/notebook_drafts/` (after NB-074), `licenses-allowlist.toml` (the Claude Code exception).
- **Tasks:** the per-person editor home volume and its wipe for leavers; managed settings with `forceLoginMethod: claudeai`, `forceLoginOrgUUID` when configured, no web fetch or search, shell confined to the draft; the egress entry for Anthropic's endpoints only; `assistedBy` read from the `Assisted-by: Claude` trailer; audit records for session start and end with counts only.
- **Acceptance criteria:**
  - [ ] with the switch off, the extension is disabled and the window says why
  - [ ] no token or prompt text in KNOTS' database, logs or audit (tests)
  - [ ] a reviewer sees "Claude assisted" on such a version

#### NB-076 The edit page (ADR 0022 E2; after NB-070 and NB-074)

- **Owns:** the edit page under `apps/web/src/capabilities/` (NB-070's folder), its catalog entries.
- **Tasks:** `Edit in the editor` on the notebook page; the edit page with the editor window (□ over the page), `Open in its own tab ↗`, the draft line, `Submit to TEST…` and `Discard draft…`; the "Claude assisted" chip on versions; as in mockup screen 8.
- **Acceptance criteria:**
  - [ ] Vitest for the page states (no draft, draft, submitted, switch off); light and dark, 1440 and 390 screenshots

### Wave J4 (after J3): Gold per capability and Act, ADR 0021 section 9 steps 3b and 4

At most 4 at a time. Each Gold issue adds the capability's `gold.ipynb` and switches its consumers behind `capability_switches`.

#### NB-040 Detection Gold (slot 6; the wave proof)

- **Owns:** `capabilities/detection/gold.ipynb`, its test and scenarios; `apps/worker/src/vibesoar_worker/detection/service.py` and `detection/simple.py` (only the Gold read behind the switch); `apps/worker/tests/detection/test_gold_equivalence.py` (new module).
- **Acceptance criteria**
  - [ ] With the switch `legacy` and `gold`, on the simulator story and the seeded world: identical incidents, outbox events, entities, routing and Bronze lineage (as `test_bronze_tap_equivalence.py`)
  - [ ] Detection latency of the simulator story stays within one poll with `gold` (on slot 6)
  - [ ] On slot 6, every capability `gold` and `notebooks`: `make demo-reset`, e2e, `demo-play` 0 failed, `demo-showcase`, the operators pass

#### NB-041 Identity and UEBA Gold

- **Owns:** `capabilities/identity/gold.ipynb`, `capabilities/ueba/gold.ipynb`, their tests and scenarios; `apps/worker/src/vibesoar_worker/ueba/collect.py` and `apps/worker/src/vibesoar_worker/enrichment/sections.py` (only `_shares`), behind the switches; `apps/worker/tests/ueba/test_gold_equivalence.py` and `apps/worker/tests/enrichment/test_gold_equivalence.py` (new modules).
- **Acceptance criteria**
  - [ ] Identical `Observations`, factors and scores for every demo user, and an identical `access` section, with `legacy` and `gold`; the degraded cases (a source down, an invalid answer) degrade the same factor
  - [ ] **Stop and ask** if the scheduled Entra ID reads and the per-user `sign_ins` query differ on the demo world; never adjust an expected value

#### NB-042 Firewall policy Gold

- **Owns:** `capabilities/firewall_policy/gold.ipynb`, its test and scenarios; `apps/api/src/vibesoar_api/firewall/gateway.py` (only `inventory()` behind the switch); `apps/api/tests/firewall/test_gold_equivalence.py` (new module).
- **Acceptance criteria**
  - [ ] An identical `Inventory` (policies, zones, rejected count) with `legacy` and `gold`; every existing test of `apps/api/tests/firewall` and `apps/worker/tests/firewall_decisions` passes unchanged with both
  - [ ] Rule `#88`'s provenance to `FW-REQ-31402` is identical in Gold

#### NB-043 Ticketing and Sandbox Gold

- **Owns:** `capabilities/ticketing/gold.ipynb`, `capabilities/sandbox/gold.ipynb`, their tests and scenarios; `apps/worker/src/vibesoar_worker/inventory/service.py` (only the read behind the switch); `apps/worker/tests/inventory_sync/test_gold_equivalence.py` (new module).
- **Acceptance criteria**
  - [ ] Identical services, instances and entity graph rows with `legacy` and `gold`; an outage or an empty answer changes nothing, as today (NFR-12)
  - [ ] `sample_verdicts` and `vulnerabilities` equal the projection of today's mapped reads (no consumer switches yet)

#### NB-050 Act notebooks (starts as a Gold issue finishes)

- **Owns:**
  - `capabilities/*/act-*.ipynb` (the 23 of section 1.3), their tests, fixtures and scenarios;
  - `apps/worker/src/vibesoar_worker/connectors/scripts.py` (only: Act notebooks in the action mode) and `connectors/shadow.py` (only the plan shadow for Act notebooks, ND9);
  - `packages/connectors-mock/tests/remote/test_act_equivalence.py` (new).
- **Acceptance criteria**
  - [ ] Every `execute` case of the golden log, dry and real, is byte for byte equal through the Act notebooks, with equal `ExecutionResult`s and the `Idempotency-Key` header
  - [ ] Every existing test of `apps/worker/tests/actions` and `playbooks` passes unchanged with `notebooks-baseline`; a dry run, a `testing` item and a canary never write (tests)
  - [ ] The plan shadow of an unchanged Act notebook reports 100 % same and sends nothing (counted at the mock world)

#### NB-051 The demo changes as notebooks

- **Owns:** `scripts/demo_capabilities/` (new: version 2 of `detection/bronze-defender-xdr.ipynb`, the native Graph read, and of `detection/act-defender-endpoint-endpoint-isolate.ipynb`, look up then isolate; their tests, fixtures and scenarios; `README.md`).
- **Acceptance criteria**
  - [ ] Version 2 of the intake notebook sends exactly the requests of `scripts/demo_connectors/defender-xdr/` (a recorded comparison), and its read shadow against native PROD reports only `same`
  - [ ] Version 2 of the Act notebook passes `isolate-by-name` and `reimaged-name-refused`, refuses a non-unique name with `device_not_unique`, and sends the same requests as `actions/endpoint_isolate.py` on its fixtures

### Wave J5 (after J4): the cut-over, ADR 0021 section 9 step 5

#### NB-060 The demo reset commits `capabilities/` (slot 7)

- **Owns:**
  - `scripts/demo_capabilities.py` (new: commits `capabilities/` as `admin1`, the baseline activation, every notebook in PROD, the capability switches to `gold` by `admin1` and `admin2`, and `--changes` for NB-051's versions);
  - `scripts/demo_reset.sh` (one step `capabilities` replacing `flows` and `connectors`; both stay accepted names that run `capabilities`, for `FROM=` and `ONLY=`);
  - `Makefile` (targets `demo-capabilities` and `notebook-test NAME=`; `demo-flows` and `demo-connectors` become aliases);
  - `infra/docker/backend.Dockerfile` (copy `capabilities/`), `infra/docker-compose.yml` (only the defaults: `VIBESOAR_CONNECTOR_SOURCE=notebooks`, the notebook baseline on start), `infra/notebooks/` (the template becomes a capability folder), `scripts/homelab/reset.sh` (only the step name in the Landlock message);
  - the defaults: `VIBESOAR_CONNECTOR_SOURCE` default `notebooks` in both loaders.
- **Acceptance criteria**
  - [ ] On slot 7: `make demo-reset`, the e2e suite, `make demo-play` with 0 failed, `make demo-showcase` and the operators pass; the work item ids and the sources dashboard equal a reset before this issue
  - [ ] `make check` passes with the new defaults; the CI jobs run both `notebooks` and `content`

#### NB-061 Remove `connectors/` and `flows/` (moved to NB-090)

**Deferred (user decision, 2026-11-11).** The folders cannot go with path constants only:
- `notebooks` itself builds its base connectors (ND7: health, describe, actions without an Act notebook in PROD) from `content`'s definitions, which only `connectors/` activates on a fresh database;
- `content` is the break-glass rollback;
- the legacy flow life cycle and the move proofs (`test_equivalence.py`, `test_silver_equivalence.py`, `test_moved_notebooks.py`) read `flows/`;
- about 42 tests outside the Owns below read the folders.

The removal is now part of NB-090, together with the base-connector rework and the `content` source. Until then J5 closes on NB-060 alone. The text below is kept as the starting point.

- **Owns:**
  - deletion of `connectors/`, `flows/`, `scripts/demo_flows.py`, `scripts/demo_connectors.py`, `scripts/demo_connectors/`, `scripts/connector_baseline.py`;
  - only the path constants in the tests that name those folders: `apps/worker/tests/ueba/test_flow_in_prod.py`, `canary_runs/test_definitions.py`, `canary_runs/test_connector_canaries.py`, `vulnerability_priority/test_units.py`, `vulnerability_priority/test_prioritise.py`, `decision_flows/conftest.py`, `decision_flows/test_life_cycle.py`, `firewall_decisions/conftest.py`, `flow_scenarios/test_scenario_runs.py`, `detection/support.py`, `identity_decisions/test_decision_spec.py`, `flow_runs/conftest.py`; `apps/api/tests/automations/conftest.py`, `firewall/deciding.py`, `connector_content/test_lakehouse_flags.py`, `flows/test_content_tests.py`, `lakehouse_hunts/conftest.py`; and `packages/connectors-mock/tests/remote/test_content_equivalence.py` (only its definitions root);
  - `apps/worker/src/vibesoar_worker/connectors/loader.py` and `apps/api/src/vibesoar_api/connector_runtime/loader.py` (only the baseline directory), `packages/connectors-mock/src/vibesoar_connectors_mock/remote/client.py` (`connect_suite` from `capabilities/`);
  - `Makefile` (`check` without `flows-test` and `connectors-test`), `.gitlab-ci.yml` (the old jobs);
  - `infra/notebooks/template/` (the old templates).
- **Acceptance criteria**
  - [ ] Every changed test differs only in a path constant (a reviewed diff in the report); no assertion is changed or removed. A test that cannot be kept is listed under "Contract change needed", never deleted
  - [ ] The golden logs still equal; `make check` passes; on slot 7 a reset, the e2e suite, `demo-play` and `demo-showcase` pass
  - [ ] `grep -rn` finds no `flows/` or `connectors/` content path outside the ADRs, the backlogs and the history

### Wave J6 (after J5, RD-030 and RD-031)

#### NB-071 End to end (slot 8; after RD-030 is merged)

- **Owns** (RD-030 has finished with them):
  - `e2e/tests/06-admin.spec.ts`, `07-menu-inventory.spec.ts`, `08-connectors.spec.ts`, `08-layers.spec.ts`, `10-roles.spec.ts` (the Platform parts);
  - `e2e/operators/connectors.op.ts`, `showcase.op.ts`, `showcase.ts`, `stage.op.ts`, `files.ts` (only report paths);
  - `e2e/tests/14-capabilities.spec.ts` (new).
- **Tasks**
  - [ ] Every "e2e change needed" of NB-070.
  - [ ] **`14-capabilities`:** the user's question answered: Platform › Capabilities › Detection shows the contract, the three columns, Defender XDR's card and its `bronze-defender-xdr` notebook with its declared `alerts_v2` request; `admin1` deploys v2 with a justification, the read shadow shows `same`, `admin2` promotes, the canary passes; `sbrunner` approves the Act v2 as owner team, `admin2` promotes; `admin1` cannot promote its own version; `pfrei` stops `defender-endpoint` and cannot resume it; `auditor1` reads the evidence; every old URL redirects.
- **Acceptance criteria**
  - [ ] The full e2e suite, `make demo-play` with 0 failed and `make demo-showcase` pass on slot 8 after a live reset
  - [ ] `vs-audit verify` and `vs-layers verify` are OK; every `notebook.*` and `capability.*` event is in the audit trail

#### NB-072 Docs (after RD-031 is merged)

- **Owns:**
  - `docs/runbook.md` (a new section 17 "Capabilities and notebooks": the kernel host and its limits, the lease, a stuck or killed kernel, the source stop, the capability switch and its rollback, `vs-notebooks` break-glass, `content` as rollback, the measurements; pointers in sections 12 and 15);
  - `docs/demo-script.md`, `docs/customer-demos.md` (the steps that named Admin › Flows, Connectors or Sources);
  - the lines that name `flows/` or `connectors/` paths in these READMEs: `apps/api/src/vibesoar_api/{auth,automations,connector_content,connector_runtime,firewall,flows,identity,lakehouse_hunts,portal}/README.md`, `apps/web/README.md`, `apps/web/src/admin/README.md`, `apps/web/src/home/README.md`, `apps/worker/src/vibesoar_worker/{connectors,detection,enrichment,flows,identity,phishing,signals,ueba,vulnerability_priority}/README.md`, `infra/notebooks/README.md`, `packages/connectors-mock/README.md`, `packages/db/README.md`, `packages/demo-stories/README.md`, `packages/knots-sdk/README.md`, `packages/knots-sdk/src/knots/connector/README.md`, `scripts/orchestration/README.md`; `capabilities/README.md` (final).
- **Acceptance criteria**
  - [ ] `grep -rn "flows/\|connectors/" --include=*.md` finds content paths only in the ADRs, the backlogs and their summaries
  - [ ] The demo script has one step "what data Detection needs, and where Defender is fetched"; `make lint` passes

### Wave J7

#### NB-080 Security review and threat model (slot 9)

- **Owns:** `docs/threat-model.md` (a new section 17 "Capabilities as data products and notebooks", rows NB-T1 to NB-Tn); `NOTEBOOKS_SUMMARY.md`.
- **Tasks**
  - [ ] **The review** of the new surface, with no open High or Medium:
    - long-lived kernels: confinement over time, state across ticks, restarts, the lease, the call table and its `NOTIFY`;
    - the broker's seal: ordering, failure, metadata-only seals, the budget;
    - declared requests: the literal-name check, conflicts, the structural diff;
    - the cursor, the drop controls, shadows, unaccounted and stale sources;
    - Silver and Gold stores: RLS, classification, the HR fields of `user_activity`;
    - sealed query answers holding CID or HR data, and the raw view (LAYERS L7);
    - the capability switch, its evidence and rollback;
    - the API's kernel calls, the capability page's sections and redirects.
  - [ ] **The threat model rows**, each with its mitigation and the test that proves it.
- **Acceptance criteria**
  - [ ] Every row NB-T1 to NB-Tn names a test for each mitigation; the review's findings are fixed with a test or listed as accepted Lows
  - [ ] On slot 9: a kernel cannot reach the mock world, the database or the secrets volume (a probe notebook in TEST); a promotion by the author is refused; a stopped source makes no request (counted at the mock world)

### Later (outlined only)

- **NB-090** Remove the legacy consumer paths and the `content` source after one release on `gold` and `notebooks`. Since 2026-11-11 it also takes NB-061: build the base connectors from `capabilities/` (ND7), then remove `connectors/` and `flows/` with their readers (NB-061's findings: `var/orchestration/handoffs/nb061-findings.md`).
- **NB-091** Fan-out patterns in Bronze (follow-up requests per item), with a read shadow per follow-up request.
- **NB-092** Gold for the remaining datasets' consumers (`indicators`, `sample_verdicts`, `vulnerabilities`).
- **NB-093** Owner teams per capability (`capability.yaml` owner), replacing the single owner group of K5.

## 4. After the issues

1. **E2E on an isolated stack:** full reset, the e2e suite, `demo-play` with 0 failed, `demo-showcase`.
2. **knots-test:** push and deploy with the homelab kit (a migration: check that `homelab-up` ran it, `docs/homelab.md`), then run the demo step once.
3. **knots-prod:** propose the tag; deploy only after the user says so.
4. Write `NOTEBOOKS_SUMMARY.md` (NB-080).

## 5. The gate per kind

The gate is `vibesoar_policy.notebooks.notebook_promotion_allowed` (NB-002). Every kind keeps every check it had as a flow or a connector. Checks marked "new" are additions.

| Kind | Tests | Requests checks (schema, kinds, guardrails, replay, purity) | TEST | Scenarios | Shadow | Owner approval (K5) | Dependencies | Canary |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `bronze_intake` | 100 % | yes | TEST tenant | connector | read shadow, ≥ 3 reviewed ticks | if an effect changes, or named statements | — | `bronze_sealed` |
| `bronze_requests` | 100 % | yes | TEST tenant | connector | request shadow, ≥ 3 reviewed calls (new) | as above | — | `request_answered` (new) |
| `silver` | 100 % | — | synthetic batch | flow | record shadow, ≥ 3 batches (L8) | — | — | flow canaries |
| `gold` | 100 % | — | synthetic Silver | flow | record shadow, ≥ 3 runs (new) | — | the switch's equivalence (new) | Gold record (new) |
| `decide` | 100 % | — | synthetic inputs | flow | decision shadow | — | — | decision canary |
| `act` | 100 % | yes, plus target confinement and idempotency | TEST tenant | connector | plan shadow (ND9) | always | `action_in_use`, `automation_risk_raised` | dry-run canary |
| `enrich` | 100 % | — | synthetic work item | flow | record shadow | — | — | flow canaries |

Every kind also has `four_eyes`, `justification`, bounded rollback, degrade, and the source stop (Bronze, requests, Act) or the capability switch (Gold) as its emergency stop.

## 6. Waves

| Wave | Issues | Why |
| --- | --- | --- |
| J0 | NB-003, NB-004, then NB-001, then NB-002 | Measurements and the mockup first, in parallel; contracts and the migration one at a time. Two stop-and-ask points (NB-003, NB-004) |
| J1a | NB-010, NB-011, NB-012, NB-013 | SDK, declarations, sealing, stores and calls; nothing calls them yet |
| J1b | NB-014, NB-015, NB-016, NB-017 | The kernel host, the life cycle in the API and the worker, the capability page API |
| J2 | NB-020, NB-021, NB-022, NB-023, then NB-024 | Bronze on notebooks with its byte-exact proof, behind `notebooks`; the wave proof on slot 4 |
| J3 | NB-030, NB-031, NB-032, NB-033, NB-034, NB-070 | Silver, Decide, the Gold runtime and the pages; at most 4 at a time |
| J4 | NB-040, NB-041, NB-042, NB-043, NB-050, NB-051 | Gold per capability behind its switch, Act notebooks, the demo changes; at most 4 at a time |
| J5 | NB-060 | The new reset and defaults (the removal moved to NB-090) |
| J6 | NB-071, NB-072 | e2e and docs, after RD-030 and RD-031 |
| J7 | NB-080 | Security review, threat model, summary |

34 issues, plus 4 outlined for later. No two issues of one wave own the same path. Sequenced exceptions, each starting only after the earlier one is merged:

- NB-014 edits `knots/sandbox.py`, which NB-010 leaves out of its Owns;
- NB-023 and NB-034 add new files to NB-014's `kernels/`;
- NB-013 adds `datasets/` and `calls.py` next to NB-012's files in `vibesoar_layers`;
- NB-021 and NB-050 both touch `apps/worker/src/vibesoar_worker/connectors/`, NB-023 and NB-050 both touch `connectors/shadow.py`, each its own part;
- NB-016 and NB-061 both edit `check` in the `Makefile` and `.gitlab-ci.yml`; NB-020 adds one CI job in between;
- NB-070 edits `src/home/menu.ts`, `src/shell/` and `en.ts` after RD-003;
- NB-071 edits e2e files after RD-003 and RD-030; NB-072 edits docs after RD-031.

The `capabilities/` folder is shared by globs that never overlap: `capability.yaml` and `bronze-*` (NB-020), `silver-*` (NB-030 to NB-032, by source), `decide-*` (NB-033), `gold.ipynb` (NB-040 to NB-043, by capability), `act-*` (NB-050), each with its own tests, scenarios and fixtures.

## 7. Risks

- **The long-lived kernel sandbox** (NB-014). Today a kernel lives for one run of at most 90 s. A kernel that lives 24 h with an open channel is a new shape: state across ticks, a channel that must keep its budgets per tick, memory growth in third-party code (ipykernel, zmq), and the descriptor leak of `bf-flow-fd-leak` coming back in a new form. The seccomp and Landlock rules are unchanged, but nobody has run them for hours. NB-003 measures it first and NB-080 reviews it again.
- **The lease and the call table** (ND6). They are new distributed code on the hot path of every query. A slow `NOTIFY`, a lost lease or a call answered late must degrade one section, never block the intake. This is the issue most likely to need a second attempt.
- **Per-capability Gold equivalence** (J4). The consumers do not read the same way: UEBA asks Entra ID per user today, the firewall gateway reads the whole inventory on demand, detection polls with a lookback. Gold read from scheduled intake can differ in freshness and in content where the mock world's event feed and its query answers are not the same data. NB-041 has a stop-and-ask point for the clearest case. The switch per capability with `legacy` as rollback keeps the risk bounded.
- **Detection on the 5 s path.** Signals → Gold → correlation adds a kernel tick to the hottest path. NB-034 has a budget of 250 ms p95; if Detection cannot hold it, the user must decide.
- **Sizes.** 86 notebooks, each with a test at 100 %, scenarios and fixtures; up to 35 long-lived kernels; Bronze grows with every inventory and query answer now sealed (the 2 GiB per source and day budget stays; metadata-only beyond it). The review load grows: a Bronze notebook is a code review, not only a structural diff.
- **Moved history** (ND13). Continuing a flow's history under a new path touches the "one flow per source" rule, the shadow and the canaries at once. A mistake shows as a held batch (`AmbiguousFlows`), which is safe but stops a source.
- **Parallel runs.** The redesign and this run share 4 agents, the contracts regeneration, the `Makefile` and the e2e suite. The order in section 0 keeps them apart; a slip makes merges conflict, not behaviour change.

## 8. Changes needed elsewhere (not owned here)

- **`REDESIGN_BACKLOG.md`:** RD-003's Platform sub-headings (Bronze: Sources, Connectors; Silver: Flows; Gold: Capabilities) are replaced by NB-070's list; section 2's tables for `pfrei`, `auditor1` and `admin1` change accordingly. RD-030 should leave the Platform parts of `06-admin`, `07-menu-inventory`, `08-connectors`, `08-layers` and `10-roles` and the operators named in NB-071 as they are, and list what it would change there under "e2e change needed" for NB-071. RD-025 still owns `src/config/` only.
- **`docs/adr/0021-*`:** the amendments the run's final report lists (the user amends the ADR).
- **`docs/threat-model.md`:** section 17 is reserved for NB-080 (14 is CF-040's, 15 is CN-040's, 16 is LY-040's).
- **`docs/runbook.md`:** section 17 is reserved for NB-072.
- **`CONNECTORS_BACKLOG.md` and `LAYERS_BACKLOG.md`:** historical. LAYERS L5 ("a held batch writes nothing", "never the transport rejects") holds for the legacy path only; on notebooks, ND3 applies.

## 9. Run notes

- **ADR 0022 (2026-11-06):** the user accepted the notebook editor (mockup screen 8), the Claude Code licence exception, and personal Claude sign-in; NB-073 to NB-076 added to wave J3.
- **NB-004 (2026-11-06):** the user accepted the capability pages of mockup v4; NB-001 starts.
- **NB-003 (2026-11-05):** no threshold crossed (35 kernels 1,454 MiB PSS, empty tick p95 0.11 ms, 500-item tick p95 4.3 ms, cold start p95 0.90 s, idle CPU 0.77 %, no growth in 1 h); report in `docs/notebooks/kernel-measurements.md`. For NB-014: today's `RLIMIT_CPU` (run timeout + 5 = 95 CPU s) would kill a long-lived kernel with SIGXCPU after about 17 h, so long-lived kernels need their own CPU budget with per-tick timeouts enforced by the host; start kernels in parallel or lazily (35 in a row take about 30 s); each kernel holds 60 of its 256 descriptors. For NB-021: spread the intake polls over the interval (aligned ticks p95 about 21 ms, spread 4 ms).
