# Capabilities

Capabilities as data products: one folder per capability, `capabilities/<capability>/`, with its home sources and the notebooks that fetch, refine and use their data ([ADR 0021](../docs/adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md), `docs/history/notebooks/NOTEBOOKS_BACKLOG.md`). Every notebook of this folder goes through the notebook life cycle (`apps/api/src/vibesoar_api/notebooks/README.md`), and the web app shows each capability on its own page (Platform › Capabilities, `apps/web/src/capabilities/README.md`).

| Kind | Files (in its kind's folder, FT-012) | What it does | Runs in |
| --- | --- | --- | --- |
| Bronze intake | `bronze/bronze-<source>.ipynb` | what the product delivers on its own: one declared read per tick, every item sealed by the broker before the notebook sees it | `intake:<source>`, one long-lived kernel per source |
| Bronze requests | `bronze/bronze-<source>-requests.ipynb` | the queries KNOTS asks of the product (context sections, firewall reads, JIT lookups) | `requests:<source>`, started at the first call, stopped after 15 idle minutes |
| Silver | `silver/silver-<source>.ipynb` | records of the Silver schemas (`vibesoar_contracts.silver`): signals, events, inventory and the per-source datasets | the flow runtime (moved flows) or the Silver runtime (`silver_records`) |
| Gold | `gold/gold.ipynb` | the capability's Gold datasets, checked strictly against its data contract (`vibesoar_contracts.capability_data`) | `gold:<capability>`, one long-lived kernel per capability |
| Decide | `decide/decide-<point>.ipynb` | one decision of a KNOTS Simple capability | the decision runner, as the decision flows before |
| Enrich | `enrich/enrich-<name>.ipynb` | adds context to a work item (the CMDB service context) | the enrichment, as the enrich flow before |
| Act | `act/act-<source>-<action>.ipynb` | the implementation of one action of a product | the broker (one declared request), or a fresh sandboxed process per action run (script form) |

**What runs since NB-060** (the defaults of `infra/docker-compose.yml`):

- `VIBESOAR_CONNECTOR_SOURCE=notebooks`: the products are read through the PROD versions of the Bronze notebooks in their kernels (`VIBESOAR_KERNELS_ENABLED=true`), and actions execute through the PROD versions of the Act notebooks. `health` and `describe` stay declared requests that the broker sends directly (ND7), from the connector definitions that KNOTS activates from the shipped `connectors/` folder at the first start; that folder is therefore still the base of `notebooks`, and of the rollback below, until NB-090.
- **The capability switches:** Detection, Identity, UEBA, Firewall policy and Ticketing are on `gold` (their consumers read Gold); Sandbox stays `legacy` (it has no Gold consumer until NB-092, so its Gold stays in TEST). `legacy` is the rollback of every switch.
- **The rollback for one release** is `VIBESOAR_CONNECTOR_SOURCE=content`: the connector definitions read the products as before the cut-over, and no kernel reads them (runbook section 18).
- The demo reset commits this folder, byte for byte, to the demo content repository (`scripts/demo_capabilities.py`, the reset's step `capabilities`); the stack reads it from its own content repository volume (`content-repo`). The old `flows/` folder holds only the legacy flow tests and the proofs that each moved notebook equals its flow (until NB-090).

## A folder

The folder rules of `vibesoar_connector_sdk.content.capability` (ND14, NB-011); anything else, a symbolic link, a `__pycache__` or a cache folder is refused (`folder_rules`):

```
capabilities/<capability>/
  capability.yaml                            # schemaVersion, capability, datasets, sources.<id>
  bronze/bronze-<source>.ipynb               # intake: one tick per read (events or inventory)
  bronze/bronze-<source>-requests.ipynb      # requests: one query per tick
  silver/silver-<source>.ipynb               # Silver: Bronze items to Silver records
  gold/gold.ipynb                            # Gold: Silver to the capability's Gold datasets
  decide/decide-<point>.ipynb                # Decide: one decision point
  enrich/enrich-<name>.ipynb                 # Enrich (ticketing only)
  act/act-<source>-<action>.ipynb            # Act: one action of a source
  tests/test_<stem with _>.py                # the notebook's test, 100 % line coverage
  fixtures/<source>/<request>.json           # synthetic product pages
  scenarios/<stem>/<id>.yaml                 # the notebook's scenarios
```

### Tier folders (FT-012)

Each notebook lives in its kind's folder (`bronze/`, `silver/`, `gold/`, `decide/`, `act/`, `enrich/`; `vibesoar_contracts.notebooks.KIND_FOLDERS`), so the editor opens a capability as a few folders instead of one long list. `capability.yaml`, `tests/`, `fixtures/` and `scenarios/` stay at the folder's root.

- **Ids and file names do not change.** `detection/bronze-defender-endpoint` is the file `bronze/bronze-defender-endpoint.ipynb`. Flows, canaries, promotions, approvals, every hash and the history are keyed by the id and the file's bytes, never by its folder: the move registered no new version.
- **One resolver.** Every place that maps an id to a path or a path to an id goes through `vibesoar_connector_sdk.content.layout` (`file_of`, `path_of`, `locate`, `notebook_files`, `file_at`, `candidates`, `tier_moves`, `notebooks_on_disk`).
- **Refused:** a notebook at the flat path of before the move (`flat_layout`) or in another kind's folder (`wrong_tier_folder`), both answered as `folder_rules` at the file. The sync reads the flat layout only until the content has been moved (until the first commit that holds a notebook in its folder), so an installation keeps syncing until its move; from then on every commit is read strictly.
- **History.** A version committed before the move holds its notebook at the flat path of its commit; PROD, rollback, shadows, canaries, the reading pages and `vs-notebooks check` read it there (`history=True`). Its `NotebookVersion.path` names the notebook's file today.
- **The move of an existing installation** is `vs-notebooks move-tiers` (`apps/api/src/vibesoar_api/notebooks/tiers.py`, runbook section on FT-012): one commit of renames by the KNOTS release identity, one `notebook.layout_moved` audit record, refused while the sync has not read the branch's head, nothing on a second run. The demo setup and the homelab restore run it after they bring an older repository back. An editor draft opened before the move still submits: its files follow git's exact renames onto the moved paths.

### A notebook's test runs in a flat copy

Every test finds its notebook as `Path(__file__).resolve().parents[1] / "<stem>.ipynb"`: the notebook next to `tests/`. The repository keeps the notebook in its kind's folder, so the tests' bytes did not change in the move (no new versions) and **every runner builds the flat copy** the tests are written for (`vibesoar_connector_sdk.content.layout.flat_test_copy`): the worker's sandbox (`vibesoar_worker.notebooks.unit`, and the Act script runner of `vibesoar_worker.connectors.scripts`), `make notebooks-test` and `make notebook-test` (through the worker), and the editor's `make nb-test` (`infra/editor/claude/knots_claude/nbtest.py`). A test run directly inside the repository's folder (`pytest capabilities/<capability>/tests/...`) is not a supported path; `packages/connector-sdk/tests/content/declared_requests/test_layout.py` checks that every shipped test is written for the flat copy and every runner builds it.

`orchestration/` has a manifest without sources and no notebook; its `automations/<rule>/scenarios/` hold the automation rules' scenarios.

`capability.yaml` holds per source (ND1) today's `connector.yaml` without `requests`, `actions` and `queries`: product, the capabilities it serves (its folder is its home, NB2), auth scheme and slot, headers, base paths, health request, limits, and the products' published rate limits (`rateLimits`, NB-094: named budgets with their windows, the requests and query kinds that draw from them and the vendor's reference; every caller of those requests shares the budget). Each notebook declares the requests it may send in `metadata.knots.requests`, in today's syntax, with the record mapping (ND2). A request declared by two notebooks of one source is declared identically (`request_conflict` otherwise).

`ruff.toml` lints and formats the notebooks and tests like the rest of the code (asserts allowed in tests) and keeps ruff's cache at the repository root.

## The moved flows (NB-030)

The 8 normalise flows of ADR 0011 and the CMDB enrich flow are notebooks of their capability (ADR 0021 section 9 step 2, ND13, ND14):

| Flow (its id stays) | Notebook | `metadata.knots` |
| --- | --- | --- |
| `sentinel`, `defender-xdr`, `defender-office`, `entra-id-protection`, `fortianalyzer`, `dlp-gateway`, `report-phishing` | `detection/silver-<source>.ipynb` | `silver`, its source, input `bronze.<source>`, output `silver.signals` |
| `portal` | `detection/silver-portal.ipynb` | `silver`, source `portal`, no input (KNOTS itself has no Bronze, LAYERS L4), output `silver.signals` |
| `cmdb-service-context` | `ticketing/enrich-service-context.ipynb` | `enrich`, source `servicenow-cmdb`, `maxClassification: confidential` (the flow's lookup cap) |

- **Copied, not rewritten:** every cell is its flow's cell byte for byte; only `metadata.knots` is the kind's declaration. The tests moved with only the notebook's path changed (`Path(__file__).resolve().parents[1] / "<stem>.ipynb"`, the flat copy above), the scenarios unchanged (`scenarios/<stem>/`). The automation rules' scenarios are in `orchestration/automations/<rule>/scenarios/` (the orchestration folder has a manifest without sources and no notebook).
- **The next version of their flow:** the sync gives each the `flows` row of its flow (`movedFromPath`), so its history stays readable and "one flow per source" holds; it runs where the flow ran (`FlowNormaliser`, `FlowServiceLinker`) through the flow life cycle: test at 100 %, TEST pipeline, scenarios, a shadow against the PROD flow, four-eyes promotion, canaries.
- **The proof:** `apps/worker/tests/flow_runs/test_silver_equivalence.py` (byte for byte; per item and native records as `test_equivalence.py`; the real sync, jobs, deploy, shadow 100 % same and promotion on a scratch database; then the dashboard numbers and the CMDB links with the notebooks in PROD). `test_equivalence.py` stays unchanged and proves the same of the legacy flow folder `flows/`, which stays for these proofs until NB-090.

## The moved decision flows (NB-033)

The 9 decision flows of ADR 0016 are the Decide notebooks of their capability (ADR 0021 section 1.3, NB7, ND13, ND14):

| Flow (its id stays) | Notebook | Decision point |
| --- | --- | --- |
| `simple-detection` | `detection/decide-detection-rules.ipynb` | `detection_rules` |
| `simple-phishing-triage` | `detection/decide-phishing-triage.ipynb` | `phishing_triage` |
| `simple-sod` | `identity/decide-identity-sod.ipynb` | `identity_sod` |
| `simple-jml` | `identity/decide-identity-jml.ipynb` | `identity_jml` |
| `simple-firewall-risk` | `firewall_policy/decide-firewall-change-risk.ipynb` | `firewall_change_risk` |
| `simple-firewall-recert` | `firewall_policy/decide-firewall-recertification.ipynb` | `firewall_recertification` |
| `simple-ueba` | `ueba/decide-ueba-user-risk.ipynb` | `ueba_user_risk` |
| `simple-sample-score` | `ueba/decide-sample-score.ipynb` | `sample_score` |
| `simple-vuln-priority` | `ticketing/decide-vulnerability-priority.ipynb` | `vulnerability_priority` |

- **Copied, not rewritten:** every cell is its flow's cell byte for byte; `metadata.knots` is `{kind: decide, capability, decisionPoint}` (a flow's `maxClassification` would stay; none of the 9 has one). The tests moved with only the notebook's path changed, the scenarios unchanged. The points, catalogs, fallbacks and outcome rules stay KNOTS code (`vibesoar_worker.flows.decisions` and the capabilities' specs, NB7). `simple-detection`'s `rules/*.yaml` stay in the legacy folder `flows/simple-detection/rules/` for review and for the detection tests, which check them against the cell: the notebook's parameters cell holds the same rules and is what runs.
- **The next version of their flow:** the sync finds the flow by its decision point and gives the notebook its `flows` row (`movedFromPath`), so "one flow per point" holds; it runs where the flow ran (`DecisionRunner`) through the flow life cycle, with a decision shadow against the PROD flow.
- **The proof:** `apps/worker/tests/decision_flows/test_moved_notebooks.py` (byte for byte; every input of the decision suites, recorded in a child pytest, replayed through flow and notebook with the same decisions; the real sync, jobs, deploy, decision shadow 100 % same and promotion on a scratch database; then the same decisions with the notebooks in PROD).
## The new Silver notebooks (NB-031, NB-036)

Ten products had a connector mapping and no normalise flow; their Silver notebooks read the sealed Bronze items of their source's two intake reads (`knots.read("bronze.<source>")`) and emit records of `vibesoar_contracts.silver` (`knots.emit`) into `silver_records`. They run on the Silver runtime (`apps/worker/src/vibesoar_worker/silver_records`, off by default: `VIBESOAR_SILVER_RECORDS_ENABLED`), on the sealed items of reads KNOTS already makes, never on a schedule of their own.

| Notebook | Every event | Every inventory item | Its own datasets |
| --- | --- | --- | --- |
| `detection/silver-defender-endpoint` | `silver.events` | `silver.inventory` | `silver.endpoint_alerts` (what the detection poll's `normalize_defender` keeps), `silver.endpoint_devices` (machines both device readers accept) |
| `detection/silver-threat-intel` | `silver.events` | `silver.inventory` | `silver.intel_indicators` (IP addresses, domains, file hashes with their reputation) |
| `sandbox/silver-anyrun` | `silver.events` | `silver.inventory` | `silver.sandbox_analyses` (completed analyses of the history) |
| `ticketing/silver-servicenow-cmdb` | `silver.events` | `silver.inventory` | `silver.cmdb_services` (the inventory sync's `CmdbService`; the first of a repeated number wins) |
| `ticketing/silver-tenable` | `silver.events` | `silver.inventory` | `silver.vulnerability_findings` (each finding on the device listed before it) |
| `ueba/silver-exabeam` (FT-021) | | | `silver.ueba_risk_alerts` (Exabeam's alerts grouped by a user, with Exabeam's own score and rules; an alert grouped by an asset is rejected, `not_a_user`) |
| `detection/silver-taxii-cti` (AN-032) | | | `silver.cti_indicators` and `silver.cti_reports` (STIX 2.1 indicators and reports of a TAXII collection, one row per version; the pattern parser, TLP floors, TLP:RED refused `tlp_red_refused`, a platform's rewritten ids as aliases; `vibesoar_connector_sdk/stix/README.md`) |

- **What they read** (`knots.items.SealedItem`): `request`, `record` (the declared record mapping's result in full), `data` (the sealed payload) and the seal's `id` and `sha256`.
- **`observed_at`** is a parameter the runtime passes (the read's time): every `silver.inventory` record's `observedAt`. A run without it fails.
- **Rejected items** are reported with `knots.skip(item, reason, fields)`: `schema` (today's parser refuses it), `duplicate`, `no_device`, `normaliser_error`; never a value. They go to `silver_outcomes`.
- **Silver is never stricter than today's parsers**: `silver.endpoint_alerts` keeps every alert the detection poll keeps (any id without whitespace, up to 50 techniques); `SilverSignal` stays the signal intake's `SignalRecord`.
- **Known limit of `silver.inventory`**: its key is the source and the entity id, so two items with one entity id in a read (a CMDB number listed twice, a vulnerability under two devices) are stored once, the later one. The per-device detail of a finding is in `silver.vulnerability_findings` (keyed by device and vulnerability).
- **Tests and scenarios**: each notebook's test at 100 % line coverage (its emits validated in the sandbox against the SDK's copy of the dataset schemas, `packages/knots-sdk/src/knots/dataset_schemas.json`); scenarios in `scenarios/silver-<source>/` with `silverInputs`, `expect.records` and `expect.rejected`; the TEST pipeline on the source's intake reads of a TEST tenant. `apps/worker/tests/silver_detection/` proves each notebook equal to today's reads and parsers on the demo world.

## The Gold notebooks (NB-034, NB-040 to NB-043)

One `gold.ipynb` per capability with a data contract. It reads the declared Silver (and Gold) inputs and emits only the capability's Gold datasets, each record validated strictly against `vibesoar_contracts.capability_data`; the Gold runtime commits them to `gold_records` (`apps/worker/src/vibesoar_worker/capability_data/README.md`).

| Capability | Reads | Emits | Ticks | Its consumer, once the switch is `gold` |
| --- | --- | --- | --- | --- |
| `detection` | `silver.endpoint_alerts`, `silver.events` of defender-endpoint, threat-intel and entra-id, `silver.intel_indicators`, `silver.cti_indicators` of taxii-cti (AN-032) (each as `changes`) | `alerts`, `detection_events`, `indicators` (the CTI ones with their source, `taxii-cti`) | after each Silver change, at least every 5 s | the detection service's alerts, which correlation reads (`detection-alerts`, NB-040) |
| `identity` | the directory and cloud accounts, the inventory of Active Directory and Entra ID, Citrix sessions | `identities`, `memberships`, `sessions` | every 15 min and after a change | the work item's access shares section (`identity-access-shares`, NB-041) |
| `ueba` | Entra ID sign-ins, Identity's Gold `identities`, Defender for Endpoint's machines and threats, Exabeam's `ueba_risk_alerts` (FT-021) | `user_activity`, `activity_reads`, `external_risk` | every 15 min and after a change | KNOTS Simple UEBA's observations (`ueba-observations`, NB-041); `external_risk` none yet (the step provider `builtin` reads nothing of it) |
| `firewall_policy` | FortiGate's inventory and rulebase reads, FortiNAC's observations | `firewall_rules`, `zones`, `rulebase_reads`, `nac_hosts` | after a change | the firewall gateway's inventory (`firewall-inventory`, NB-042) |
| `ticketing` | the CMDB services, the Tenable findings | `services`, `vulnerabilities` | every 15 min and after a change | the inventory sync (`inventory-sync`, NB-043) |
| `sandbox` | the ANY.RUN analyses | `sample_verdicts` | every 5 min and after a change | nothing yet (NB-092): the switch stays `legacy`, the notebook in TEST |

- **A product is fetched once**, by the Bronze notebook of its home capability (NB2). Another capability's Gold declares that Silver dataset as an input: Detection and UEBA read Entra ID's Silver, which Identity fetches.
- **The switch** (`capability_switches`: `legacy` or `gold`) needs another platform admin, a justification and a passing equivalence run of the PROD Gold version within 24 hours: every registered consumer's output computed both ways on PROD data, at least one output compared and none differing. Back to `legacy` is one step for any platform admin (runbook section 18).
- **Scheduled reads.** `silver-entra-id` (every 5 minutes), `silver-active-directory` and `silver-defender-endpoint` (every 15 minutes) read their source on a schedule once a capability that reads their Silver is on `gold` (NB-041). While every consumer is `legacy`, a schedule sends nothing.
- **Failures degrade, never block** (NFR-12): a failed Gold tick writes nothing, the capability keeps its last Gold state, and only its datasets' freshness degrades (the capability page shows it against the target).

## The Act notebooks (NB-050)

One Act notebook per action of today's connector definitions (ADR 0021 section 5, NB6, ND15): `<home>/act/act-<source>-<action id with "." and "_" as "-">.ipynb`, 23 in all (Detection 6, Identity 10, Firewall policy 5, Sandbox 1, Ticketing 1), with `metadata.knots` `{kind: act, capability, source, action, requests}`.

- **Version 1 is declarative.** Each declares one request, today's `action` (`POST /actions/{{ action.id | segment }}`, the kind's params as the body, the native dry run at `/dryRun`, the engine's key as `Idempotency-Key`), so it compiles to the declarative implementation of its connector definition (NB-011). Its code cells are the same action in script form; they run only in its test (`ActReplay`). A version with more than one request is the script form: its code cells run in the action sandbox, a fresh process per run (`vibesoar_worker.connectors.scripts`, ND9).
- **The kind stays code**: params, targets, risk floor, blast-radius ceiling, dry run; approvals bind to the kind and its params, never to the notebook.
- **At runtime** (`VIBESOAR_CONNECTOR_SOURCE=notebooks`): an action executes through the PROD version of its Act notebook; without one in PROD, and under `notebooks-baseline`, through its connector definition as before (`apps/worker/src/vibesoar_worker/connectors/README.md`, "Actions go through the Act notebooks").
- **Scenarios** (`scenarios/act-<...>/`): each action's steps of today's connector scenarios, byte for byte, with their query steps; a query step runs on the source's requests notebook of the same folder and commit (its sibling, `CheckJob.sibling_definition`), as CN-031's ran on the one definition. A comment names the other actions' steps. One step has no home: the release of `fortinac/quarantine-laptop` needs the quarantine before it, and a scenario of one Act notebook runs one action. `test_act_equivalence.py` proves no other step is lost.
- **Script form in the checks**: a check job carries an Act notebook in script form under its compiled script path (`NotebookUnderTest.act_script_files`), and the script runner runs it as that notebook (code hash checked). Its size is bounded by `CheckJob.scripts` (88 KiB base64, about 64 KiB of notebook).
- **The proof**: `packages/connectors-mock/tests/remote/test_act_equivalence.py`: every `execute` case of the golden log, dry and real, is byte for byte today's request with the same `ExecutionResult` and `Idempotency-Key`, and equals the golden log's `execute` lines; a dry run, a `testing` run and a canary never write; the plan shadow of an unchanged Act notebook is 100 % `same` and sends nothing.

## The baseline

| Capability | Home sources | `bronze-*` | `bronze-*-requests` |
| --- | --- | --- | --- |
| `detection` | sentinel, defender-xdr, defender-office, defender-endpoint, entra-id-protection, fortianalyzer, dlp-gateway, report-phishing, threat-intel, taxii-cti (AN-032, optional) | 10 | 4 (defender-office, defender-endpoint, threat-intel, taxii-cti) |
| `identity` | active-directory, entra-id, citrix | 3 | 3 |
| `firewall_policy` | fortigate, fortinac | 2 | 2 |
| `ueba` | databricks-lakehouse (requests only), exabeam (FT-021, events only) | 1 | 1 |
| `sandbox` | anyrun | 1 | 1 |
| `ticketing` | servicenow-cmdb, tenable | 2 | 2 |
| **Total** | 19 definitions | **18** | **12** |

The homes are the code contract's (`vibesoar_contracts.capability_data`, `home_sources`). `orchestration` has no sources and no folder. `cyberark`, `entra-pim` and `portal` stay code connectors (K3).

- **An intake notebook** reads the source block, or for a product with a connector block only that block's own `events` and `inventory` reads (its `basePaths.source` is its connector base path). Its tick sends exactly one declared read: `knots.fetch("<events request>", since=knots.cursor())` for an `events` tick, `knots.fetch("<inventory request>")` for an `inventory` tick. The broker seals every item before the kernel sees it (ND3) and the caller delivers the sealed items, so the notebook neither filters nor rewrites them. It never proposes a cursor: the intake keeps today's (ND5).
- **A requests notebook** is the connector block without its actions: health, the product's own reads, the query requests and `queryKinds`. Each query fetches the request that answers its kind today, with the query's params bound by the broker, and answers every sealed item as it came, citing at most 64 (`kernel_calls.answer_refs`); KNOTS validates the answer against the kind's result model (CG8, ND8).
- **The actions** are the Act notebooks of NB-050 (below); the scenarios with an `action` step went to them, one action's steps each.

Two facts that differ from the connector definitions on purpose:

- `tenable` serves `[detection, ticketing]`: its home is `ticketing` and a source serves its home folder's capability (`CapabilityManifest`). Its compiled definitions therefore list both; the requests, blocks and wire bytes are today's.
- `defender-office` reads at two base paths. Its connector block's own reads (`message_trace`, `mailboxes`) are declared in its requests notebook, which takes `query` ticks only.

## Written once, then content

`scripts/capabilities_baseline.py write` wrote every file of this folder from `connectors/` (the tests formatted with `ruff format`); from then on the files are content and a change is a new version through the notebook life cycle (NB-015), never a re-run of the script. `scripts/capabilities_baseline.py check` compiles every folder with NB-011's rules and compares each notebook's compiled requests, blocks and query kinds with its connector definition, and the files with the ones the script writes (the Bronze files only: the manifest, `bronze-*` with their tests and scenarios, the fixtures; the later notebooks are compiled with their folder) (problems name the file and the field, never a value).

## The proof

`packages/connectors-mock/tests/remote/test_notebook_equivalence.py` sends every case of `test_content_equivalence.py` (the mock world's and the scripted ones) through `DeclarativeConnector` on `connectors/` and through these notebooks in the notebook runtime (NB-014's kernel host in process with local leases; the kernels in the real sandbox), and records every request:

- the two recordings are equal byte for byte (method, raw path and query, every header with its value, the body), the answers are equal, and the golden projection equals `golden/wire-2026-11.jsonl` byte for byte; the lakehouse cases equal `golden/wire-lakehouse-2026-11.jsonl`, recorded first from today's `DeclarativeConnector`;
- one difference is ND3's, not a notebook's: an events item whose record does not map fails today's read and is sealed as a `transport_schema` reject on notebooks, with the same bytes sent (a test proves that this is all);
- CN-013's refusals before sending hold on notebooks too;
- all data in this folder is fictional (documentation addresses, `.example` domains).

CI `notebooks:equivalence` runs the check and the proof, keeps `wire-2026-11.jsonl` unchanged, and runs the worker's and the API's connector suites with `VIBESOAR_CONNECTOR_SOURCE=notebooks-baseline` (it exits 77, shown as failed but allowed, only on a tree whose loaders do not know that source).

## Running it

```sh
make notebooks-test                                   # every notebook: test, replay, TEST pipeline, checks, scenarios
make notebooks-test NOTEBOOK_IDS="ueba/bronze-databricks-lakehouse-requests"
uv run pytest packages/connectors-mock/tests/remote/test_notebook_equivalence.py
uv run python scripts/capabilities_baseline.py check
```

Do not run `pytest` directly on `capabilities/*/tests`: it leaves a `__pycache__` in the folder, which the folder rules refuse. Use `make notebooks-test` (the tests run in the sandbox, in a copy of the folder).
