# The worker's connector loader (`vibesoar_worker.connectors`)

ADR 0018 section 9 steps 4 to 6, issues CN-014 and CN-021. One place builds the worker's connectors to the products of the mock world, for `VIBESOAR_CONNECTOR_SOURCE`:

| Source | What the worker calls |
| --- | --- |
| `content` (the default from CN-021 to NB-060; since then the rollback for one release, runbook section 18) | the **active version** of each definition, loaded from the database, verified and replayed in this process, swapped behind the runner (`activation.py`, below) |
| `content-baseline` | a `DeclarativeConnector` (CN-012) per product, built from the shipped baseline definition `connectors/<id>/connector.yaml` (CN-013), its `RequestBroker` and the instance of the resolver below; no database (the CI job `connectors:content-equivalence`) |
| `notebooks` (NB-021, the default since NB-060), `notebooks-baseline` | the Bronze and Act notebooks of `capabilities/` in their kernels, over the definitions of `content` or `content-baseline` (`health` and `describe` stay the definition's, ND7); see "Bronze on notebooks" below |

`cyberark`, `entra-pim` (tier 0, K3) and the staff `portal` stay code connectors (`RemoteConnector` of `vibesoar_connectors_mock.remote`) with either source. The hand-written client of the content products was deleted at the cut-over; `code` is no valid value any more. The source applies to `VIBESOAR_DEMO_CONNECTORS=http` only. The in-process mocks (`mock`) are test fixtures and stay as they are.

## Modules

| Module | What |
| --- | --- |
| `instances.py` | the instance resolver of K9: the `connectors` version in force (FT-061), or the environment's single mock world instance per product before it is loaded |
| `loader.py` | `ConnectorLoader`, `load_baseline_definition`, `VersionedConnector`, `UnavailableConnector`, `LoadOutcome` |
| `versions.py` | the definition version of an action run: `active_version` at request, `recording_execution` and `note_execution` at execution |
| `activation.py` | `ActivationRuntime` and `ActiveConnector`: the active versions of this process, `connector_loads`, `/readyz`, the metric (CN-021) |
| `shadow.py` | the read shadow and the plan shadow of a version in TEST, and the intake's read record (CN-021) |
| `budgets.py` | the products' rate budgets, one per source and declared API, shared by every caller (NB-094) |

## The instance resolver (K9, FT-061)

`resolve_instance(connector_id, base_url=...)` builds a product's `ConnectorInstance` from the **`connectors` version in force** (ADR 0017's domain, `config/connectors/instances.yaml`):

1. the version the request or job is bound to (`active_connectors()`, the configuration runtime's per-job snapshot);
2. else the version this process loaded (`instances.install(...)`: `__main__` passes the configuration runtime's snapshot, for the activation loop that runs outside any job);
3. else nothing is loaded yet: the environment's derivation of before, `env_instance(...)`:
   - base URL: `VIBESOAR_MOCK_WORLD_URL` (default `http://127.0.0.1:8010`);
   - attributes: `tenant: prod`, which the definitions send as `X-Mock-World-Tenant`, checked as `RemoteConnector` checks it (`wire.valid_tenant`): an invalid one is refused, and the loader then calls no content connector (`instance_invalid`);
   - secret references: slot `api-token` → `<connector id>/api-token`;
   - the OAuth clients of the lakehouse (LY-030) and of Exabeam (FT-021, its grant as JSON).

Version 1 of the domain is exactly that instance for every content connector, on every deployment URL (`tests/connectors/test_configured_instances.py` against the golden snapshot `packages/policy/tests/golden/connectors-2026-11.json`), so nothing changes when it is activated. From a version: the endpoint `mock-world` is this process's `VIBESOAR_MOCK_WORLD_URL`, any other is the version's own `https` URL; the attributes are `tenant` and the version's own; each slot maps to the version's secret **reference**, which the broker resolves through the `SecretsProvider` on every call (CG1), never a value; `enabled: false` makes the broker refuse every call (`instance_stopped`). A product the version has no instance of raises `InstanceNotConfiguredError`, and the loader shows it `instance_not_configured`. A TEST tenant of the mock world (scenario runs) keeps the environment's derivation. A code connector (`cyberark`, `entra-pim`, `portal`) has no content instance (`CodeConnectorError`).

The loaders build **one egress-checked transport per endpoint** (`ConnectorLoader`, `ActivationRuntime`), so an instance's own URL is checked against `VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST` like the mock world (CG2: `egress_denied` otherwise, that product only). `ConnectorLoader` builds a product's broker again when the instance in force changed; the `ActivationRuntime` compares the loaded version's instance with the one in force on every poll and, when they differ, loads the same version again on the new instance (verified and replayed as any load, `connector.loaded` again). If the deployment refuses the new instance, the old one is not called either: the product is unavailable.

A reference the secrets provider cannot resolve (missing, denied, the vault down: FT-060's errors are all `SecretNotFoundError`) fails **that product's** calls with `secret_unavailable` (a permanent connector error: no retry, the product is not asked); every other product of the loader keeps working (NFR-12).

## Loading a baseline definition (fail closed, CG18)

`load_baseline_definition(root, connector_id)`:

1. reads `root/<id>/` with CN-011's folder rules (`read_directory`: allowed files only, no symbolic link, sizes, UTF-8, the content hash);
2. compiles it (schema, kinds, guardrail suite);
3. verifies the compiled value exactly as a process verifies a value from the database before it loads it (`verify_compiled`: hash, structure, canonical form, guardrails again);
4. marks as proven the baseline's non-`GET` reads (`POST /query/{kind}`) and the requests of its native dry runs (`POST /actions/{id}`) (CG7, K6). These requests are byte for byte today's, which CN-013's golden wire log proves.

The baseline is version 1 of each definition (ADR 0018 section 9 step 5).

`ConnectorLoader.suite()` and `.sources()` then build one `VersionedConnector` per product (role `connector` for the action and context suite, `source` for the signal intake) on one egress-checked `HttpTransport` per loader: `EgressPolicy.from_env()` (`VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`, required in production; the demo default outside it), the same user agent as `world_transport`.

If anything refuses, the product is **not called**: an `UnavailableConnector` takes its place. It describes the product (name and capabilities only, no action, no query kind) and fails every call with `connector_unavailable (<code>)`, so the product's sections show unavailable and the rest of the process works. There is no fallback to code.

| Refusal | `LoadOutcome.code` | `LoadOutcome.refusal` |
| --- | --- | --- |
| no folder, a file outside the folder rules, a symbolic link, YAML or schema refused | the CN-011 reason (`file_missing`, `unknown_key`, ...) | `unreadable` |
| a kind refuses the definition (risk below the floor, unknown kind, tier 0) | the CN-011 reason or `definition_unsupported` | `kinds_failed` |
| a guardrail refuses it (`path_traversal`, ...) | the CN-011 reason | `guardrails_failed` |
| the compiled value does not match its hash | `hash_mismatch` | `hash_mismatch` |
| no egress allowlist in production, or the host is not on it | `egress_denied` | none: the definition is fine, the deployment is not |

`ConnectorLoader.outcomes()` lists one `LoadOutcome` per content connector and role: connector, role, `loaded` or `refused`, code, refusal and the version (number, compiled hash, content hash). It is the shape of `connector_loads`. Nothing is written to `connector_loads` yet: every row references a `connector_versions` row, and those exist from CN-020's baseline activation on; CN-021 writes the rows with a heartbeat. Log lines (`connector.loaded`, `connector.load_refused`) carry the connector id, the role, the version, the compiled hash and the code; never a path, a URL, a reference or a value.

## Action runs (CG16)

`ActionService` (`vibesoar_worker.actions.service`):

- at request, `planned_version(session, connector_id, action_id)` gives the version the run is planned on (`action_runs.planned_connector_version`), as a `PlannedVersion(chain, version)`:
  - under `notebooks` (`ConnectorLoader.executes_act_notebooks()`), the PROD version of the action's Act notebook when one is in PROD (NB-050b): its chain `<capability>--act-<source>-<action>` of `connector_versions` and its number, the version of the chain's newest switch while it is `in_prod` or `degraded`, the rule `NotebookRuntime.refresh` loads Act versions by;
  - otherwise, and without an Act notebook in PROD, `active_version(connector_id)`, the version the process's loader built (the demo wiring calls `activate(loader)`), with the connector id as its chain; `None` (`null`) for a code connector;
  - the lookup is `act_versions.py`, the same file byte for byte as `vibesoar_api.connector_runtime.act_versions`, so the API and the worker plan a run on the same version (`tests/connectors/test_act_planned_versions.py` fails when the copies differ);
- at execution, under `notebooks`, `notebooks.act_at_execution(connector_id, action_id)` is the runtime's PROD Act lookup for the run (the version that executes, its own description of the action, a refusal code, or none: the base connector executes). The approval re-check (CN-R7, `approval_requirement_raised`) is made against that Act version's action, never the base connector's, and the call runs inside `notebooks.executing_act(at)`: if a refresh changed the lookup in between, `NotebookRuntime.act` answers `act_version_changed` and nothing executes (NB-050b);
- at execution, the runner's call runs inside `recording_execution()`. A `VersionedConnector` notes itself as it starts the action, so the run records what actually executed: `connector_version`, `implementation` (`declarative` or `script`) and `content_sha256`; all `null` for a code connector;
- every outbox event of the run carries `plannedConnectorVersion`, `connectorVersion`, `implementation` and `contentSha256` once they are set; a code run's events are unchanged. The `requested` event also names the planned chain (`plannedConnectorChain`) and the last event the executing chain (`connectorChain`), so an Act notebook version is never read as a connector definition version of the same number. `action_runs` has no chain column yet (a contract change, NB-050b's report);
- the call also runs inside `run_marks(testing=...)` (CN-012): `true` when the run's work item has the `testing` tag. The broker then refuses every write but a dry run (`testing_dry_run_only`, CG14).

## Optional definitions (AN-034)

The activation runtime holds a slot for every optional definition (`OPTIONAL_CONNECTORS`) next to the action suite and the sources, role `connector`; it loads one once the life cycle promoted a version, and `/readyz` never counts an optional definition without a version as unavailable (as the API's runtime). `ConnectorLoader.optional(connector_id)` hands one out: the content runtime's active version under `content` and `notebooks` (never a kernel bridge, never an Act notebook), the shipped definition under the baselines; `KeyError` for any other id. Once the wiring activated its loader (`connectors.activate(loader)`), `connectors.optional_connector(connector_id)` answers it, `None` before. The publish step of sightings (`vibesoar_worker.cti_publish`, `cti-sightings`) reaches `taxii-cti` and `taxii-cti-publish` this way. The replay examples (`replay.UNMOCKED_QUERIES`) name the new queries `cti.object` and `cti.status`.

## How to use it

```python
from vibesoar_worker import connectors

loader = connectors.ConnectorLoader.from_settings(secrets)  # VIBESOAR_CONNECTOR_SOURCE, ...
for connector in loader.suite():  # MockSuite order; register with any runtime
    ...
connectors.activate(loader)  # the action engine records this loader's versions
loader.outcomes()  # what loaded, what was refused and why
```

Settings: `VIBESOAR_CONNECTOR_SOURCE` (`notebooks` | `notebooks-baseline` | `content` | `content-baseline`), `VIBESOAR_CONNECTOR_BASELINE_DIR` (default `connectors/` at the repository root, the shipped definitions every source builds on until NB-090; set it where the image carries the folder), `VIBESOAR_MOCK_WORLD_URL`, `VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`, `VIBESOAR_ENVIRONMENT`.

## Notes for the next issues

- **CN-013:** the CI job `connectors:content-equivalence` needs `VIBESOAR_CONNECTOR_SOURCE=content-baseline` and an egress allowlist for the mock world (or `VIBESOAR_ENVIRONMENT=ci`): without one, production is assumed and every content connector is unavailable (`egress_denied`). The suites of the job use the in-process mocks, so the source changes the wiring tests (`tests/connectors`, `apps/api/tests/connector_runtime`) and the HTTP paths only.
- **CN-021:** done, see "Activation in every process" below.
- **CN-024:** the backend image carries `connectors/` at `/app/connectors` and sets `VIBESOAR_CONNECTOR_BASELINE_DIR` (CN-021's contract change); the API activates the baseline at its first start (`VIBESOAR_CONNECTOR_CONTENT_BASELINE_ON_START=true` in compose).

## Replay tests, generated checks and scenarios (CN-022)

`replay.py` and `scenarios.py` implement the two jobs CN-020 queues (queue `connectors`, args `{"run_ids": [...]}`), registered by this package's `__init__` (`scenarios.register_tasks`):

| Job | Fills | What runs |
| --- | --- | --- |
| `vibesoar.connectors.run_tests` | the `running` rows of `connector_test_runs`, and one `replay` check in `connector_checks` per run | the stored compiled value verified against its hash and today's guardrails (`guardrail_failures`); the version's files read at its commit (or the shipped baseline) and their content hash checked; the **replay tests**; CN-023's script tests when `vibesoar_worker.connectors.scripts.run_script_tests` exists (else the run is `error`, `script:<action>` not run) |
| `vibesoar.connectors.run_scenarios` | the `running` rows of `connector_scenario_runs` | one generated check or author scenario per row, each in a fresh TEST tenant of the mock world, in a confined child process |

**Replay tests** (`replay:<role>:<operation>`, for example `replay:connector:query:device`, `replay:connector:action:endpoint.isolate:dry`): every operation of the definition called through `DeclarativeConnector` and `RequestBroker` with the kinds' example params (`vibesoar_connectors_mock.examples`), so every request is rendered and every mapping applied and validated. Answers come from `fixtures/<request>.json` (a later call of the same request in one test from `<request>-<n>.json`), else from a fresh in-process mock world with a fixed clock; a product the mock world does not model needs its fixtures (`fixture_missing`). A failure is a test id, the broker's code (`record_invalid`, `envelope_invalid`, `path_refused`, ...) and its guardrail.

**Generated checks** (ADR 0018 section 5 step 4), on the version's stored compiled value, with retries off:

| Check | Proves | Failure reason |
| --- | --- | --- |
| `read_purity` | every non-`GET` read and every native dry run (with example params) leaves the tenant's digest unchanged (CG7, K6). A query whose example names an object a fresh world lacks (`replay.EXTRA_QUERIES`, Tenable's `scan`) gets its declared prerequisite action (`vuln.start_scan`) performed for real first, in the run's own tenant; the digest is taken after it, so only the read is proven (BD-004) | `state_changed` (field names: the collections that changed), `missing` (the broker would not send it; `prerequisite`: the definition lacks the prerequisite action), `timeout` (the call timed out: the product may act after the digest, so nothing is proven), `unexpected` (`status`: the product refused the request, which proves nothing, CN-040; `prerequisite`: the prerequisite failed) |
| `target_confinement` | every action, run for real in the examples' order, changes only objects that belong to one of its targets (CG12) | `outside_targets` |
| `idempotency` | the same idempotency key twice changes the tenant once (CG13) | `acted_twice`, `unexpected` |
| `error_mapping` | each request, with a fault of the mock world (400, 429, 503, a hang past the call timeout, a malformed body), fails as `PermanentConnectorError`, `RateLimitedError`, `ConnectorUnavailableError`, `ConnectorTimeoutError`, `InvalidConnectorResponseError` | `wrong_error_family`, `unexpected` |

**Author scenarios** (`scenarios/<id>.yaml`, format in `knots.connector_scenario`): steps `inject`, `fetch` (`events`, `inventory`), `query`, `action` (`dryRun`, `idempotencyKey`), expectations `count`, `ids`, `kinds`, `status`, `worldChanged`, `changed`; failures name the step, a reason (`missing`, `unexpected`, `mismatch`, `timeout`) and field names only.

**Status.** A failed replay or guardrail suite (`run_tests`) and a failed purity proof (`run_scenarios`) move a `validated` or `in_test` version to `invalid`, abort its running shadows and write one audit record `connector.validated` (status `invalid`, the check, run ids, codes; no work item). An `error` (files unreadable or changed, a tampered value, the mock world unavailable, scripts not run) never does. Nothing else is written: no PROD table but the run rows, the check and that record.

**The child.** `python -I -m vibesoar_worker.connectors.scenarios child` gets the check, the compiled value and the scenario on stdin, never a database URL or the connector secrets file; Landlock limits it as the flow scenario child (`flows/confine.py`): code read-only, the system files name resolution and TLS need, the dev secrets file in `http` mode (the scenario token), its private directory, TCP only to the mock world's port. `VIBESOAR_DEMO_CONNECTORS=http` uses the stack's mock world (`VIBESOAR_MOCK_WORLD_URL`), with the scenario token alone; otherwise a fresh in-process mock world, whose admin calls (tenant, digest) wait up to 60 s per attempt: that world never hangs, only a stalled host makes it slow, and the run's `TIMEOUT_SECONDS` still bounds it (BD-003). Settings `VIBESOAR_CONNECTOR_SCENARIOS_*`: `TIMEOUT_SECONDS` (180, one run), `CALL_TIMEOUT_SECONDS` (5), `ERROR_TIMEOUT_SECONDS` (0.5) and `HANG_SECONDS` (1.5) of `error_mapping`, `IN_CHILD` (true).

**Script actions (CN-031).** A job carries the version's action scripts (`CheckJob.scripts`: `actions/<action>.py` by content path, base64, never the tests), read from its files at its commit; the checker runs a script action through `SandboxScriptRunner` (CN-023) as a PROD run would, in the confined child too. `read_purity` also proves each script's dry run (`purity-action-<id>`: the dry run reads only, the digest stays the same), `target_confinement` and `idempotency` run it for real, and a scenario's action step runs it. A tampered script does not run (the runner checks its SHA-256 against the compiled definition). A job without the scripts reports the script action `missing` (`script`) and the run is `error` (`ScriptsNotRun`), as before.

**`make connectors-test`** runs the replay tests, the generated checks and the scenarios of every shipped definition in the working tree (`connectors/`, the base and rollback of NB-060, or `CONNECTOR_IDS="<id> ..."`) in process, as the sync and the deploy to TEST do; it prints test ids, expectation ids and field names, and exits 1 on any failure.

## Activation in every process (CN-021)

With `content`, every content product of the worker (the action suite and the signal sources) is an `ActiveConnector`: one stable object per product and role that the registries, the enrichment, the playbooks, UEBA, detection and the intake hold. The process's `ActivationRuntime` (created by the first `ConnectorLoader`, started by the first call, then polling in the background; `activation.process_runtime`) swaps the version behind it. A call in progress finishes on the version it started on; an action run records the version that executed (CG16).

**The loop**, at most every 5 s (`VIBESOAR_CONNECTOR_POLL_SECONDS`):

1. reads the newest switch of `connector_activations` per connector (`promote`, `rollback`, `baseline`, `upgrade`, `break_glass`) and the emergency stops no resume has ended;
2. for a version not loaded here yet, waits for its audit record (`VIBESOAR_CONNECTOR_RECORD_GRACE_SECONDS`, 30), then **verifies it in this process** (`verify_value`): `in_prod` or `degraded`; `compiled_sha256` equals the `compiledSha256` of its activation's audit record (`connector.promoted_to_prod`, `.baseline_activated`, `.rolled_back` or `.break_glass` on `connector_version:<id>:<n>`); the stored value hashes to it and passes today's kinds and guardrail suite; the files at the commit (or the shipped baseline) hash to the version's content hash; the **replay tests** pass here (`replay_definition`);
3. builds the version's connectors (`VersionedConnector`, script actions through `SandboxScriptRunner.for_folder`, CN-023) on one egress-checked transport and swaps them;
4. writes one `connector_loads` row per process and version (`loaded`, then `last_seen_at` on every poll), one `connector_test_runs` row (environment `PROD`, this process), and one **`connector.loaded`** event (payload: `connectorId`, `version`, `versionId`, `processInstance`, `processKind`, `compiledSha256`, `fromVersion`, `roles`, `testsTotal`, `testsPassed`, and the version's justification);
5. flushes the shadow counts (below).

**Refused** (`hash_mismatch`, `unreadable`, `kinds_failed`, `guardrails_failed`, `replay_failed`): the process keeps the version it had, writes a `refused` `connector_loads` row, a `PROD` test run when replay ran, one **`connector.load_refused`** event (`refusal`, `check`, `degraded`, `failedTestIds`, `keptVersion`), and the version becomes `degraded` (a rollback is then possible). A refused version is not retried by this process. An instance outside the egress allowlist is the deployment's fault: nothing is refused or degraded, the connector stays unavailable (`egress_denied`).

**Never called** (CG18, K18): a connector with nothing loadable or under an emergency stop fails every call with `connector_unavailable (<code>)` (`no_version`, the refusal, `connector_stopped`, `egress_denied`) before anything reaches the product; `/readyz` lists `connector_unavailable:<id>` in its warnings and stays ready. Before anything was ever activated (a fresh database) `describe` refuses (`not_initialised`), so a registry is built again on the next job instead of without actions; the API activates the baseline at its first start.

**Metric:** `knots_connector_version_info{connector,version} 1` per loaded version.

**For CN-024 (canaries after a promotion or rollback):** the activation is `connector_activations` (the switch, append-only, kinds `promote` and `rollback`), and each process confirms it with its own `connector.loaded` event and `connector_loads` row of that `versionId`. A canary that must run on the new version waits until the processes it needs have a `loaded` row (or a `connector.loaded` event) for the activated version, or reads `/readyz` and `knots_connector_version_info`; a `connector.load_refused` event means the version is already `degraded`.

Settings `VIBESOAR_CONNECTOR_*`: `POLL_SECONDS` (5, at most 5), `RECORD_GRACE_SECONDS` (30), `FIRST_LOAD_SECONDS` (20, how long the first call waits for the first poll), `PROCESS_INSTANCE` (default `worker:<host>:<pid>`). The versions' files: `VIBESOAR_FLOWS_REPOSITORY` (commits) and `VIBESOAR_CONNECTOR_BASELINE_DIR` (the shipped baseline).

## The read and the plan shadow (CN-021, K7)

CN-020's deploy-test opens one `running` row of `connector_shadow_runs` per shadow against the PROD version; `shadow.py` adds the counts, and only on rows against the version this process has loaded.

- **Read shadow** (the signal intake's hook `shadow.after_read`, after every successful PROD read): while a version that changes a read is `in_test`, on every 4th PROD poll of that source (`VIBESOAR_CONNECTOR_SHADOW_EVERY`, never below 4: at most 25 % more reads) the candidate's own read-only broker reads the same window in a background task (`TIMEOUT_SECONDS`, 20). Items that occurred before the PROD read started are compared by id in the worker: `same`, `changed` (with field names: `kind`, `occurredAt`, `entityIds`, the payload key, or `payload`), `new`, `missing`; then dropped. A candidate error counts as `error` and never reaches the PROD poll. A window closes as `completed` at `MIN_POLLS` (3) compared polls and the next opens at once.
- **Plan shadow** (the action engine's hook `shadow.observe_action`, for every PROD run): for an action whose declarative implementation the candidate changes, both versions' requests are rendered, never sent; counts by request name and differing part (`request`, `method`, `path_template`, `body_fields`, `idempotency`) and render errors. A window closes after `PLAN_WINDOW_RUNS` (1) runs. Scripts have no shadow.

The intake also records which version and named request read each batch (`shadow.recording_read`), so Bronze's `connector_version` and `request_name` are filled for content connectors and stay empty for code ones.

## Bronze on notebooks (NB-021)

`VIBESOAR_CONNECTOR_SOURCE=notebooks` (the PROD notebook versions in the database) and `notebooks-baseline` (the shipped notebooks of `capabilities/`, `VIBESOAR_NOTEBOOKS_BASELINE_DIR`) make every content product with a Bronze intake or requests notebook a `NotebookConnector` (`notebooks.py`). Both switch the kernel host on.

- **Reads go through kernels.** `fetch_events(since)` and `fetch_inventory()` tick `intake:<source>`, `query(kind, params)` ticks `requests:<source>`, through the process's kernel host (NB-014). Where another process holds the lease, the tick is a kernel call.
- **The port seals first** (`SealingPort`): each `knots.fetch` is the declared request sent by the broker of the notebook's compiled definition; every item is checked and sealed into Bronze (step `intake` or `request`) before the kernel sees it. A failed seal fails the tick (`seal_failed`); `knots.advance(to)` beyond the newest sealed item is refused (`cursor_ahead`). An `events` read with `taxii` paging reports the server's cursor in the tick's summary (`sourceCursor`, AN-062: the newest `X-TAXII-Date-Added-Last`, `null` when no header moved it past `since`), which the scheduled read stores (`capability_data`).
- **The caller gets the sealed set, never the notebook's list.** The intake and the detection tap write each item's outcome into `bronze_outcomes` in the batch transaction (`recording_seal()`, `record_new_outcomes`), with no second Bronze row. A remote tick returns ids, hashes and states only; the values are read back from their seals, and a seal without payload fails the read (`sealed_payload_unavailable`).
- **Requests** (ND8): an answer cites only items sealed in its tick, every record fits the query kind's result model (`record_invalid`), at most `maxItems` are returned.
- **Health stays broker-direct** (ND7): `health` and `describe` are the base connector's.
- **Actions go through the Act notebooks** (NB-050, ND9): under `notebooks`, `execute` runs the PROD version of the action's Act notebook (`NotebookRuntime.act`): a declarative one through its broker, a script form in the action sandbox (`SandboxScriptRunner.for_notebooks`, a fresh process per run); the run records that version (`<capability>--<stem>`, CG16). A version loads only after the checks of a Bronze version (the audit record of its switch, the stored value, the notebook file) plus, for a script form, its code hash; until then, or when refused, the action is unavailable (no fallback, CG18). Without an Act notebook in PROD for the action, and always under `notebooks-baseline`, the base connector executes as before. Version 1 sends the base connector's bytes (`test_act_equivalence.py`).
- **No fallback** (CG18, NFR-12): a refused, stopped or unverifiable notebook, or a kernel that does not answer, is `connector_unavailable` for that read. A product without a Bronze notebook keeps its base connector.
- **Loading PROD versions** (`notebooks`): the newest switch of each `<capability>--bronze-*` chain of `connector_versions` loads only when it is in PROD, the audit record of that switch states its compiled hash, the stored value verifies with the source's namespaces, and the notebook file hashes to the version's content hash and passes the kernel lint. A source stop takes its kernels out of the catalog.
- **Steps:** an `events` tick seals with step `intake` (the intake or detection's tap decides each item; items read again behind the cursor take `duplicate`); a query and an `inventory` read are answered on demand and seal with step `request`, without outcome (ND3, ND8).
- **Drop controls and shadows (NB-023):** every PROD intake tick goes to `StaleSources.observe` and, when it delivered, to `connectors.shadow.after_tick`; the host is built with `accounting.counting(...)` and `observe=kernels.shadow.observe_requests`; the process installs `Accounting` and `NotebookShadows` and scans for unaccounted items every 60 s over the intake leases it holds.
- **Limits:** the sealer's oversize limit is `min(VIBESOAR_SIGNALS_MAX_PAYLOAD_BYTES, 64 KiB)`.

## Rate budgets (NB-094)

A source declares its products' published limits in `capability.yaml` (`sources.<id>.rateLimits`, `SourceRateLimit`): a named budget, its windows, the declared requests and the query kinds that draw from it, and the vendor's reference. The shipped declarations come from `scripts/capabilities_baseline.py` (`RATE_LIMITS`):

| Source | Budget | Windows | Draws | Reference |
| --- | --- | --- | --- | --- |
| `defender-endpoint` | `list-alerts` | 100 / 60 s, 1,500 / 3,600 s | `alerts`, query kind `alerts` | [List alerts](https://learn.microsoft.com/en-us/defender-endpoint/api/get-alerts) |
| `defender-endpoint` | `list-machines` | 100 / 60 s, 1,500 / 3,600 s | `machines` | [List machines](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines) |
| `defender-office` | `activity-feed` | 2,000 / 60 s | `subscriptions_content` | [Management Activity API](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference) |
| `defender-xdr` | `security-alerts` | 150 / 60 s | `alerts_v2` | [Graph throttling](https://learn.microsoft.com/en-us/graph/throttling-limits) (`alert`; the page does not say whether it covers `alerts_v2`) |
| `entra-id` | `sign-in-logs` | 5 / 10 s | `audit_logs_sign_ins`, query kind `sign_ins` | [Graph throttling](https://learn.microsoft.com/en-us/graph/throttling-limits) |
| `entra-id-protection` | `identity-protection` | 1 / 1 s | `risk_detections` | [Graph throttling](https://learn.microsoft.com/en-us/graph/throttling-limits) |
| `sentinel` | `log-analytics-query` | 200 / 30 s | `security_alert` | [Azure Monitor limits](https://learn.microsoft.com/en-us/azure/azure-monitor/service-limits) |

The content carries no vendor address (`capabilities/` is fictional data only, so `reference` stays unset); the sources are listed here and in `RATE_LIMITS`' docstring. Tenable, ServiceNow, FortiGate, FortiAnalyzer, ANY.RUN and CyberArk publish no fixed limit and declare none: their 429 is handled by the transport's `Retry-After` and the breaker as before.

- **One budget, every caller.** `NotebookRuntime` declares each loaded notebook's budgets (`RateBudgets.configure`, from the manifest at the version's commit under `notebooks`, from the folder under `notebooks-baseline`). `SealingPort.fetch` (and the shadow candidate's port, `kernels/shadow.py`) takes a slot before the broker sends a declared request: the detection poll, the Silver schedule, canaries, read shadows, enrichment and UEBA all draw from the same budget in the lease holder.
- **Headroom.** Every window is kept `VIBESOAR_CONNECTOR_RATE_MARGIN_SECONDS` (0.25 s) longer than declared, so the skew between our clock and the product's arrival never puts one call too many into its window (the slot-9 proof saw two Entra ID Protection calls arrive 986 ms apart when paced exactly at 1 s).
- **Pacing.** Windows of a minute or less are paced evenly (5 / 10 s is one call every 2.05 s); a call waits for its slot at most `VIBESOAR_CONNECTOR_RATE_MAX_WAIT_SECONDS` (5, under the runner's 10 s call timeout). One that cannot fit is skipped: `rate_budget`, `knots_rate_budget_skipped_total{source,budget,reason="budget"}`, and its caller degrades that read (`connector_unavailable`).
- **The product's 429.** The Bronze reads have a transport of their own (`ConnectorLoader.read_broker`, `ReadTransport`) that never resends a 429, with or without `Retry-After`; every other error is retried as before, and actions, health and describe keep the loader's other transport unchanged. The port closes the budget for every caller (`knots_rate_budget_throttled_total`, `reason="blocked"`): for the `Retry-After`, or without one for the budget's shortest window plus the headroom (`RateBudget.pause`; Graph's Identity Protection sends none). A `Retry-After` within the wait is waited out and the read resent once under a new slot; otherwise the read degrades as today, its cursor kept, and the next allowed call catches up. So every send is counted (in the slot-9 proof the transport's own resends kept Entra ID's window full and every paced call after them was refused).
- **Pages.** A collect that pages debits the extra pages after the call (`Slot.pages`).
- **Detection's poll** asks `RateBudget.poll_allowed(VIBESOAR_DETECTION_POLL_BUDGET_SHARE)` first (0.75: one read every 3.2 s on Defender for Endpoint; the rest is the shadow's quarter and the other callers').
- **Every caller** draws from the budget wherever it sends through a Bronze kernel: UEBA's scoring and the legacy side of its equivalence run (the same `Collector`, one sign-in query per user through `requests:entra-id`, `test_notebook_rate_budget.py`), enrichment, canaries, schedules and shadows.
- Metrics: `knots_rate_budget_calls_total`, `knots_rate_budget_skipped_total`, `knots_rate_budget_throttled_total`, `knots_rate_budget_wait_seconds`. Nothing holds a value.

**Gaps (follow-ups).**

- *A DB-shared budget for multi-worker deployments.* A budget lives in the process that holds the kernel's lease. `intake:<source>` and `requests:<source>` may be held by two processes; each then keeps its own copy, and the poll's share leaves the headroom for the other.
- *Per-page gating needs an SDK hook* in the broker's `collect`; today the extra pages are debited after the call.
- *Paths outside the sealing port* send without a budget: the in-process mocks (`VIBESOAR_DEMO_CONNECTORS=mock`) and the `content` and `content-baseline` break-glass sources. Detection's poll gate applies wherever a budget is declared.
- *Caller priority.* Under a saturated window every caller waits or is skipped alike; the poll is protected only by its share.

## Act notebooks (NB-050)

- **Script form in the action mode** (`scripts.py`): `SandboxScriptRunner.for_notebooks({"capabilities/<capability>/act/act-<source>-<action>.ipynb": bytes})` (FT-012: the kind's folder; the flat path of a commit from before the move reads too) runs an Act notebook with several declared requests itself, a fresh sandboxed process per run: its code cells must hash to the compiled `scriptSha256` and it must be the notebook of the run's action (`script_hash_mismatch` otherwise); a notebook whose lint fails runs no cell. A notebook with one request is declarative and never runs there. Each run logs one line (`connector_script ... outcome= code= requests= writes=`): `requests` is the number of requests the script asked the broker for however the run ended, and `refused_before_request` for a run without a result that asked none (refused at the start, by the script itself, or no sandbox), never a misleading `0` (NB-050c); `writes` is the writes sent. Refusals of the action engine (the approval re-check CN-R7, four-eyes, a blast radius that needs approval) end the run before the connector and write no such line.
- **The plan shadow** (`shadow.py`, ND9): `ActPlanCandidate` per source and action, set with `ShadowRecorder.set_act_candidates` from `act_plan_rows` (the running `plan` rows of Act versions in TEST). A declarative candidate is rendered next to PROD on `observe_action`, never sent. A candidate in script form runs after the PROD run (`after_action`) in the action sandbox on PROD's redacted answers (`scripts.plan_notebook`, `SandboxNotebookPlanner`), its requests rendered, never sent, and compared by request, method, path template, body fields and idempotency. The activation loop builds a script form's planner from the notebook file at its commit (content hash and code hash checked, NB-050c). Fail closed: a candidate that does not check in this process (stored value, PROD, broker, file) is set as `ActPlanUnavailable`, and every PROD run of its action counts as a render error on its `plan` row, never as nothing; the gate's `act` row refuses a plan shadow with render errors (contract change of NB-050c).
