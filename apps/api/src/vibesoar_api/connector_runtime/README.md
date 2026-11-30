# The API's connector loader (`vibesoar_api.connector_runtime`)

ADR 0018 section 9 steps 4 to 6, issues CN-014 and CN-021. The API's copy of `vibesoar_worker.connectors` (the API does not depend on the worker): one place builds the connectors the API process uses (`actions_api` for the catalog and health, `access` for JIT, `firewall`) for `VIBESOAR_CONNECTOR_SOURCE`:

| Source | What the API calls |
| --- | --- |
| `content` (the default from CN-021 to NB-060; since then the rollback for one release, runbook section 18) | the **active version** of each definition, loaded from the database and verified in this process (`activation.py`, below) |
| `content-baseline` | a `DeclarativeConnector` per product from the shipped baseline definition (`connectors/<id>/`, `VIBESOAR_CONNECTOR_BASELINE_DIR`), no database |
| `notebooks` (NB-022, ND17; the default since NB-060) | a `KernelBridgeConnector` per product over `content`'s active version: the queries of a source whose requests notebook is in PROD go to its kernel through `kernel_calls`; everything else stays on the definition (below) |
| `notebooks-baseline` (NB-022) | the same over `content-baseline`'s definitions, with the requests notebooks of the shipped `capabilities/` (`VIBESOAR_NOTEBOOKS_BASELINE_DIR`) |

`cyberark` and `entra-pim` (JIT, ADR 0005, K3) stay code connectors (`RemoteConnector`) with every source. The hand-written client of the content products was deleted at the cut-over; `code` is no valid value any more.

`vibesoar_api.demo` uses it in `VIBESOAR_DEMO_CONNECTORS=http` (`content_suite()`); the in-process mocks (`mock`) stay as they are.

## The instance resolver (K9, FT-062)

Where each content product runs is the **`connectors` version in force** (ADR 0017's domain, FT-061, `config/connectors/instances.yaml`), exactly as in the worker (`vibesoar_worker.connectors`, its README):

1. the version the request is bound to (`active_connectors()`: the configuration runtime's per-request snapshot, `vibesoar_api.config_runtime`);
2. else the version this process loaded: `connector_runtime.setup(app)` (found by discovery) installs the app's configuration runtime as the source (`instances.install`), held weakly;
3. else nothing is loaded yet: the environment's derivation of before, `env_instance(...)` (`VIBESOAR_MOCK_WORLD_URL`, tenant `prod`, slot `api-token` → `<id>/api-token`, the OAuth clients of the lakehouse and of Exabeam). Version 1 of the domain is byte for byte that instance for every content product (`tests/connector_runtime/test_configured_instances.py` against the golden snapshot).

From a version: the endpoint `mock-world` is this process's `VIBESOAR_MOCK_WORLD_URL`, any other is the version's own `https` URL, checked against `VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST` (CG2: `egress_denied` otherwise, that product only); `enabled: false` makes the broker refuse every call (`instance_stopped`); a product the version has no instance of is `instance_not_configured`; a TEST tenant of the mock world keeps the environment's derivation. The loaders build one egress-checked transport per endpoint.

- **`content-baseline`**: `ConnectorLoader` builds a product's broker again when the instance in force changed (`suite()` then returns the new connector; the same object while it did not change). The demo wiring (`vibesoar_api.demo.content_suite`) builds its suite once per process and registers those objects, so under the break-glass sources `content-baseline` and `notebooks-baseline` a new instance reaches the registered connectors at the next start of the API.
- **`content`, `notebooks`**: the `ApiActivationRuntime` builds a version's broker on the **process's** instance (`instances.process_instance`: never the request that happened to start the loop). Every poll compares it with the loaded one; when they differ the same version is loaded again, verified, on the new instance (`connector.loaded` again, `fromVersion` the same number). If the deployment refuses the new instance, the old one is not called either: the product is unavailable. A call in a request bound to another `connectors` version than the process's (the seconds between the configuration loader's poll and this one) goes to the request's instance, on a broker of the same verified definition built for it once.

A reference the secrets provider cannot resolve (missing, denied, the vault down: all `SecretNotFoundError`) fails **that product's** calls with `secret_unavailable` (permanent: no retry, the product is not asked); every other product keeps working (NFR-12). References are resolved on every call, never at load.

## Definitions only, never scripts (K4)

The API interprets definitions: a declarative connector sends the definition's named requests through the broker. A definition whose action is a script loads (the catalog needs the action's contract), but the API never runs the script: the declarative connector refuses it (`definition_unsupported`) before anything is sent. Nothing in this module starts a sandbox. Scripts run in the worker only (CN-023).

## Modules

| Module | What |
| --- | --- |
| `instances.py` | the instance resolver of K9, the worker's twin: the `connectors` version in force (FT-062), or the environment's single mock world instance per product before it is loaded (below) |
| `loader.py` | `ConnectorLoader`, `load_baseline_definition`, `UnavailableConnector`, `LoadOutcome` (with `process_kind: api`), `activate` and `active_version` |
| `activation.py` | `ApiActivationRuntime` and `ActiveConnector`: the active versions of this process (CN-021) |
| `kernel_bridge.py` | `KernelBridgeConnector`, the requests catalogs (`DatabaseRequestsCatalog`, `DirectoryRequestsCatalog`), `KernelClient` (NB-022) |

## Fail closed (CG18)

Each definition passes CN-011's folder rules, the compiler, `verify_compiled` (hash, structure, canonical form, guardrail suite) and the declarative connector's kind checks; its instance must pass the egress allowlist (`EgressPolicy.from_env()`, CG2). Otherwise an `UnavailableConnector` takes its place: it offers no action and no query, every call fails with `connector_unavailable (<code>)`, and the rest of the API works. The codes and refusals are the worker's (see its README). The baseline's non-`GET` reads and native dry runs are passed to the broker as proven (CG7, K6).

`ConnectorLoader.outcomes()` reports `content-baseline`; with `content` the runtime writes `connector_loads` instead. Log lines carry ids, version numbers, hashes and codes only.

## Activation of the active versions (CN-021)

With `content`, every content product the API calls is an `ActiveConnector`: a stable object the registries hold. The `ApiActivationRuntime` of the process (created by the first loader, started by the first call, then polling in the background) swaps the version behind it:

1. **Poll**, at most every 5 s (`VIBESOAR_CONNECTOR_POLL_SECONDS`): the newest switch of `connector_activations` per connector (`promote`, `rollback`, `baseline`, `upgrade`, `break_glass`) and the open emergency stops.
2. **Verify** a version not yet loaded here: it is `in_prod` or `degraded`; its `compiled_sha256` equals the `compiledSha256` of its activation's audit record (`connector.promoted_to_prod`, `.baseline_activated`, `.rolled_back`, `.break_glass` on `connector_version:<id>:<n>`; the process waits `VIBESOAR_CONNECTOR_RECORD_GRACE_SECONDS`, 30, for the audit writer); the stored value hashes to it and passes today's kinds and guardrails (`verify_compiled`); and a `passed` run of `connector_test_runs` exists on exactly this compiled hash (the API runs no replay or sandbox itself, K4; the shipped baseline is proven by the golden wire log).
3. **Loaded**: the connector is swapped (a call in progress finishes on its version); one `connector_loads` row (`process_kind: api`, then a heartbeat on `last_seen_at` every poll), one `connector.loaded` event, `knots_connector_version_info{connector,version} 1`.
4. **Refused**: the API keeps what it had, writes a `refused` row with the refusal (`hash_mismatch`, `unreadable`, `kinds_failed`, `guardrails_failed`, `replay_failed`), one `connector.load_refused` event, and the version becomes `degraded`. A refused version is not retried by this process.

A connector with nothing loadable, or under an emergency stop, is never called (`connector_unavailable (<code>)`). Before anything was ever activated (a fresh database) `describe` refuses (`not_initialised`), so a registry is built again later instead of without actions; the demo wiring builds the firewall registry after the inner lifespan, where `connector_content` activates the baseline (`VIBESOAR_CONNECTOR_CONTENT_BASELINE_ON_START=true` in compose). `/readyz` adds `checks.connectors`: `ok`, or `connector_unavailable:<id>,...`; it never fails readiness for it.

Events are KNOTS's (`vibesoar`), aggregate `connector_version` (`<id>:<n>`), one audit record each and no activity entry (BD-001), with the version's justification from deploy-test on. The worker's twin (`vibesoar_worker.connectors.activation`) adds the in-process replay, the scripts and the shadows.

## The kernel host's queries (`notebooks`, NB-022)

ADR 0021 section 4, ND6, ND7. The API never runs a kernel, a sandbox or a process (K4): the repository rule VL-5 (`packages/lint`, `make lint`) refuses in every module of `vibesoar_api` an import of `knots.sandbox`, `knots.kernel`, `knots.harness`, the worker or a process API, and `tests/connector_runtime/test_no_sandbox.py` imports the whole API in a fresh interpreter to check none of them is loaded. With `notebooks` or `notebooks-baseline`, every content product is a `KernelBridgeConnector`:

| Call | Where it goes |
| --- | --- |
| `query(kind, params)`, the source's requests notebook in PROD | a `tick` kernel call to `requests:<source>` (`vibesoar_layers.calls`), answered by the worker holding that kernel's lease (NB-014) |
| `query`, no requests notebook in PROD | the definition, as with `content` |
| `health` | the definition's declared `health` request, broker-direct (ND7): the topology probe and `/readyz` never wait on a kernel |
| `describe`, `execute` | the definition: the catalog, risk classes, approvals and actions stay until the Act notebooks (NB-050) |
| `fetch_inventory`, `fetch_events` | the definition: a tick of an intake kernel belongs to the intake that commits its cursor and its sealed items' outcomes (ND5, NB-021) |

**Which sources are asked through a kernel.** `notebooks`: a source whose requests notebook has a `connector_versions` row `<capability>--bronze-<source>-requests` in `in_prod` or `degraded` (NB-015), read at most every `VIBESOAR_CONNECTOR_KERNEL_CATALOG_SECONDS` (5); its compiled value is verified again (hash, structure, the kinds narrowed with NB-015's `NAMESPACES`, the guardrails) before its query kinds are trusted. `notebooks-baseline`: the requests notebooks of the shipped `capabilities/` that pass NB-011's folder rules and compiler, as version 1. A requests notebook that does not verify makes its source's queries `connector_unavailable (notebook_invalid)`; there is **no fallback** to the definition (CG18). A `tier0` query kind is never answered by a notebook (K3, CG19). The source's emergency stop (the `stop` row with the source id) refuses the kernel's queries too (`connector_unavailable (connector_stopped)`).

**A call.** The query params are checked against the kind's params model first (`params_refused`, `not_offered`, nothing sent). Then a live lease holder must exist in `kernel_leases`, else the call fails at once; the call is submitted with the deadline `VIBESOAR_CONNECTOR_KERNEL_CALL_SECONDS` (8, below the runner's 10 s) and waits for `NOTIFY knots_kernel_answers` (`VIBESOAR_CONNECTOR_KERNEL_LISTEN`, on by default; else it polls every 0.2 s). The host's answer (`TickOutcome.to_json`) is parsed with Pydantic; every record is checked against the kind's result model (`record_invalid`) and cut at `maxItems`.

| Outcome | Error (the message holds codes only) |
| --- | --- |
| no live holder, expired, `lease_lost`, `kernel_lost`, `tick_timeout`, a broken answer, a database error | `KernelUnavailableError`: `<source>: connector_unavailable (kernel_unavailable)`, retryable |
| the host's `kernel_busy`, `kernel_stopped` | the same class with that code |
| the notebook failed with a broker `Unavailable` code (`timeout`, `unavailable`, ...) | `ProductUnavailableError`, retryable |
| the notebook failed otherwise (`answer_ref_unknown`, `budget_exhausted`, `notebook_error`, ...) | `NotebookRefusedError`, permanent |

Retryable errors count in the runner's breaker; the callers degrade their one section as for any product outage (NFR-12): the firewall's `GatewayError(retryable=True)`, JIT's `PamUnavailableError("edr_lookup")`, a hunt's `connector_unavailable` refusal.

**The scope of a call.** The API's transactions on `kernel_calls` are never in system scope: `vibesoar.max_classification` is the call's classification (`confidential`), no ticket grants, no system scope. Migration 0027 then lets the transaction insert its pending call and read back exactly that call (`vibesoar.kernel_call`), nothing else. Final calls are purged by the host after an hour.

**What is kept.** `KernelBridgeConnector.query_answered(kind, params)` returns the result with the sealed item ids the notebook cited (ND8), the call id, the notebook id and version (for lineage, NB-024). `knots_api_kernel_calls_total{source,outcome}` counts the calls. Log lines carry kernel ids, call ids, query kinds, counts and codes, never params or records.

**The lakehouse.** `ConnectorLoader.optional()` returns the optional products for `content` (the `ActiveConnector`) and `notebooks` (its bridge); the demo wiring registers them for hunts (a contract change of `vibesoar_api.demo`, NB-022's report). Hunt templates stay those of the definition version (`active_version`).

## How to use it

```python
from vibesoar_api import connector_runtime

loader = connector_runtime.ConnectorLoader.from_settings(secrets)  # content by default
connectors = loader.suite()  # MockSuite order; ActiveConnector per content product
connector_runtime.activate(loader)
connector_runtime.active_version("defender-endpoint")  # the loaded DefinitionVersion or None
await connector_runtime.planned_version(session, "defender-endpoint", "endpoint.isolate")
loader.optional()  # the lakehouse with content and notebooks, [] for the baselines
```

`planned_version(session, connector_id, action_id)` is what the API's action request (`actions_api.service.request_run`) records as `plannedConnectorVersion` (NB-050b): under `notebooks` the PROD version of the action's Act notebook when one is in PROD (`PlannedVersion(chain, version)`, the chain `<capability>--act-<source>-<action>`), the version that executes the run in the worker (NB-050); otherwise `active_version(connector_id)` with the connector id as its chain, `None` for a code connector. The lookup is `act_versions.py`, the same file byte for byte as `vibesoar_worker.connectors.act_versions`, so the API and the worker plan a run on the same version. It reads ids, versions and statuses of `connector_versions` and `connector_activations` in the request's transaction, never a compiled value.
