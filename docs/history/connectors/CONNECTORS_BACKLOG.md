# KNOTS connectors backlog: connectors and actions as versioned content

Sixth backlog, after `VIBESOAR_BACKLOG.md`, `KNOTS_BACKLOG.md`, `LIVE_BACKLOG.md`, `SIMPLE_BACKLOG.md`, `GAPS_BACKLOG.md` and `CONFIG_BACKLOG.md`. `CLAUDE.md`, the NFRs and the earlier decisions still apply; where this file disagrees with them, this file wins. The design is [ADR 0018](../../adr/0018-connectors-and-actions-as-versioned-content.md) (status proposed). **Nothing here starts before the user has accepted the ADR and answered or confirmed its open decisions** (section 1, defaults K1 to K18). Run state will live in `CONNECTORS_PROGRESS.md`.

Why, from the user (2026-11-02): they read the Defender XDR flow and could not find the code that fetches the Defender data. They consider that fetch code and the action scripts user content, like flows, and want them in the UI with the same life cycle. The bank's controls must hold:

- credentials never reachable from content;
- egress only to the configured instance;
- the action guardrails (risk class, dry run, blast radius, four-eyes, idempotency, canaries and `testing` items only ever dry run) in code;
- four-eyes on every change, the owner team on every action change, a reviewable diff, tests of the effects, a bounded rollback, evidence.

## 0. How the run works

The run follows `scripts/orchestration/README.md` and `AGENT_BRIEF.md`, as in the GAPS and CONFIG runs:

- one worktree and one agent per issue (`.worktrees/<branch>`), at most 4 agents at a time on this PC;
- merges one at a time with `scripts/orchestration/mergeseq.sh`;
- at most 3 attempts per issue;
- push only to `origin` and to the bare repository on knots-test, never a force push;
- never weaken a test, an acceptance criterion or a security rule; no real names, customers or credentials;
- agents never touch a stack they did not start.

**Order against `CONFIG_BACKLOG.md` (K11).** Waves N0 and N1 (CN-001 to CN-014) change no behaviour and may start once ADR 0018 is accepted. Wave N2 and later start after CONFIG's CF-020 and CF-021 are merged: they reuse `ContentRepository.read_path`, the change work item (C7), the owner group `ciso-office` (CF-001) and the activation and load pattern.

**Isolated stacks.** Only the issues that need a running stack get a slot. Slot k uses:

- compose project `knots-cn-k`;
- `E2E_IMAGE_TAG=cn-k`;
- the env file `var/isolated-cn-k.env`;
- the GAPS ports shifted by (20 + k) × 100, so they never collide with a GAPS or CONFIG slot (`e2e/stack/README.md`, "The isolated stack").

| Slot | Issue |
| --- | --- |
| 1 | CN-021 |
| 2 | CN-022 |
| 3 | CN-024 |
| 4 | CN-030 |
| 5 | CN-031 |
| 6 | CN-040 |

**Frozen paths.** Contracts (`packages/contracts*`), migrations, the API kernel and the policy are frozen unless an issue owns them. A needed change goes into the agent's report under "Contract change needed", and the orchestrator applies it as a `[CONTRACT]` commit.

**The one rule of this backlog.** Until CN-021's cut-over, no issue may change a byte that any connector sends. The golden wire log (CN-013) is the proof. After the cut-over, a connector changes only through a promoted version (CN-031's demo changes are the first).

**Migration number.** `CONFIG_BACKLOG.md` CF-001 names `0018_config.py`, but GP-011 already took `0018_topology_counts.py`. CF-001 will take the next free number, and CN-001 takes the one after it.

## 1. Decisions (accepted by the user on 2026-11-02 as recommended; they are ADR 0018's decisions)

| # | Decision | Default |
| --- | --- | --- |
| K1 | Declarative or code | Reads (`health`, events, inventory, queries) **declarative only**. Actions declarative by default; a **sandboxed Python script** for multi-step actions. Both can only call the named requests of their definition, through the broker. Fallback: declarative only |
| K2 | Action contract | **Action and query kinds stay code** (params model, targets, risk floor, blast-radius ceiling, dry run, write budget). No custom kinds in version 1; later with floor `high`, blast radius at most 5, dry run required |
| K3 | Tier 0 | `cyberark`, `entra-pim` and the JIT path (ADR 0005) **stay code connectors** in version 1 |
| K4 | Where content runs | Definitions are interpreted by code in the API and the worker; scripts only in the worker's sandbox, never in the API |
| K5 | Who approves | Always a second `platform_admin` (not the author, a contributor since PROD or the deployer). When an action, an effect, a risk class, a blast radius or a script changes, also an `approver` of `VIBESOAR_CONFIG_OWNER_GROUP` (demo `ciso-office`, `sbrunner`). Read-only changes: the second admin alone. Owner teams per capability later |
| K6 | Native dry runs | Only with the purity proof in a TEST tenant, listed in the gate; otherwise a dry run sends reads only. The baseline needs it (the mock world's dry run is a `POST`) |
| K7 | Shadow | Changed reads: at least 3 reviewed read shadow polls, the shadow on at most every 4th PROD poll (at most 25 % more reads). Declarative actions: plan shadow. Scripts: no shadow, generated checks and scenarios instead |
| K8 | Where the content lives | The flows repository (`VIBESOAR_FLOWS_REPOSITORY`; demo `var/flows-repo`), folder `connectors/<id>/`, the same author mapping; GitLab with verified pushers before production |
| K9 | Connector instances | ADR 0017's `connectors` domain (CF-053), run before any bank uses content connectors outside the demo. Until then `vibesoar_worker.connectors.instances` derives today's single mock world instance from env |
| K10 | Egress | Required deployment allowlist `VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST` (host names and CIDRs), the resolved-address check with a pinned connection, and a network egress firewall per worker in the runbook |
| K11 | Order | N0 and N1 after ADR 0018 is accepted; N2 and later after CONFIG's CF-020 and CF-021 |
| K12 | Scripts | Python in the flow sandbox (`knots.sandbox`), SDK `knots.connector`, replayed synthetic responses, 100 % line coverage, a pure standard library allowlist, one script per action |
| K13 | Products the mock world does not model | Not promotable in version 1. Later: TEST instances against a vendor's sandbox tenant (CF-053), with read-back checks |
| K14 | Dependencies with playbooks and automations | Refuse the promotion (`action_in_use`, `automation_risk_raised`); never switch rules off automatically |
| K15 | Change work item (since BD-001: a justification, see the note below) | Required, as C7: an open `SVC-REQ` named at deploy-test, one system note per step after that |
| K16 | The first real changes | `defender-xdr` v2 (native Graph mapping, mock world native mode) by `admin1`, promoted by `admin2` after the read shadow; then `endpoint.isolate` v2 as a script (look up, then isolate) with owner approval by `sbrunner` |
| K17 | Rights for `connector.*` | In the policy tables now (CN-001); in the RBAC document after CF-011, with guardrail G18 (mutating `connector.*` only for the `admin` kind) |
| K18 | Emergency stop | Any `platform_admin` or `soc_lead` stops an instance at once, with a reason, a banner and a system note; resuming needs a second person |

> **Note (BD-001, 2026-11-03, the user's decision):** as C7 of `CONFIG_BACKLOG.md`, K15 is a **mandatory justification** instead of a change work item: plain text, trimmed, 20 to 2000 characters, no control characters, given at deploy-test and promotion (`justification` on `ConnectorDeploy`, `ConnectorPromote` and `connector_versions`, migration 0022). The gate check `change_item` is `justification` (refusal `justification_missing`). No work item is read, created or noted, the emergency stop and resume included: each step writes one audit record, carrying the justification, and no activity entry. Where the issues below say "change work item", read "justification"; ADR 0018 has the amendment.

## 2. Glossary additions

- **Connector definition**: the content that says how one product is called (`connectors/<id>/connector.yaml`, optional scripts, tests, scenarios).
- **Action kind, query kind**: the contract of an action or query in code (`vibesoar_connector_sdk.kinds`): params model, targets, risk floor, blast-radius ceiling, dry-run modes, write budget, result model.
- **Connector instance**: where a product runs: base URL, tenant, secret references, enabled (configuration, CF-053).
- **Named request**: one request a definition declares, with method, path template, effect (`read` or `write`), paging and response; the only thing content can ask the broker to send.
- **Broker**: the code that turns a named request into one HTTP call for one instance and enforces CG1 to CG14 (`vibesoar_connector_sdk.broker`).
- **Script**: sandboxed Python that implements one action by calling named requests.
- **Purity check**: a generated test proving in a TEST tenant that a read or a native dry run changes nothing.
- **Target confinement**: a generated test proving that an action changes only objects among its targets.
- **Read shadow, plan shadow**: a candidate's reads compared with PROD's by id, counts only; a candidate's rendered action requests compared with PROD's without sending them.
- **Golden wire log**: every HTTP request of the remote suite (method, path, sorted query, header names, body hash), recorded for the code and the content implementation; equal byte for byte.

## 3. Issues

Every issue: the acceptance criteria below plus the global definition of done (`CLAUDE.md`). "Owns" includes the module's tests. Reports, logs and API answers carry ids, counts, request names, schema paths, expectation ids and field names, never record values, rendered paths, query strings or bodies.

### CN-001 Contracts, migration, policy (wave N0)

- **Owns:**
  - `packages/contracts/` and `packages/contracts-ts/` (regenerate);
  - one new migration `packages/db/src/vibesoar_db/migrations/versions/00NN_connector_content.py` (the next free number after CF-001's) and `packages/db/src/vibesoar_db/models.py`;
  - `packages/policy/src/vibesoar_policy/engine.py` (only the `connector.*` rows), `packages/policy/src/vibesoar_policy/connectors.py` (new);
  - `apps/api/tests/test_contract_routes.py` (`PENDING_ROUTES`);
  - `docs/adr/0018-*` (status accepted, with the user's answers);
  - `docs/glossary.md`.
- **Tasks**
  - [ ] **Contracts** (`vibesoar_contracts.connector_content`):
    - `ConnectorDefinitionSummary`, `ConnectorVersion` (fields as in ADR 0018 section 8, `connector_versions`), `ConnectorCheck`, `ConnectorTestRun`, `ConnectorScenarioRun`, `ConnectorShadowRun` (counts, request names, field names only);
    - `ConnectorPromotionGate` (checks `schema`, `kinds`, `guardrails`, `replay`, `read_purity`, `scenarios`, `shadow`, `dependencies`, `owner_approval`, `four_eyes`, `change_item`);
    - `ConnectorDeploy` (with `changeTicketId`), `ConnectorPromote`, `ConnectorRollback`, `ConnectorStop`, `ConnectorEvidence`, `ConnectorAsOf`, `ConnectorActionDetail`;
    - the routes of ADR 0018 section 8, every one in `PENDING_ROUTES`;
    - `ApprovalSubjectType` gains `connector_version`; `ActionRun` gains `connectorVersion`, `plannedConnectorVersion`, `implementation`.
  - [ ] **Migration:**
    - `connector_versions` (content columns insert-only, status state machine; both triggers), `connector_checks`, `connector_test_runs`, `connector_scenario_runs`, `connector_shadow_runs`, `connector_activations` (append-only), `connector_loads`;
    - `action_runs.connector_version`, `planned_connector_version`, `implementation`, `content_sha256` (nullable; `null` means code).

    Grants for `app_rw` follow the triggers. RLS: none of these tables holds business data, and the routes gate them; `action_runs` keeps its RLS.
  - [ ] **Policy:** the `connector.*` actions of ADR 0018 section 8 in `engine.RULES` (K17); `vibesoar_policy.connectors`: `connector_promotion_allowed(subject, facts)` with every check and its evidence, `connector_rollback_allowed`, `owner_approval_required(diff_summary)`, `resume_allowed` (not the person who stopped). Pure, like `promotion_allowed`.
- **Acceptance criteria**
  - [ ] `openapi.json` and the generated client are up to date; every new schema has a valid and an invalid fixture test
  - [ ] Migration up and down on a scratch database; `app_rw` cannot update a content column of `connector_versions` or any row of `connector_activations` (tests)
  - [ ] Policy tests: the author, a contributor and the deployer cannot promote; an action change without owner approval is refused; a read-only change needs none; rollback refused when not degraded, not the immediate predecessor or `restorePrevious: blocked`; an auditor reads and cannot mutate; no other behaviour changes: the full `make check` passes unchanged

### CN-010 Action and query kinds in code (wave N1a, no behaviour change)

- **Owns:**
  - `packages/connector-sdk/src/vibesoar_connector_sdk/kinds/` (new) and `packages/connector-sdk/src/vibesoar_connector_sdk/plan.py` (new: the compiled request model);
  - `packages/connectors-mock/src/vibesoar_connectors_mock/*.py` (only: params and query models imported from `kinds`, specs built from kinds);
  - `packages/connector-sdk/tests/golden/actions-2026-11.json` (new).
- **Tasks**
  - [ ] **The kinds:** `ActionKind` (id, capability, params model, risk floor, blast-radius ceiling, dry-run modes, `writesPerTarget`, timeout ceiling, `tier0`) and `QueryKind` (params model, result item model where KNOTS code consumes the result: the enrichment sections, `firewall/gateway.py`, JIT). Today's 29 actions and 31 query kinds, their params models and validators moved **verbatim** (`IsolateParams`, `BlockIocParams._value_matches_type`, ...); `pam.*` and `pim.*` marked `tier0`.
  - [ ] `ActionSpec.from_kind(kind, connector_id, *, risk_class=None, blast_radius_limit=None, timeout_seconds=None)` refuses a risk below the floor, a limit above the ceiling, a timeout above the ceiling.
  - [ ] **`plan.py`:** frozen types the compiler (CN-011) produces and the broker (CN-012) consumes: `Effect`, `Method`, `Template` (literal parts and placeholders with a `Filter` from a closed enum), `RequestSpec`, `Envelope`, `PagingStrategy` (closed enum: `none`, `next_link`, `skip_top`), `RecordMapping` (JSON pointers, constants, `from`/`drop`), `IdempotencyCarriage`, `DryRunMode`, `ActionImplementation` (request, `forEach`, or script reference with `uses`), `CompiledDefinition`. No behaviour; types and validation only.
  - [ ] The golden snapshot: canonical JSON of `catalog.definitions()` of the full mock suite, written by a script in the same commit.
- **Acceptance criteria**
  - [ ] Every existing test of `packages/connector-sdk/tests`, `packages/connectors-mock/tests`, `apps/worker/tests/actions` and `apps/worker/tests/playbooks` passes **unchanged**; the catalog equals the golden snapshot byte for byte
  - [ ] Tests: a spec below a kind's floor, above its blast ceiling or above its timeout ceiling is refused; a `tier0` kind refuses a non-code implementation flag

### CN-011 Definition schema, compiler and guardrail suite (wave N1b)

- **Owns:** `packages/connector-sdk/src/vibesoar_connector_sdk/content/` (new: schema, safe loader, compiler, guardrail suite, `README.md`) and its tests
- **Tasks**
  - [ ] **The schema** (Pydantic, strict, camelCase) of `connector.yaml` exactly as in ADR 0018 section 4: manifest, `auth` (scheme enum, slot), `headers`, `source` and `connector` blocks, `requests`, `actions`, `queries`, `limits`:
    - a safe YAML loader that refuses anchors, aliases, tags and duplicate keys;
    - at most 256 KiB per definition, 64 KiB per script, 2 MiB per folder;
    - unknown keys refused; every refusal names a schema path.
  - [ ] **The compiler:** documents → `CompiledDefinition` (CN-010's types), plus a canonical JSON and its SHA-256. Templates parsed into literal parts and placeholders; every placeholder checked against the allowed roots for its position (CG4); a path placeholder without `segment` is refused.
  - [ ] **The contract check** against the kinds (CG10): known kind, risk at or above the floor, blast radius at or below the ceiling, dry-run mode allowed, `tier0` refused (CG19), a script's `uses` naming declared requests only.
  - [ ] **The guardrail suite:** one function per static guardrail (CG1 schemes and slots, CG3 path templates, CG4 inputs and header allowlist, CG5 limits as ceilings, CG7 a non-`GET` read marked as needing the purity proof, CG10, CG19), called by the compiler and the loader. Refusal reasons are a closed catalog.
  - [ ] **The structural diff** of two compiled definitions: requests added, removed, changed (method, path template, effect, paging, response), mappings per field, actions (implementation, risk, blast radius, dry-run mode, script hash), limits; each line `wider`, `narrower` or `both`; `reads_changed`, `actions_changed`, `owner_approval_required` (the input of `vibesoar_policy.connectors`).
- **Acceptance criteria**
  - [ ] For each guardrail a definition that breaks it is refused with its path (for example `requests.alerts.path` with `..`, `headers.Authorization`, `auth.scheme: api_key_query`, `limits.pageSize: 5000`, `connector.actions.endpoint.isolate.riskClass: low`, `requests.x.query.q` with `{{ secrets.token }}`, a `pam.checkout_account` implementation)
  - [ ] YAML tricks are refused: an anchor, an alias, a tag, a duplicate key, 300 KiB, a Unicode look-alike action id (tests)
  - [ ] The diff marks a changed effect, a raised risk, a lowered blast radius and a changed script as `owner_approval_required`, and a changed read mapping as read-only (tests)

### CN-012 The broker and the declarative connector (wave N1b, parallel to CN-011)

- **Owns:**
  - `packages/connector-sdk/src/vibesoar_connector_sdk/broker/` (new: `RequestBroker`, egress policy, auth schemes, template rendering and filters, paging strategies, mapping engine, `DeclarativeConnector`, `BrokerChannel` server side, `README.md`);
  - `packages/connector-sdk/src/vibesoar_connector_sdk/http.py` (additive: an auth hook next to `token_ref`, pinned resolution and the peer address check; today's callers unchanged).
- **Tasks**
  - [ ] **`RequestBroker(instance, compiled, secrets, transport)`:** one per instance; renders a named request with the closed filter set; enforces CG2 to CG7 and CG12 to CG14 on every call: path below the base path, next links (generalised `_next`), header allowlist, read mode (`write_in_read_mode`), write budget (`write_budget_exceeded`), `testing` runs dry only; attaches the idempotency key where the definition says; resolves the slot through the `SecretsProvider` and attaches the value (`bearer`, `api_key_header`, `oauth2_client_credentials` with an in-memory token cache, the token URL from the instance only); redacts every response before returning it; logs connector, request name, effect, status, duration, error code only.
  - [ ] **Egress (CG2):** `EgressPolicy` from `VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST` (required when `VIBESOAR_ENVIRONMENT=production`; demo default: `mock-world`, loopback); resolve, check every address against the denied ranges (loopback, link-local and `169.254.169.254`, the configured KNOTS service networks) unless allowlisted, pin the connection to the checked address.
  - [ ] **`DeclarativeConnector`:** the `Connector` protocol on a compiled definition and a broker: `describe` from the manifest and the kinds; `health`, `fetch_events`, `fetch_inventory`, `query` through the paging strategies and the mapping engine; `execute` through the request or `forEach`, with `native` or `preview` dry runs. Always called through `ConnectorRunner` (unchanged).
- **Acceptance criteria**
  - [ ] Tests with `httpx.MockTransport`: a next link to another host, another path or with an unknown parameter is refused; a rendered `..` or `%2f` is refused; a DNS answer of `127.0.0.1` or `169.254.169.254` for an allowlisted name is refused (`egress_denied`); a redirect is not followed
  - [ ] A dry run, a query and a shadow cannot send a write; the write budget stops the `n+1`th write; a `testing` run cannot write (tests)
  - [ ] A product that echoes the token in a body, a header value or an error code never gets it to the caller, a log line or an exception message (tests with `leak_secret`); the token never appears in `repr` of any broker object

### CN-013 The baseline definitions and the equivalence proof (wave N1c)

- **Owns:**
  - `connectors/` (new, repository root, like `flows/`: the 17 baseline definitions and `connectors/README.md`);
  - `scripts/connector_baseline.py` (new: writes the baseline from `wire.py` once, and the comparison used by the test);
  - `packages/connectors-mock/tests/remote/test_content_equivalence.py` (new) and `packages/connectors-mock/tests/remote/golden/` (new: the golden wire log);
  - `.gitlab-ci.yml` (the job `connectors:content-equivalence`).
- **Tasks**
  - [ ] **The 17 definitions** (the 20 products of `wire.py` without `cyberark`, `entra-pim` and `portal`), each reproducing its profile: base paths, resources, envelopes, the tenant header, `<id>/api-token` as slot `api-token`, `since`/`top` and next-link paging, `@knots.event` and `@knots.entity` mappings, `POST /query/{kind}` with `@knots.truncated`, `POST /actions/{id}` with `parametersType`, `dryRun: { native: /dryRun }` and the `Idempotency-Key` header. `defender-office` has both blocks.
  - [ ] **The golden wire log:** a recording transport captures every request of the remote suite's cases as method, path, sorted query, header names and body SHA-256, for `RemoteConnector` and for `DeclarativeConnector(baseline)`.
  - [ ] **The equivalence module** runs the cases of `packages/connectors-mock/tests/remote/` through both implementations; the existing modules stay untouched.
  - [ ] **CI:** `connectors:content-equivalence` runs `apps/worker/tests/{actions,playbooks,signal_intake,flow_runs,enrichment,detection,inventory}` and `apps/api/tests/{actions_api,firewall,topology}` with `VIBESOAR_CONNECTOR_SOURCE=content-baseline` (works once CN-014 is merged; the job is allowed to be skipped until then, never to fail silently).
- **Acceptance criteria**
  - [ ] Both wire logs are byte for byte equal and equal to the committed golden log; every definition compiles and passes the guardrail suite; a test compares every definition with its `wire.py` profile
  - [ ] All data fictional (`test_fictional_data.py` style check over `connectors/`)

### CN-014 One loader in every process (wave N1c, parallel to CN-013)

- **Owns:**
  - `apps/worker/src/vibesoar_worker/connectors/` (new: `instances.py`, the env-derived instance resolver of K9; `loader.py`, which builds the connectors for `VIBESOAR_CONNECTOR_SOURCE=code|content-baseline`; `README.md`);
  - `apps/api/src/vibesoar_api/connector_runtime/` (new: the same for the API, definitions only, never scripts, K4);
  - the wiring only, in `apps/worker/src/vibesoar_worker/demo/__init__.py`, `apps/worker/src/vibesoar_worker/signals/runtime.py` (source construction) and `apps/api/src/vibesoar_api/demo/__init__.py`;
  - `apps/worker/src/vibesoar_worker/actions/service.py` (only: `connector_version`, `planned_connector_version` and `implementation` on runs and their events).
- **Tasks**
  - [ ] **The instance resolver:** today's single mock world instance (`VIBESOAR_MOCK_WORLD_URL`, tenant `prod`, slot `api-token` → `<id>/api-token`); the code tier-0 connectors and `portal` stay on the code path.
  - [ ] **The loader:** `code` (default: today's objects) or `content-baseline` (`DeclarativeConnector` with the packaged baseline); registered with every existing runtime factory (actions, detection, enrichment, inventory, UEBA, signal intake, API catalog and firewall).
  - [ ] **Action runs:** record the definition version at request and at execution (`null` for code), `implementation`; the outbox events carry them (CG16).
- **Acceptance criteria**
  - [ ] The test suites named in CN-013's CI job pass with both sources; no existing test is changed
  - [ ] With `content-baseline` on the isolated stack of a later issue the demo reset is unchanged (checked in CN-024); `/readyz` unchanged

### CN-020 The connector life cycle in the API (wave N2)

- **Owns:**
  - `apps/api/src/vibesoar_api/connector_content/` (new: routes of ADR 0018 section 8, sync, validation queueing, deploy, owner approval, promote, degraded, rollback, emergency stop and resume, evidence, as-of, `cli.py` for `vs-connectors check|activate|stop`);
  - `apps/api/pyproject.toml` (only the `vs-connectors` script entry).
- **Tasks**
  - [ ] **Sync and validation:** commits touching `connectors/<id>/` by mapped authors (`VIBESOAR_FLOWS_AUTHOR_DOMAINS`), read through `ContentRepository.read_path` (CF-020); files hashed at the commit; compile, contract check, guardrail suite and replay tests queued to the worker (CN-022, CN-023) → `validated` or `invalid` with paths and test ids; a removed author scenario is refused (`scenario_removed`, as ADR 0015).
  - [ ] **Deploy to TEST** with the change work item (K15); **owner approval** (K5) bound to the version and its hashes; **promote** through `connector_promotion_allowed`, with the files hashed again; **dependencies** (CG20): `action_in_use` against PROD playbooks (`PlaybookLibrary.check`), `automation_risk_raised` against switched-on automation rules; **mark degraded** and **rollback** as ADR 0018 section 5.
  - [ ] **Emergency stop and resume** (K18): one activation row each; resume refused for the person who stopped.
  - [ ] **Baseline activation** on first start without activations (`connector.baseline_activated`); a release's kind change becomes a proposed version (`connector.upgrade_proposed`); `vs-connectors check` compiles every PROD definition against the code.
  - [ ] **Audit and activity:** one audit record per mutating route; from deploy-test on, one system note on the change work item (the texts in `vibesoar_api.activity.notes` through the orchestrator if needed).
  - [ ] **Break-glass** `vs-connectors activate` and `stop` with a signed checkpoint and the banner flag.
- **Acceptance criteria**
  - [ ] API tests (a temporary git repository per test): the author, a contributor and the deployer cannot promote (`own_commit`, `contributor`, `deployer`); an action change without owner approval is refused (`owner_approval_missing`); a read-only change passes without it; a missing change item, a hash mismatch, a failed scenario, a missing purity proof and a shadow below K7 are refused
  - [ ] A promotion that removes `endpoint.isolate` while `credential-stealer-response` is in PROD is refused (`action_in_use`); one that raises `mail.purge` above an enabled rule's `maxRiskClass` is refused (`automation_risk_raised`)
  - [ ] Rollback refused as in CN-001's policy tests, allowed otherwise and audited; every mutating route writes exactly one audit record, and from deploy-test on one system note (tests)
  - [ ] Every answer carries no secret, no reference value, no rendered path and no response content (a test over every route and role)

### CN-021 Activation in every process, shadow and the cut-over (wave N2, slot 1)

- **Owns:**
  - `apps/worker/src/vibesoar_worker/connectors/activation.py` and `shadow.py` (new);
  - `apps/api/src/vibesoar_api/connector_runtime/activation.py` (new);
  - `apps/worker/src/vibesoar_worker/signals/intake.py` (only the read shadow hook) and `apps/worker/src/vibesoar_worker/actions/service.py` (only the plan shadow hook);
  - `apps/worker/src/vibesoar_worker/health.py` and `apps/api/src/vibesoar_api/health.py` (only the `connectors` part of `/readyz`);
  - `packages/connectors-mock/src/vibesoar_connectors_mock/remote/client.py` and `remote/__init__.py` (the cut-over: the client half deleted, the server half of `wire.py` kept).
- **Tasks**
  - [ ] **The loader of active versions:** polls `connector_activations` at most every 5 s; loads the compiled value, checks its hash against the hash in the audit record of its promotion, runs the guardrail suite and the replay tests in the process, then swaps behind the runner; a call in progress finishes on its version. On failure: keep the old version, `connector.load_refused`, the version `degraded`. With no loadable version for a connector: not called, its sections `unavailable`, `/readyz` reports `connector_unavailable:<id>` (CG18). `connector_loads` with a heartbeat; metric `knots_connector_version_info{connector,version}`.
  - [ ] **Read shadow:** while a version that changes a read is `in_test`, at most every 4th PROD poll of that source is also read with the candidate's broker in read mode; items compared by id (`same`, `changed` with field names, `new`, `missing`) in the worker, then dropped; counts per poll to `connector_shadow_runs`. A candidate error counts as `error` and never affects the PROD poll.
  - [ ] **Plan shadow:** for every PROD run of a declaratively changed action, the candidate's requests are rendered, never sent; counts by request name and differing part.
  - [ ] **The cut-over:** `VIBESOAR_CONNECTOR_SOURCE` defaults to `content`; the client half of `remote/` is deleted; the golden wire log stays.
- **Acceptance criteria**
  - [ ] Two worker processes and the API on the isolated stack switch within 10 s of a promotion; a tampered `compiled` value (SQL as the owner, in the test) is refused and the version marked degraded
  - [ ] Read shadow of an unchanged candidate reports 100 % `same`; a candidate whose mapping changes `id` reports `new` and `missing`; the product sees at most 25 % more reads (counted at the mock world)
  - [ ] After the cut-over the golden wire log still equals; the full `make check` passes; a demo reset on the isolated stack is unchanged

### CN-022 Scenario harness and generated checks for connectors (wave N2, slot 2)

- **Owns:**
  - `apps/worker/src/vibesoar_worker/connectors/scenarios.py` and `replay.py` (new);
  - `packages/knots-sdk/src/knots/connector_scenario.py` (new: the scenario format);
  - `apps/mockworld/` (additive: `GET /_world/tenants/{id}/digest`, per-object hashes by object id, never values; scenario token only, own tenants only);
  - `packages/connectors-mock/src/vibesoar_connectors_mock/remote/admin.py` (the digest client);
  - the `Makefile` targets `connectors-test` and `check` (adds `connectors-test`).
- **Tasks**
  - [ ] **Replay tests:** every request rendered against the kinds' example params (`examples.EXAMPLE_ACTION_PARAMS`, `EXAMPLE_QUERIES`) and answered from `connectors/<id>/fixtures/`; every mapping applied and validated; results are test ids and reasons.
  - [ ] **Generated checks** in a fresh TEST tenant, in the scenario child (`flows/confine.py`): purity of every non-`GET` read and every native dry run (digest before and after equal); target confinement (changed object ids ⊆ targets); the same idempotency key twice acts once; error mapping for 4xx, 429, 5xx, timeout and a malformed body (fault injection of the mock world).
  - [ ] **Author scenarios** (`connectors/<id>/scenarios/*.yaml`): steps (fetch, query, action with `dryRun` and `idempotencyKey`), expectations (`count`, `ids`, `kinds`, `status`, `worldChanged`, `changed`), failures naming the expectation, a reason (`missing`, `unexpected`, `mismatch`, `timeout`) and field names only.
  - [ ] `make connectors-test` runs replay tests and generated checks for every definition in the working tree, as the sync and CI do.
- **Acceptance criteria**
  - [ ] A definition whose `query` request writes (a test mock route that changes state) fails `read_purity`; a native dry run that acts fails it; an action that also changes a non-target fails target confinement (tests)
  - [ ] The digest route answers 403 for a connector token and for PROD with the scenario token; it returns no value (tests)
  - [ ] Every baseline definition passes; the harness writes nothing to PROD tables but its run rows (a test counts PROD rows)

### CN-023 Action scripts in the sandbox (wave N2)

- **Owns:**
  - `packages/knots-sdk/src/knots/connector/` (new: `ActionContext`, `Refused`, `Unavailable`, the channel client, `testing.ReplayBroker`, `README.md`);
  - `packages/knots-sdk/src/knots/sandbox.py` (only a mode `action` with the run mode's confinement);
  - `apps/worker/src/vibesoar_worker/connectors/scripts.py` (new: starts a script in the sandbox, bridges `BrokerChannel` calls to the run's broker, runs script tests with coverage);
  - `infra/notebooks/` (only a template connector with a script and its test).
- **Tasks**
  - [ ] **The SDK:** `ctx.params`, `ctx.dry_run`, `ctx.request(name, **params)` (only names in `uses`), `ctx.entity_key`, `ctx.wait(seconds)` (bounded by the action's timeout), `ctx.result(targets, message, data)`; `Refused(code)` and `Unavailable(code)` with codes from a catalog; nothing else.
  - [ ] **The sandbox:** the flow sandbox (Landlock ABI 6, seccomp, empty environment, rlimits); an import allowlist (`knots.connector`, pure standard library modules); the channel carries request names and params out, redacted responses back; the result is validated as `ExecutionResult`; the error summary is type, line and code.
  - [ ] **Script tests:** `actions/test_<action>.py` with `ReplayBroker` and `fixtures/`, run in the sandbox with line coverage over the script; 100 % required (`# pragma: no cover` not honoured).
- **Acceptance criteria**
  - [ ] A script cannot open an IP socket, read the secrets file, `/proc`, the repository or an environment variable, start a process or import a module outside the allowlist; it fails closed without Landlock ABI 6 (tests, as `test_sandbox.py`)
  - [ ] A script that calls a request not in `uses`, writes in a dry run or exceeds the write budget is stopped with the code; a script that loops is killed at its timeout and the run fails, the worker keeps running (tests)
  - [ ] No value of the request or response reaches a log, the run record or the error summary (tests)

### CN-024 Demo content, canaries and the demo reset (wave N2, slot 3; starts as the first N2 issue finishes)

- **Owns:**
  - `connectors/*/scenarios/` and `connectors/*/fixtures/` (new; at least one positive and one negative scenario per definition with actions, one per source);
  - `scripts/demo_connectors.py` (new) and `scripts/demo_connectors/` (new: the v2 documents of K16, used by CN-031);
  - `scripts/demo_reset.sh` (one step `connectors`, after `flows`);
  - the `Makefile` target `demo-connectors`;
  - `apps/worker/src/vibesoar_worker/canary/` (only: action dry-run canaries generated from the kinds with canary entities, and the canary run after a connector promotion or rollback).
- **Tasks**
  - [ ] **Scenarios and fixtures** in the bank's words, each with a `why`; synthetic data only.
  - [ ] **`demo_connectors.py`:** commits `connectors/` to `var/flows-repo` as `admin1`; sync; the baseline activation; nothing else (the changes are CN-031).
  - [ ] **Canaries:** after a promotion or rollback, the canaries of every flow whose source the definition serves, and one dry-run canary per action on a canary entity; a failure marks the version degraded.
- **Acceptance criteria**
  - [ ] `make connectors-test` passes for every definition with the new scenarios
  - [ ] After a live reset on the isolated stack, Admin → Connectors (API) shows the 17 definitions in PROD at version 1; the e2e suite and `demo-play` are unchanged; every action canary ran as a dry run (the mock world digest of PROD unchanged by canaries)

### CN-030 UI: Admin → Connectors (wave N3, slot 4)

- **Owns:** `apps/web/src/connectors/` (new: pages and routes under Admin), `apps/web/src/admin/` (only the menu entry and the topology panel's "Open connector" link), `apps/web/src/flows/` (only the input link on the flow page), `apps/web/src/i18n/` (the new keys)
- **Tasks**
  - [ ] **The list and the connector page** of ADR 0018 section 7: overview, "how KNOTS calls it" (each named request as a table with effect and paging, the mapping per field, the YAML read only), versions, structural and text diff (wider and narrower in theme tokens), tests, shadow, the promotion gate with the confirmations and `restorePrevious`, owner approval, mark degraded, rollback, emergency stop and resume, evidence for auditors.
  - [ ] **The action page:** the kind's contract, the implementation (request or script as text with its test and coverage), effective risk and blast radius, the playbooks and rules using it, run counts.
  - [ ] **The flow page** names its input connector and request with a link; **the topology panel** gets "Open connector" (same roles as "Open flow", the id checked with the id pattern before it becomes a link).
  - [ ] No secret, reference value or base URL path beyond the host is ever rendered; a slot shows as "mapped".
- **Acceptance criteria**
  - [ ] Vitest for every page, a11y tests, all strings in the catalog, responses validated with the generated zod schemas; the auditor sees no mutating control; the SOC lead sees mark degraded and stop only
  - [ ] On the isolated stack: the flow page of `defender-xdr` links to its connector, which shows `GET …/alerts_v2` with next-link paging; the gate refuses `admin1` for its own version with the reason shown

### CN-031 Mock world native mode and the first real changes (wave N3, slot 5)

- **Owns:**
  - `apps/mockworld/` (additive: a per-tenant `native` switch that serves `defender-xdr` alerts without the `@knots.event` annotation; Defender for Endpoint routes in the real shape, `GET /mde/api/machines?$filter=computerDnsName eq '…'` and `POST /mde/api/machines/{id}/isolate`, backed by the same mock);
  - `packages/connectors-mock/src/vibesoar_connectors_mock/remote/wire.py` (server side only: the native switch);
  - `scripts/demo_connectors/` and `scripts/demo_connectors.py` (the v2 steps);
  - `e2e/operators/` (the demo change's steps).
- **Tasks**
  - [ ] **`defender-xdr` v2** (K16): the native mapping of ADR 0018 section 4, committed by `admin1` with an `SVC-REQ` as change item, deployed to TEST, read shadow running against the native PROD tenant; `admin2` promotes in the demo.
  - [ ] **`endpoint.isolate` v2** as the script of ADR 0018 section 4, with its test at 100 %, its fixtures and scenarios; `sbrunner` approves as owner; `admin2` promotes.
  - [ ] The flow's equivalence test (`apps/worker/tests/flow_runs/test_equivalence.py`) gives the same signals from native records.
- **Acceptance criteria**
  - [ ] The read shadow of v2 reports only `same` (the event ids are equal), and after its promotion the Defender XDR canary passes and the sources dashboard counts are unchanged
  - [ ] `endpoint.isolate` v2 passes the generated checks (purity of its dry run, target confinement); on `SEC-INC-48213`'s laptop it isolates exactly that machine; a host name that matches two machines is refused with `device_not_unique`

### CN-040 End to end, security review, threat model (wave N4, slot 6)

- **Owns:**
  - `e2e/tests/` (new spec files);
  - `docs/threat-model.md` (a new section 15 "Connectors and actions as content", rows CN-T1 to CN-T18 from ADR 0018);
  - `docs/runbook.md` (a new section "Connectors as content": the egress allowlist and an egress firewall per worker, least-privilege API permissions per instance, the emergency stop, break-glass `vs-connectors`);
  - `docs/customer-demos.md` and `docs/demo-script.md` (one demo step);
  - `CONNECTORS_SUMMARY.md`.
- **Tasks**
  - [ ] **e2e:**
    - the user's question answered in the UI: flow `defender-xdr` → its connector → `GET …/alerts_v2`;
    - the life cycle of `defender-xdr` v2: `admin1` deploys with `SVC-REQ`, the read shadow shows `same`, `admin2` promotes, the canary passes;
    - `endpoint.isolate` v2: `sbrunner` approves as owner, `admin2` promotes, an isolation on a canary device stays a dry run, a real one on `SEC-INC-48213` still needs its approval;
    - `admin1` cannot promote its own version; a version that breaks a canary is marked degraded and rolled back by `admin1`;
    - the emergency stop by `pfrei` (SOC lead) shows the banner, and `pfrei` cannot resume;
    - the evidence bundle as `auditor1`.
  - [ ] **The security review** of the new surface (the schema and compiler, the broker and egress, the script sandbox and its channel, the generated checks, the shadow, the loader's integrity, break-glass), with no open High or Medium.
  - [ ] **Demo step:** "the code that fetches Defender is this request; here is a change to it going through TEST, shadow and four-eyes".
- **Acceptance criteria**
  - [ ] The e2e specs pass on the isolated stack after a live reset; `vs-audit verify` OK; every `connector.*` event is in the audit trail; every action run carries its connector version
  - [ ] Every threat model row CN-T1 to CN-T18 names a test for each mitigation

## 4. After the issues

1. **E2E on an isolated stack:** full reset, the e2e suite with the new specs, `demo-play` with 0 failed.
2. **knots-test:** push and deploy with the homelab kit, then run the demo changes (K16) there once.
3. **knots-prod:** propose the tag; deploy only after the user says so.
4. Write `CONNECTORS_SUMMARY.md`.

## 5. Waves

| Wave | Issues | Why |
| --- | --- | --- |
| N0 | CN-001 | Contracts, migration, the `connector.*` rules and the gate, ADR 0018 accepted. One agent |
| N1a | CN-010 | The kinds and the compiled types; everything after builds on them. No behaviour change |
| N1b | CN-011, CN-012 | Schema and compiler, and the broker, in parallel (disjoint paths, both on CN-010's types) |
| N1c | CN-013, CN-014 | The baseline with its golden wire log, and the loader in every process, in parallel |
| N2 | CN-020, CN-021, CN-022, CN-023, then CN-024 | After CONFIG's CF-020 and CF-021 (K11): life cycle, activation and shadow, the TEST harness, scripts; CN-024 starts as the first one finishes (at most 4 agents) |
| N3 | CN-030, CN-031 | UI, and the first real changes |
| N4 | CN-040 | End to end, review, threat model, runbook |

14 issues. No two issues own the same path, with two sequenced exceptions that start only after the earlier one is merged: CN-021 adds new files to the folders of CN-014 and touches one hook of `actions/service.py` after it; CN-031 adds to `apps/mockworld/` and `scripts/demo_connectors*` after CN-022 and CN-024. CN-022 and CN-024 own different targets of the `Makefile`, as CF-011 and CF-023 do.
