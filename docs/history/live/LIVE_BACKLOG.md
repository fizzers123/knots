# KNOTS live backlog: a live demo world and continuous testing of flows and automations

Third backlog, after `VIBESOAR_BACKLOG.md` and `KNOTS_BACKLOG.md` (both merged). `CLAUDE.md`, the NFRs and the earlier decisions still apply. Where this file disagrees with them, this file wins. Run state lives in `LIVE_PROGRESS.md`.

## Why

Today the demo's work items are written straight into the database (`vs-db seed demo`). Signals already go through the PROD flows, but the sources are Python objects inside the worker, not endpoints. The mock products that enrichment asks only know SEC-INC-48213, so every other incident has empty endpoint, network and identity sections (for example SEC-INC-48240).

The user's goal is a demo that runs like production:

1. **Mock products over HTTP.** Mock XDR, SIEM, firewall, NAC, directory, vulnerability scanner and CMDB endpoints hold one coherent, fictional world.
2. **Live ingest.** The real flows ingest from those endpoints. Signals, correlation and the incidents themselves are produced by KNOTS, not seeded.
3. **Correlated context for every incident.** Each incident's story is planted across all products, so enrichment finds network, endpoint, identity and vulnerability data for each one.
4. **Analysts simulated by test automation.** Playwright "operators" log in as the demo people and work the incidents to different stages through the real UI. That gives a truthful audit trail.
5. **Continuous testing of the content people write (the key point).** Flows and automations change while the product runs. Each change is tested for its **effects**, end to end: on TEST before promotion, in shadow on PROD traffic, by canaries in PROD after promotion, and in CI on every merge. Many SOAR platforms test user-written content as an afterthought, and that is what slows integrations down.

## 0. How the run works

Same rules as the KNOTS run (`KNOTS_BACKLOG.md` section 0):
- one worktree and one agent per issue, with parallel issues inside a wave;
- one merge at a time through `merge.sh`, with `make check` before and after, and a revert on failure;
- at most 3 attempts per issue;
- never push, never weaken a test or a security rule, no real names, customers or credentials;
- documentation IP ranges and `.example` domains only;
- the developer's stack keeps codes off, and e2e runs on its own database.

Contract changes come from the LV-001 agent in wave L0 (it owns `packages/contracts*`, `packages/db/migrations`, `packages/policy`). After that they come from the orchestrator as `[CONTRACT]` commits.

## 1. Decisions (defaults, the user can change them)

| # | Decision | Default |
|---|---|---|
| L1 | Where the mock world runs | A separate container **`mock-world`** (`apps/mockworld`, FastAPI). It serves vendor-shaped APIs: Graph `security/alerts_v2` and `machines` for Defender XDR, Sentinel `SecurityAlert` rows, O365 management activity, Graph `riskDetections`, FortiAnalyzer logs, FortiGate policies, FortiNAC hosts, AD/LDAP-like users and groups, Tenable vulns, ANY.RUN reports and the ServiceNow CMDB tables. State is in memory, built from the existing `vibesoar_connectors_mock` classes (no second implementation). Bearer token per connector from `vs-sim dev-secrets` through the secrets provider (NFR-08). It only listens on the compose network and `127.0.0.1` |
| L2 | How KNOTS reaches it | `VIBESOAR_DEMO_CONNECTORS=http` (new, the compose default), next to `mock` (in-process, for unit tests). The worker's connectors use an HTTP transport of the connector SDK, with timeouts, retries, a circuit breaker and Pydantic validation of every response. The flows themselves stay sandboxed: the worker fetches, then the flow normalises (ADR 0011 unchanged) |
| L3 | Story catalog | Every current demo incident is a **story** in data (`packages/demo-stories`, YAML plus a typed model). A story has entities (device, user, IPs, domain, mail, file, firewall rule, vulnerability, host and service) and a timeline of product events relative to a start time. Planting a story writes it into all the products involved, so correlation and enrichment find it. Background noise comes from the existing seeded generators |
| L4 | What stays seeded | History stays seeded and is labelled **"migrated history"**: the closed work items of the last 90 days, FW-REQ-31402 from 2022, the org, inventory baseline and compliance decisions of closed cases. Like an import from the previous ticket system, it is marked as such. Everything open or recent comes from live ingest and the operators. We never fake timestamps: the audit chain stays truthful (NFR-06) |
| L5 | Work item IDs of the live incidents | Stories are planted in a fixed order with distinct observation times. The ID sequence is set right after the history (SEC-INC-48213 stays the LAPTOP-ZH-0412 case). The demo-reset check fails if an ID differs. Tests and operators find incidents by story key (a `storyKey` attribute on the signal's external ID), never by guessing |
| L6 | Operators | Playwright scripts in `e2e/operators/` (TypeScript, the existing auth helpers), one per story, as real users (`rkeller`, `avogel`, `pfrei`, `msteiner`, `jmeier`, …). They stop at the story's target stage (new, triage, contained, eradication, resolved, …). `make demo-play` runs them after the reset. They only use the UI, never the database |
| L7 | Content tests | Four levels for flows and automations, all automated: **(1) unit test** (exists: `test_flow.py`, 100% coverage); **(2) scenario test**: `scenarios/*.yaml` next to the flow, which injects raw product events into an isolated TEST tenant of the mock world and expects signals, a work item (type, priority, team), context sections and automation runs; **(3) shadow run**: the candidate version runs on PROD batches next to the PROD version, with no side effects and a record-by-record diff (same / changed / new / missing, field names only); **(4) PROD canary**: synthetic canary events go through PROD every 15 min and after every promotion, and the end-to-end path is checked; canary work items are tagged `testing` |
| L8 | Promotion gate | Promotion to PROD needs: the passing unit test (exists), **all scenario tests passing for that commit on TEST**, and a **shadow run of at least N batches** (default 3) whose diff the promoter has seen (the diff is shown on the promote page). Four-eyes is unchanged |
| L12 | Tags | A general tagging system for work items. **System tags** (set only by KNOTS, never by a person): `testing` (canaries, scenario runs, operator rehearsals), `migrated-history` (L4). **Team tags** from a catalog that SOC leads manage (for example `phishing-campaign-2026-10`, `third-party`, `regulator-visible`, `lessons-learned`): analysts add and remove them, each change is one activity entry and one audit record. Tags are IDs from the catalog (no free text, so no client data in tags, NFR-07). Lists filter by tag (any of, none of), and **`testing` is filtered out by default** everywhere (a "Show test items" switch brings them back, the view stays in the URL). A person can never add or remove `testing`, so nobody can hide a real incident by tagging it |
| L9 | Test data in PROD | Canary items carry the system tag **`testing`** (L12) and live only in the reserved namespace `canary-*.example` / `198.51.100.250-254`. They go to the system team `knots-canary`, never to an analyst queue. They are closed automatically and counted in no SLA, metric, reporting obligation or notification. An automation never runs a real action for them, only the dry run. Every canary run is audited |
| L10 | Rollback | A failing canary after a promotion marks the version `degraded` and offers **Roll back to the previous PROD version**. Rolling back is one click by any platform admin (going back to what was approved before needs no new four-eyes), and it is audited |
| L11 | CI | On every merge to `main`: the unit tests and the scenario tests of every flow, against an ephemeral compose stack with `mock-world` (job `flows:scenarios`). The e2e job runs the reset, plays the operators and then runs Playwright |

## 2. Glossary additions

- **Mock world**: the simulated products of Example Privatbank AG, served over HTTP.
- **Story**: one demo incident as data, planted across the mock world.
- **Operator**: a Playwright script that works work items as a demo person.
- **Scenario test**: an effect test of a flow or automation (input events in, expected effects out).
- **Shadow run**: a candidate version runs on live input without effects, with a diff against PROD.
- **Canary**: a synthetic, end-to-end check in PROD.
- **Tag**: a label on a work item from the tag catalog. System tags (`testing`, `migrated-history`) are set by KNOTS only; team tags by analysts.

## 3. Waves

| Wave | Issues | Parallel | Content |
|---|---|---|---|
| L0 | LV-001 | No | Contracts, migration, policy and ADRs 0014 and 0015 |
| L1 | LV-010, LV-011, LV-012, LV-013, LV-014 | Yes | Mock world over HTTP, story catalog, scenario tests with shadow runs and the promotion gate, canaries with test data and rollback, tags API |
| L2 | LV-020, LV-021 | Yes, after L1 | Live demo reset; UI for tags, content tests and canaries |
| L2b | LV-022 | After LV-020 | Playwright operators |
| L2c | LV-040, then LV-041; LV-050 in parallel | No | Role activation: backend and contract, then the UI. The homelab deployment kit next to it |
| L3 | LV-030 | No | End-to-end, demo script v3, security review, final run |

Already done on `main` before the run (orchestrator, branch `ux-logout-nav-reporting`): a Sign out button, Previous/Next within the list a work item was opened from, and a quieter reporting duty (a header chip only when urgent, the rail card last and collapsed).

---

## 4. Issues

### LV-001 Contracts, database, policy and ADRs (wave L0)
- **Owns:** `packages/contracts/`, `packages/contracts-ts/`, `packages/db/src/vibesoar_db/migrations/`, `packages/db/src/vibesoar_db/models*`, `packages/policy/`, `docs/adr/0014-*`, `docs/adr/0015-*`, `docs/glossary.md`
- **Tasks**
  - [ ] ADR 0014: the mock world over HTTP and the live demo (L1 to L6)
  - [ ] ADR 0015: continuous testing of flows and automations (L7 to L11), with the trust model: what a scenario may inject, where the TEST tenant ends, why canaries cannot act
  - [ ] **Contracts:**
    - **Tags (L12):** `Tag` (`id` slug, `label`, `description`, `kind` system|team, `color` token name, `active`); `Ticket.tags` (tag IDs); `Signal.testing` (bool, set by the intake for the canary namespace only); `TicketQuery` and queue queries gain `tag` (any of) and `excludeTag` (none of), with `excludeTag=testing` as the default unless `includeTesting=true`; routes `listTags`, `createTag`/`updateTag` (soc_lead), `addTicketTag`/`removeTicketTag`
    - `FlowScenario` (`id`, `flowId`, `name`, `description`, `inputs`: product, kind and payload reference; `expect`: signals, work item, context sections, automation runs)
    - `ScenarioRun` (`id`, `flowId`, `version`, `commitSha`, `scenarioId`, `environment` TEST|CI, `status` passed|failed|error, `startedAt`, `endedAt`, `failures` as expectation ids and field names, never values)
    - `ShadowRun` (`id`, `flowId`, `candidateVersion`, `prodVersion`, `batches`, `same`, `changed`, `new`, `missing`, `changedFields`)
    - `CanaryRun` (`id`, `flowId` or `automationId`, `version`, `trigger` schedule|promotion, `status`, `steps` with name, status and duration)
    - `FlowVersion.status` gains `degraded`
    - `AutomationRule` gets scenario tests like flows
    - routes: list scenarios of a version, start and list scenario runs, start and list shadow runs, list canary runs, the canary overview, roll back a flow to the previous PROD version
  - [ ] **Migration 0014:** `tags`, `ticket_tags` (RLS scoped like tickets, index for the filters), the system tags `testing` and `migrated-history`, `signals.testing`, `scenario_runs`, `shadow_runs`, `canary_runs`, the system team `knots-canary`, and a sequence start for live incident IDs (L5)
  - [ ] **Policy:**
    - `promotion_allowed` also requires scenario runs passed for that commit and shadow runs ≥ N (L8)
    - a rollback by any platform admin (L10)
    - work items tagged `testing` are excluded from SLA, metrics, reporting, notifications and analyst queues (L9)
    - an automation on a `testing` item runs a dry run only
    - tags: nobody adds or removes a system tag; team tags by roles that may update the work item; the catalog by `soc_lead`
  - [ ] Fixtures and MSW mocks; the TS client regenerated
- **Acceptance criteria**
  - [ ] `openapi.json` and the generated client are up to date; every new schema has a valid and an invalid fixture test
  - [ ] Policy unit tests: promotion is refused without scenarios or shadow runs; the `testing` exclusions hold; nobody can set or remove a system tag; rollback is allowed for any admin and audited

### LV-010 Mock world over HTTP (wave L1)
- **Owns:** `apps/mockworld/` (new uv workspace member, `vibesoar_mockworld`), `packages/connector-sdk/src/vibesoar_connector_sdk/http*`, `packages/connectors-mock/src/vibesoar_connectors_mock/remote/` (new: HTTP clients that implement the existing mock interfaces), `infra/docker-compose.yml` (service `mock-world` and its env only), `infra/docker/backend.Dockerfile` (only if needed)
- **Tasks**
  - [ ] A FastAPI app with vendor-shaped routes per product (L1). One `MockSuite` and one `SourceSuite` in memory, with bearer auth per connector. Each request and response is validated with Pydantic. `/healthz` and `/readyz`
  - [ ] **Admin API** (a separate token, not reachable from the worker's connector tokens):
    - `POST /_world/tenants`: an isolated tenant for TEST scenario runs, with its own copy of the world;
    - `POST /_world/{tenant}/inject`: raw events;
    - `POST /_world/plant`: plant a story;
    - `POST /_world/reset`.
  - [ ] The connector SDK HTTP transport: timeouts, retries with idempotency, a breaker, and response size and depth limits. The secrets come from the provider
  - [ ] Remote clients so the worker's signal intake, enrichment and actions use the mock world when `VIBESOAR_DEMO_CONNECTORS=http` (L2). In-process `mock` stays for unit tests
  - [ ] Compose: the `mock-world` service, with the worker and API depending on it. `make dev` starts it too
- **Acceptance criteria**
  - [ ] Every existing connector test passes against the HTTP clients (a parametrized suite: in-process and HTTP)
  - [ ] Killing `mock-world` degrades only the context sections and source stats (NFR-12); the ticket page still loads
  - [ ] No route of the mock world is reachable without a token; a connector token cannot call `/_world/*`

### LV-011 Story catalog and correlated data for every incident (wave L1)
- **Owns:** `packages/demo-stories/` (new, `vibesoar_demo_stories`), `packages/connectors-mock/src/vibesoar_connectors_mock/{scenario,demo,examples}.py` (extend only)
- **Tasks**
  - [ ] A typed story model (Pydantic) and a loader for `stories/*.yaml`
  - [ ] **One story per current demo incident and hunt**, with the same titles as today's seed. Examples: SEC-INC-48213 LAPTOP-ZH-0412; SEC-INC-48240 beacon on Payments Hub TEST, with firewall logs to `203.0.113.150`, NAC session, blocked lateral movement to PAY-ZH-T-LEG01 and its Windows 2012 R2 vulns; the domain admin logon outside JIT; e-banking phishing; DDoS; CEO fraud; the lost laptop; the departing RM exporting data; the leaked API token; the print-provider breach. Each story touches every product that would really see it, so the network, endpoint, identity, mail, sandbox and vulnerability sections are filled whenever it makes sense
  - [ ] `plant(story, start, suite)` writes into the in-process suites (used by LV-010's `/_world/plant` and by the tests)
  - [ ] A coherence check: every entity a story names resolves in the CMDB and the directory, and every story produces at least one signal that the PROD flows normalise
- **Acceptance criteria**
  - [ ] For every story, a test plants it and runs the flows' normalisers and the enrichment against the in-process suite. Each section the story declares comes back `ok` and non-empty
  - [ ] Fictional data only: documentation IPs, `.example` domains, demo people (a test checks every value)

### LV-012 Scenario tests, shadow runs and the promotion gate (wave L1)
- **Owns:** `apps/worker/src/vibesoar_worker/flows/scenarios.py`, `.../flows/shadow.py` (new), `apps/api/src/vibesoar_api/flows/` (new routes), `packages/knots-sdk/src/knots/scenario*.py` (new), `flows/*/scenarios/` (new), the `Makefile` target `flows-scenarios`, the `.gitlab-ci.yml` job `flows:scenarios`
- **Tasks**
  - [ ] **Scenario format** (YAML next to a flow):
    - `inputs`: product, kind and a payload file;
    - `expect`: signals (kind, severity, entity refs, title pattern), a work item (type, priority, team, or "none"), context sections (kinds that must be `ok`), automation runs (rule, outcome).
    - An `expect` may only name field names and values of the scenario's own input, so nothing from PROD leaks into a failure message.
  - [ ] **The runner:**
    - it creates a mock-world TEST tenant;
    - it runs the version's TEST pipeline against that tenant, with the TEST signal store and the TEST correlation and enrichment in a scratch schema (or a dry-run mode of the PROD code with in-memory stores, whichever keeps PROD data untouched);
    - it checks the expectations and stores a `ScenarioRun`.
  - [ ] Write at least 2 scenarios per shipped flow (one positive story, one negative or edge case), and one per automation rule
  - [ ] **Shadow runs:** while a version is `in_test`, every PROD batch of that source is also given to the candidate in the sandbox. Its output is compared record by record with the PROD output and then dropped. Counts and changed field names are stored, never values
  - [ ] **The promotion gate** (L8) in the API, with clear refusal reasons
  - [ ] CI: `make flows-scenarios` against an ephemeral `mock-world`
- **Acceptance criteria**
  - [ ] Breaking the defender-xdr flow (for example, dropping IP evidence) fails its scenario. The version cannot be promoted, and the refusal names the scenario
  - [ ] A shadow run of an unchanged flow reports 100% same; a changed severity mapping shows as `changed: severity`
  - [ ] Scenario and shadow runs never write to PROD tables (a test checks the row counts)

### LV-013 Canaries, synthetic data and rollback (wave L1)
- **Owns:** `apps/worker/src/vibesoar_worker/canary/` (new), `apps/api/src/vibesoar_api/canary/` (new), the synthetic exclusions in `apps/worker/src/vibesoar_worker/detection/sla.py`, `apps/api/src/vibesoar_api/compliance/`, `apps/api/src/vibesoar_api/queues/`, `apps/worker/src/vibesoar_worker/flows/automations.py` (only the synthetic dry-run rule)
- **Tasks**
  - [ ] **Canary definitions** per flow and per automation rule (data):
    - the event to inject into PROD's mock world, in the canary namespace;
    - the steps to check: signal stored, correlated work item tagged `testing` in `knots-canary`, context sections, automation dry run, closed.
  - [ ] **Schedule:** every 15 min, and right after every promotion, for the promoted flow
  - [ ] A failure after a promotion marks the version `degraded` and offers rollback (L10). Rollback switches PROD back to the previous version and is audited
  - [ ] Work items tagged `testing` are excluded from queues, home pages, SLA metrics, reporting obligations, notifications and the sources dashboard's business counts (the default list filter comes from LV-014). Auditors still see them with the tag
- **Acceptance criteria**
  - [ ] A deliberately broken PROD version is detected by the next canary within one cycle, and rollback restores a passing canary
  - [ ] No `testing` item appears in an analyst queue, SLA metric or reporting deadline (tests on each)
  - [ ] An automation never starts a real action for a `testing` item

### LV-014 Tags API (wave L1)
- **Owns:** `apps/api/src/vibesoar_api/tags/` (new), the tag filters in `apps/api/src/vibesoar_api/tickets/` and `apps/api/src/vibesoar_api/queues/` (list queries only), `apps/api/src/vibesoar_api/search/` if search lists tickets
- **Tasks**
  - [ ] Routes from LV-001: list the catalog; create and update team tags (soc_lead); add and remove a tag on a work item. Each change is one activity entry ("R. Keller added the tag *third-party*") and one audit record
  - [ ] The list, queue and search filters `tag` / `excludeTag`; `testing` is excluded by default unless `includeTesting=true`. The count on every queue follows the same default
  - [ ] Refuse a system tag (403 `system_tag`), an unknown or inactive tag (422), and tags on a work item the caller may not update
  - [ ] Seed: the team tag catalog (6 to 8 examples) and a few tags on the history, so the filter has something to show
- **Acceptance criteria**
  - [ ] A work item tagged `testing` is in no list, queue count or search hit by default, and shows with `includeTesting=true`
  - [ ] Nobody (including `platform_admin` and `soc_lead`) can add or remove `testing` through the API
  - [ ] Every tag change writes exactly one activity entry and one audit record

### LV-020 Live demo reset and operators (wave L2)
- **Owns:** `scripts/demo_reset.sh`, `scripts/demo_flows.py`, `packages/db/src/vibesoar_db/seed/demo/` (remove the live cases and keep the history, L4), `e2e/operators/` (new), `Makefile` targets `demo-reset`, `demo-play`, `docs/demo-script.md`
- **Tasks**
  - [ ] **The seed:**
    - only org, inventory baseline, migrated history (labelled) and FW-REQ-31402;
    - no open or recent cases;
    - the ID sequence is set (L5).
  - [ ] **Reset:**
    - migrate, seed history, sync inventory, back-fill signal history and set up the flows demo (as today);
    - then plant every story into `mock-world`;
    - wait until the intake has correlated them and enrichment has answered;
    - check that every expected ID exists.
  - [ ] **Operators:**
    - one Playwright script per story, as the story's people, stopping at the story's stage;
    - they use the portal for staff reports and requests, and approvals go through the second person;
    - `make demo-play` runs them, and `make demo-reset` runs them at the end unless `PLAY=no` is set.
  - [ ] `docs/demo-script.md` v3: the same ten-minute story, now with "here is the flow that created this incident" and "here is a change tested end to end" chapters
- **Acceptance criteria**
  - [ ] After `make demo-reset CONFIRM=yes`, every incident the old seed had is there (same IDs) with filled context sections, and the open ones are in their stages
  - [ ] The audit chain verifies, and the operators' actions are in it with their real times
  - [ ] SEC-INC-48240 shows network, endpoint and vulnerability data

### LV-022 Playwright operators (wave L2b)
- **Owns:** `e2e/operators/` (new), the `Makefile` target `demo-play` (and `demo-reset` calling it unless `PLAY=no`), `infra/keycloak/import/` (a login for `bfrei`, vulnerability management), `docs/demo-script.md`
- **Tasks**
  - [ ] One operator per story, plus the non-story items of `var/live-plan.json`. Each runs as the story's people through the UI only and stops at the story's stage. Portal reports and requests go through the portal; approvals come from a second person
  - [ ] The order comes from `var/live-plan.json`, so the operator-created work items get their planned numbers
  - [ ] `docs/demo-script.md` v3, with the showcase "change a flow in PROD":
    1. break the defender-xdr mapping;
    2. the scenario fails and promotion is refused;
    3. fix it;
    4. the shadow diff shows only the intended change;
    5. promote;
    6. the canary is green.
- **Acceptance criteria**
  - [ ] After `make demo-reset CONFIRM=yes`, every story is at its stage, the audit chain verifies, and each operator action is in it with its real time

### LV-021 UI for content tests, shadow runs and canaries (wave L2)
- **Owns:** `apps/web/src/flows/`, `apps/web/src/admin/` (the canary overview), `apps/web/src/ticket/` (tags in the header, "created by flow X vY"), `apps/web/src/queues/` (tag column and filter), `apps/web/src/tags/` (new: tag chips, picker, catalog page for SOC leads)
- **Tasks**
  - [ ] Flow version page: scenario results, the shadow diff (counts and changed fields) and the promotion checklist (unit test, scenarios, shadow ≥ N, four-eyes), each with its evidence
  - [ ] Admin home: canary health per flow and automation, the last failure, and "Roll back"
  - [ ] Work item header: "Created by flow defender-xdr v3 from Microsoft Defender XDR" (links the flow for admins, plain text for analysts)
  - [ ] **Tags:**
    - chips in the header and a tag column in lists;
    - "Add tag" with a picker from the catalog (no free text);
    - `testing` as a striped "Test item: not a real incident" banner on the work item;
    - lists get a tag filter (any of / none of) and the "Show test items" switch (off by default, in the URL);
    - SOC leads get a tag catalog page.
- **Acceptance criteria**
  - [ ] Unit tests for each state (passed, failed, missing, degraded); all strings in the catalog; a11y tests pass

### LV-050 Homelab deployment kit (priority: ready on 2026-11-01 morning)

The user deploys the demo on a homelab host tomorrow: one Linux machine with Docker, reached from other machines on the home network. Today's compose stack is built for `127.0.0.1` only.

**Decisions (defaults; all configurable):**

| # | Decision |
|---|---|
| H1 | **One host, docker compose.** The overlay is `infra/homelab/docker-compose.homelab.yml`, on top of `infra/docker-compose.yml` |
| H2 | **One front door with TLS (NFR-09).** A Caddy reverse proxy is the only published service, on ports 80 and 443 of the host. It serves `https://${KNOTS_HOSTNAME}` (web and `/api`) and `https://${KNOTS_AUTH_HOSTNAME}` (Keycloak). The defaults are `knots.home.arpa` and `auth.knots.home.arpa`. TLS by default comes from Caddy's internal CA (`tls internal`, offline, with a script that exports the root certificate so a browser can trust it). Alternatively a certificate and key the user provides. All other services listen on the compose network only: postgres, the API, the worker, the mock world, the scenario database, Keycloak's admin port |
| H3 | **Configuration from one file:** `infra/homelab/.env.homelab`, from `.env.homelab.example`. `make homelab-init` generates every secret: the postgres and app role passwords, the Keycloak admin password, the mock-world and scenario tokens, and the demo users' passwords. They are random and printed once, saved to a 0600 file, never `local-dev-only`. It also writes the API's OIDC issuer, the redirect and post-logout URIs, the allowed web origins and secure cookies |
| H4 | **Keycloak without editing the realm file:** a one-shot `keycloak-homelab` init service (`kcadm`, like LV-022's `keycloak-isolated`) sets the client's redirect URIs and web origins, the hostname and the demo users' generated passwords. The realm keeps "KNOTS (LOCAL DEV ONLY)", and the homelab shows a "DEMO" banner. One-time codes are on by default; `make homelab-mfa-off` turns them off for a demo |
| H5 | **Targets:** `make homelab-init`, `homelab-build`, `homelab-up`, `homelab-down`, `homelab-reset` (the live demo reset with the operators, against the homelab stack), `homelab-backup` / `homelab-restore` (`pg_dump` and the volumes), `homelab-status`. `homelab-export-images` and `homelab-import-images` (`docker save` / `load`) cover a homelab without internet; `make homelab-build` on the host works too |
| H6 | **The demo reset on the homelab:** `homelab-reset` runs `scripts/demo_reset.sh` against the homelab compose project and its database, with the demo marker (LR-9). The operators sign in through `https://${KNOTS_HOSTNAME}` (Playwright on the host, trusting the internal CA) |
| H7 | **Docs:** `docs/homelab.md`. It covers the requirements (Docker 24+, Landlock kernel 5.13+ for the flow sandbox, ports 80 and 443, 8 GB RAM), DNS (a local DNS entry or `/etc/hosts` on the clients), trusting the CA, first start, reset, backup, upgrade, what is demo-only and must never face the internet, and troubleshooting |

- **Owns:** `infra/homelab/` (new), `docs/homelab.md` (new), `Makefile` (the `homelab-*` targets only), `scripts/homelab/` (new), `README.md` (one "Homelab" section). Do not edit `infra/keycloak/import/` (LV-040 edits it): use the init service. Do not change `infra/docker-compose.yml` except where an overlay cannot do it (then report the exact diff).
- **Acceptance criteria**
  - [ ] On this machine, with an isolated compose project and `KNOTS_HOSTNAME=knots.localhost` (`*.localhost` resolves to loopback), `make homelab-init homelab-build homelab-up homelab-reset` comes up behind Caddy with TLS. A Playwright run signs in through `https://knots.localhost`, opens SEC-INC-48240 with its context, and signs out. No other port of the stack is reachable from outside the compose network (checked with `ss` or `docker port`)
  - [ ] No `local-dev-only` secret remains in the homelab stack: a test greps the generated configuration and the containers' environment names (never values)
  - [ ] `homelab-backup` then `homelab-restore` round-trips the database, and `vs-audit verify` is OK afterwards
  - [ ] Never touch the user's running dev stack (`vibesoar-*`); tear the test project down afterwards

### LV-040 Role activation: contract, policy, API (wave L2c)

The user's request: one person can switch roles. This allows a more agile workforce (cover a shift, act as approver for a day) and makes testing easier (one login proves what each role sees). Least privilege by default: you carry only the roles you are working in now.

**Decisions (defaults):**

| # | Decision |
|---|---|
| R1 | **Eligible and active.** The IdP's realm roles are a person's *eligible* roles. A KNOTS session starts with only the person's *default* role active: the IdP attribute `knots_default_role` if set, else the least privileged eligible role in the order `employee`, `analyst_l1`, `analyst_l2`, `incident_responder`, `approver`, `soc_lead`, `auditor`, `platform_admin`. `employee` is always active when eligible |
| R2 | **Activation.** A person activates an eligible role for a time box. The default is 8 h; at most 8 h for business roles and the auditor, 4 h for `platform_admin`. The person gives a justification: a short free text, at most 200 characters, refused if it looks like client data (reuse the portal's check). They can also add a work item reference. Step-up MFA (fresh `acr`) is needed for `approver`, `incident_responder`, `soc_lead`, `auditor` and `platform_admin`; `analyst_l1` and `analyst_l2` activate without it. A person may end an activation early. It expires server side; every request checks it |
| R3 | **Conflicts.** `auditor` is active alone, plus `employee`. `platform_admin` is never active together with a business role (`analyst_*`, `incident_responder`, `approver`, `soc_lead`). Everything else combines. The conflict matrix is data in the policy package |
| R4 | **Segregation of duties stays per person.** Requester ≠ approver, author ≠ promoter and the four-eyes rules compare people, never roles. Switching role can never approve your own request. Tests prove it for every four-eyes path |
| R5 | **Standing rules.** Background authority (who enabled an automation, a flow's promoter, routed approvers) checks *eligibility*, not activation, so a rule does not stop when its enabler's activation expires. That is unchanged, and the README says so |
| R6 | **Durable and audited.** Activations live in a `role_activations` table: person, role, start, expiry, end, reason, justification, ticket reference, session. The events are `role.activated`, `role.deactivated` and `role.expired`, each with one audit record. Every audit record already carries the actor; it also gets the active roles at that moment. The principal of a request is the active roles ∩ the current eligible roles from the token, so a role removed in the IdP drops at the next request |
| R7 | **API.** `getMe` returns `eligibleRoles`, `activeRoles` (each with its expiry), and the `conflicts`. The new routes are `activateRole`, `deactivateRole` and `listRoleActivations` (own; auditors see all). They are rate limited |
| R8 | **Demo realm.** Eligibility is set so a demo needs **4 windows instead of 8**: |

R8, the demo realm eligibility:
- `rkeller`: `employee`, `analyst_l1`, `analyst_l2`, `incident_responder`, with default `analyst_l2`.
- `msteiner`: `approver` and `auditor`, with default `approver`.
- `admin1` and `admin2`: `platform_admin`.
- `pfrei`: `analyst_l2`, `incident_responder`, `soc_lead`.
- Everyone else unchanged.
- In Keycloak, eligibility is the realm roles, and the default is a user attribute.

- **Owns:** `packages/contracts/` + `packages/contracts-ts/` (regenerate), `packages/policy/` (activation rules and the conflict matrix), `packages/db/` (migration 0016, models, login roles if needed), `apps/api/src/vibesoar_api/auth/`, `apps/api/src/vibesoar_api/kernel/` (principal), `apps/api/src/vibesoar_api/roles/` (new routes), `infra/keycloak/import/` (eligibility and default attribute), `packages/db/src/vibesoar_db/seed/demo/org.py`, `apps/api/tests/auth/`
- **Acceptance criteria**
  - [ ] A session starts with the default role only. Activation needs step-up where R2 says so, refuses conflicts and roles the person is not eligible for, and expires server side
  - [ ] No four-eyes path can be passed by switching roles (a test per path)
  - [ ] Each activation, deactivation and expiry writes exactly one audit record; the active roles are on every audit record
  - [ ] Removing a role in the IdP drops it at the next request
  - [ ] A security review of the new auth surface, with no open High or Medium

### LV-041 Role activation: UI (wave L2c, after LV-040)
- **Owns:** `apps/web/src/shell/` (the top bar: "Working as: SOC L2 · 6 h left ▾", and the switcher), `apps/web/src/roles/` (new: the activation dialog with justification, duration and step-up; my activations), the menu refresh in `apps/web/src/home/`, `e2e/operators/` (the operators switch roles instead of using extra logins where the story allows), `docs/customer-demos.md` (4 windows)
- **Acceptance criteria**
  - [ ] Switching updates the menu and every open view without a reload. Expiry shows a countdown and drops the role cleanly
  - [ ] a11y and unit tests; all strings in the catalog
  - [ ] An e2e test: one login switches through its roles, and each role sees exactly its menu and its queues

### LV-030 End to end, security review and final run (wave L3)
- **Owns:** `e2e/tests/`, `e2e/src/`, `docs/threat-model.md` (section 11), `LIVE_SUMMARY.md`
- **Tasks**
  - [ ] **e2e:**
    - sign out and sign in as someone else;
    - Previous/Next from a queue;
    - the collapsed reporting card;
    - the live incident from a planted story;
    - tag a work item, filter by tag, and test items hidden by default;
    - a broken flow version refused at promotion;
    - a canary failure and its rollback.
  - [ ] **Security review** of the mock-world admin API, the shadow runs (no value leakage), the canary namespace and the synthetic exclusions
  - [ ] **Final run:** reset, operators, Playwright, `vs-audit verify`, `LIVE_SUMMARY.md`
- **Acceptance criteria**
  - [ ] e2e green on its own database; no open High from the review
