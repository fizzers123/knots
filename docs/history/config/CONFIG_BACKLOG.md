# KNOTS config backlog: configuration as versioned content, RBAC first

Fifth backlog, after `VIBESOAR_BACKLOG.md`, `KNOTS_BACKLOG.md`, `LIVE_BACKLOG.md`, `SIMPLE_BACKLOG.md` and `GAPS_BACKLOG.md`. `CLAUDE.md`, the NFRs and the earlier decisions still apply. Where this file disagrees with them, this file wins. The design is in [ADR 0017](../../adr/0017-configuration-as-versioned-content-rbac-first.md) (status proposed). **Nothing here starts before the user has accepted the ADR and answered or confirmed its open decisions** (section 1, defaults C1 to C14). Run state will live in `CONFIG_PROGRESS.md`.

Why, in the user's words (2026-11-01): "the RBAC things we discussed should at the end just be configurable by the admin", and "the main config of the app should be versioned as well". The user does not want security by obscurity: the rules must be visible and changeable, and the controls a bank needs must still hold. Those controls are four-eyes on access changes, no self-escalation, a complete audit trail, a reviewable diff, a safe rollback and evidence for internal audit.

## 0. How the run works

The run follows `scripts/orchestration/README.md` and `AGENT_BRIEF.md`, as in the GAPS run:

- one worktree and one agent per issue (`.worktrees/<branch>`), at most 4 agents at a time on this PC;
- merges one at a time with `scripts/orchestration/mergeseq.sh`;
- at most 3 attempts per issue;
- push only to `origin` and to the bare repository on knots-test, never a force push;
- never weaken a test, an acceptance criterion or a security rule; no real names, customers or credentials;
- agents never touch a stack they did not start.

**Isolated stacks.** Only the issues that need a running stack get a slot. Slot k uses:

- compose project `knots-cf-k`;
- `E2E_IMAGE_TAG=cf-k`;
- the env file `var/isolated-cf-k.env`;
- the GAPS ports shifted by k × 100 (`e2e/stack/README.md`, "The isolated stack").

| Slot | Issue |
| --- | --- |
| 1 | CF-020 |
| 2 | CF-021 |
| 3 | CF-030 |
| 4 | CF-040 |

**Frozen paths.** Contracts (`packages/contracts*`), migrations, the API kernel and the policy are frozen unless an issue owns them. A needed change goes into the agent's report under "Contract change needed", and the orchestrator applies it as a `[CONTRACT]` commit.

**The one rule of this backlog.** Until CF-011 is merged, no issue may change what any person can see or do. After CF-011, behaviour changes only through a promoted version (CF-040's demo change is the first).

## 1. Decisions (accepted by the user on 2026-11-02 as recommended; they are ADR 0017's decisions)

| # | Decision | Default |
| --- | --- | --- |
| C1 | Who approves an RBAC change | Always a second `platform_admin`: not the author, not a contributor since PROD, not the deployer. When the impact report shows any gain, also an `approver` who is a member of the owner team (deployment setting `VIBESOAR_CONFIG_OWNER_GROUP`; demo `ciso-office` with `sbrunner`) and who gains nothing. A change that only narrows needs the second admin alone |
| C2 | How admins author | Git plus `POST /config/{domain}/sync` first, as for flows. Then a matrix editor in the UI (CF-031) that writes the commit as the signed-in admin through a `ContentRepository` writer: on in the demo, a merge request with GitLab |
| C3 | Policy language | Our own declarative YAML, compiled into today's engine (`vibesoar_policy`); no OPA, Rego or Cedar for now |
| C4 | Custom roles | Not in version 1. Later: derived from a kind (`business`, `auditor`, `admin`, `portal`), never above its ceilings |
| C5 | Business data for `platform_admin` by configuration | Never. Only the existing per-ticket `reveal:ticket:<id>` grant |
| C6 | Shadow evaluation before promotion | At least 24 h and 1000 decisions (`VIBESOAR_CONFIG_SHADOW_MIN_HOURS`, `VIBESOAR_CONFIG_SHADOW_MIN_DECISIONS`). An emergency narrowing (only losses, a reason, a second admin) skips the wait |
| C7 | Change work item (since BD-001: a justification, see the note below) | Required. An `SVC-REQ` the deployer can read is named at deploy-test; every step after that writes one system note on it |
| C8 | Domains after RBAC | `detection`, `sla`, `compliance`, `connectors`, `platform`, `response` (CF-050 to CF-055, a later run) |
| C9 | Team tag catalog | Stays operational data (SOC leads, audited) |
| C10 | Where the content lives | The flows repository (`VIBESOAR_FLOWS_REPOSITORY`; demo `var/flows-repo`), folder `config/<domain>/` |
| C11 | "What can I do?" for every user | Later |
| C12 | Team membership | From the IdP only. `group_members` becomes a cache written from validated tokens, and the seed writes no membership the realm lacks |
| C13 | Point-in-time access reconstruction | Yes (CF-024) |
| C14 | The first real change | Demo version 2: `needToKnow.hr.grantedToTeams: [insider-risk]` (`pfrei` sees `uebaHr` unmasked). It goes through the whole pipeline in CF-040 |

> **Note (BD-001, 2026-11-03, the user's decision):** the change management system is external to KNOTS, so C7 is a **mandatory justification** instead of a change work item: plain text, trimmed, 20 to 2000 characters, no control characters, given at deploy-test and promotion (`justification` on `ConfigDeploy`, `ConfigPromote` and `config_versions`, migration 0022). The gate check `change_item` is `justification` (refusal `justification_missing`). No work item is read, created or noted: each step writes one audit record, carrying the justification, and no activity entry. Where the issues below say "change work item", read "justification"; ADR 0017 has the amendment.

## 2. Glossary additions

- **Domain**: one area of configuration, as a folder of documents (`config/rbac/`).
- **Configuration version**: a commit that changes a domain. It holds its compiled value and hash, its status (`draft`, `invalid`, `validated`, `in_test`, `in_prod`, `degraded` or `retired`) and its checks.
- **Guardrail**: a rule in code that no document can switch off (ADR 0017, G1 to G17).
- **Shadow evaluation**: the candidate decides every PROD authorization next to PROD. Only counts are kept.
- **Impact report**: what changes for whom: the structural diff, the gainers and losers, and the read count changes.
- **Simulation**: what one person would see and do under a version.
- **Access suite**: the bank's named access cases (content), next to the guardrail suite (code).

## 3. Issues

Every issue: the acceptance criteria below plus the global definition of done (`CLAUDE.md`). "Owns" includes the module's tests. Reports, logs and API answers carry ids, counts, schema paths and case ids, never record values.

### CF-001 Contracts, migration, kernel and realm (wave C0)

- **Owns:**
  - `packages/contracts/` and `packages/contracts-ts/` (regenerate);
  - `packages/db/src/vibesoar_db/migrations/versions/<next free number>_config.py` (0018 is taken by GP-011's `0018_topology_counts.py`), `packages/db/src/vibesoar_db/models.py`;
  - `apps/api/src/vibesoar_api/kernel/events.py` (only `policyVersion` on events);
  - `apps/api/src/vibesoar_api/auth/directory.py` (only the clearance and group sync);
  - `infra/keycloak/import/vibesoar-realm.json` (only the group `ciso-office` with `sbrunner`);
  - `packages/db/src/vibesoar_db/seed/demo/org.py` (only C12: memberships equal to the realm);
  - `apps/api/tests/test_contract_routes.py` (`PENDING_ROUTES`);
  - `docs/adr/0017-*` (status accepted, with the user's answers);
  - `docs/glossary.md`.
- **Tasks**
  - [ ] **Contracts** (`vibesoar_contracts.config`):
    - `ConfigDomain` and `ConfigVersion` (fields as in ADR 0017 section 5, `config_versions`);
    - `ConfigCheck`, `AccessCase`, `AccessTestRun`, `ShadowEvaluation` (counts and breakdown only), `AccessImpact`, `AccessSimulationRequest` / `AccessSimulation`;
    - `ConfigPromotionGate` (checks `schema`, `guardrails`, `access_suite`, `shadow`, `impact_reviewed`, `owner_approval`, `four_eyes`, `no_self_escalation`, `change_item`);
    - `ConfigPromote`, `ConfigRollback`, `ConfigDeploy` (with `changeTicketId`), `ConfigEvidence`, `ConfigAsOf`;
    - the routes of ADR 0017 section 5, every one in `PENDING_ROUTES`;
    - `ApprovalSubjectType` gains `config_version`.
  - [ ] **Migration 0018:**
    - the tables `config_versions` (content columns insert-only, a status state machine; both are triggers), `config_checks`, `access_test_runs`, `config_shadow_evaluations`, `access_impacts`, `config_activations` (append-only) and `config_loads`;
    - `users.clearance`, `users.group_ids`, `users.groups_synced_at`;
    - `tickets.policy_version` and `action_runs.policy_version`.

    Grants for `app_rw` follow the triggers. RLS: none of these tables holds business data, and the routes gate them.
  - [ ] **Kernel:** the `before_flush` hook that writes `actorRoles` also writes `policyVersion` (the active `rbac` version of the request) on every outbox event. Until CF-021 it is `"code"`.
  - [ ] **Directory:** a validated token also writes clearance and groups (as RA-15 does for roles). One `directory.groups_synced` record per change.
  - [ ] **Realm and seed** (C1, C12).
- **Acceptance criteria**
  - [ ] `openapi.json` and the generated client are up to date; every new schema has a valid and an invalid fixture test
  - [ ] Migration up and down on a scratch database; `app_rw` cannot update a content column of `config_versions` or any row of `config_activations` (tests)
  - [ ] Every audit record written by a request carries `policyVersion` (test); no other behaviour changes: the full `make check` passes unchanged

### CF-010 One `PolicySet` for every rule table (wave C1a, no behaviour change)

- **Owns:** `packages/policy/` (everything except `src/vibesoar_policy/config/`), `Makefile` `lint-bans` (one new ban)
- **Tasks**
  - [ ] A frozen `PolicySet` holding today's tables verbatim:
    - `RULES` and `TYPE_READ_RULES` (GP-009);
    - `ROLE_MAX_RISK` and `PORTAL_TYPES`;
    - the `four_eyes` requirements;
    - from `roles`: `ROLE_ORDER`, `STEP_UP_ROLES`, `MAX_DURATION`, `CONFLICT_MATRIX` and `STANDING_ROLES_MAX_UNCONFIRMED`;
    - from `jit`: the allowlists;
    - from `need_to_know`: `ROLES_WITH_NEED_TO_KNOW`.

    These become `BASELINE`, and `active_policy()` is a `ContextVar` that defaults to it.
  - [ ] Every decision function reads `active_policy()`. The module names stay as aliases of `BASELINE`; a lint ban forbids decision code from reading them.
  - [ ] `use_policy(policy_set)`, a context manager for callers and tests.
  - [ ] The golden snapshot `packages/policy/tests/golden/policy-2026-11.json`: canonical JSON of `BASELINE`, written by a script in the same commit.
- **Acceptance criteria**
  - [ ] Every existing test of `packages/policy/tests` and `apps/api/tests` passes **unchanged** (the diff touches no existing test)
  - [ ] A test proves that a `PolicySet` passed with `use_policy` changes a decision, and that `BASELINE` is restored afterwards (also across `asyncio` tasks)

### CF-011 The RBAC document, compiler, guardrails and suites (wave C1b)

- **Owns:**
  - `packages/policy/src/vibesoar_policy/config/` (new: schema, compiler, guardrails, `suite.py`, `gate.py`, `baseline/rbac/*.yaml`);
  - `packages/policy/tests/`;
  - the `Makefile` targets `config-test` and `check` (adds `config-test`);
  - the `.gitlab-ci.yml` job `policy:config-equivalence`;
  - `packages/policy/README.md`.
- **Tasks**
  - [ ] **The schema** (Pydantic, strict, camelCase), for `roles.yaml`, `approvals.yaml`, `activation.yaml` and `attributes.yaml` exactly as in ADR 0017 section 3:
    - enums only;
    - `extends` without cycles;
    - a safe YAML loader that refuses anchors, aliases and tags;
    - at most 256 KiB per domain;
    - unknown keys refused;
    - every refusal names a schema path.
  - [ ] **The compiler:** documents → `PolicySet`, plus a canonical JSON and its SHA-256.
  - [ ] **The guardrails G1 to G17** as one function each, called by the compiler, and by `can()` where `can()` applies one today. Refusal reasons are a closed catalog.
  - [ ] **The guardrail suite:** the sweep of ADR 0017 section 3 (every reachable role set × every action × the resource grid), with an assertion per invariant.
  - [ ] **The access suite format and runner** (`config/<domain>/tests/*.yaml`):
    - `people`, `resources` (with `like`) and `cases`;
    - each case has `id`, `who`, `do`, `on`, `expect` (`allow`, `deny`, `allow_masked`), an optional `reason` and an optional `pinned`.

    Results are case ids and reasons only.
  - [ ] **The gate:** `config_promotion_allowed(subject, facts)`, with every check of ADR 0017 section 5 and its evidence; `config_rollback_allowed`; and the containment table of the scopes for wider and narrower.
  - [ ] **The baseline document** = the sample in ADR 0017. `BASELINE` becomes `compile(baseline)` and the Python literal tables are deleted (ADR 0017 section 4, step 5).
  - [ ] **The equivalence proof:**
    - an autouse fixture runs the whole `packages/policy/tests` suite with `code` (the golden snapshot loaded as a `PolicySet`) and with `config` (the compiled document);
    - the CI job `policy:config-equivalence` runs `apps/api/tests/{tickets,queues,access,actions_api,roles,entities,signals,activity}` with `VIBESOAR_POLICY_SOURCE=baseline-document`.
- **Acceptance criteria**
  - [ ] `compile(baseline)` equals the golden snapshot byte for byte; every existing policy and API test passes under both sources; no existing test is changed
  - [ ] The guardrail suite passes on the baseline; for each guardrail there is a document that breaks it and is refused with its path (for example `roles.platform_admin.actions.ticket.read`, `approvals.actionRuns.critical`, `attributes.teams.knots-canary`, `roles.auditor.actions.ticket.comment`, a `config.*` key)
  - [ ] YAML tricks are refused: an anchor, an alias, a tag, a duplicate key, 300 KiB, a Unicode look-alike role name (tests)
  - [ ] The sweep runs in under 30 s in `make check`

### CF-012 The API reads the active policy (wave C1b, parallel to CF-011)

- **Owns:** the policy lookups only, in:
  - `apps/api/src/vibesoar_api/tickets/listing.py`;
  - `apps/api/src/vibesoar_api/queues/service.py`;
  - `apps/api/src/vibesoar_api/access/service.py`;
  - `apps/api/src/vibesoar_api/actions_api/service.py`;
  - `apps/api/src/vibesoar_api/actions_api/inbox.py`.
- **Tasks**
  - [ ] Replace every `from vibesoar_policy.engine import RULES` (and the other tables) with `active_policy()`. `reader_scope` builds its SQL from the active `PolicySet`, from enums only.
  - [ ] A test that no module under `apps/` imports a rule table (an import ban in `lint-bans` through the orchestrator if it lives in the `Makefile`).
- **Acceptance criteria**
  - [ ] Their tests pass unchanged; a test with `use_policy` (a `PolicySet` without GP-009's per-type reads) shows that the list scope and the single read both follow it

### CF-020 The configuration life cycle in the API (wave C2, slot 1)

- **Owns:**
  - `apps/api/src/vibesoar_api/config/` (new);
  - `packages/knots-sdk/src/knots/repository.py` (additive: `ContentRepository.read_path`; `FlowRepository` unchanged);
  - `packages/db/src/vibesoar_db/cli.py` and a new `vs-config` entry point (`check`, `activate` for break-glass, `verify`);
  - `docs/runbook.md` (section 9 break-glass, a new section "Configuration").
- **Tasks**
  - [ ] **The routes** of ADR 0017 section 5, except `simulations` (CF-022) and `evidence` / `as-of` (CF-024). The `config.*` rules are in code (G17).
  - [ ] **Sync and validation:**
    - commits touching `config/<domain>/` by mapped authors (`VIBESOAR_FLOWS_AUTHOR_DOMAINS`) are registered;
    - the files are hashed at the commit;
    - compile, guardrail suite and access suite run, giving `validated` or `invalid` with paths and case ids;
    - a removed access case is refused (`access_case_removed`).
  - [ ] **Deploy to TEST** with the change work item (C7), which must be an open `SVC-REQ` the caller can read. **Owner approval** (C1). **Promote** through `config_promotion_allowed`, with the files hashed again before. **Mark degraded** and **rollback** as in ADR 0017 section 2.
  - [ ] **Activation:** append to `config_activations`; the first start with none activates the baseline (`config.baseline_activated`); a release's config migration becomes a proposed version (`config.upgrade_proposed`). `vs-config check` compiles PROD against the code.
  - [ ] **Audit and activity:** one audit record per mutating route; from deploy-test on, one system note on the change work item (the texts in `vibesoar_api.activity.notes` through the orchestrator if needed).
  - [ ] **Break-glass** `vs-config activate` (ADR 0017 section 5), with a signed checkpoint and the banner flag.
- **Acceptance criteria**
  - [ ] API tests (a temporary git repository per test):
    - the author cannot promote (`own_commit`), nor can the deployer, a contributor or a gainer (`self_escalation`);
    - a gain without owner approval is refused (`owner_approval_missing`), and so is an owner approver who gains;
    - a missing change item, a hash mismatch and a shadow evaluation below C6 are refused;
    - an emergency narrowing passes without the shadow wait and is flagged.
  - [ ] Rollback is refused when the version is not degraded, when the target is not the immediate predecessor, when the predecessor fails today's guardrails or a pinned case, and when `restorePrevious: blocked`. Rollback is allowed for any admin otherwise, and audited
  - [ ] Every mutating route writes exactly one audit record, and from deploy-test on one system note (tests)
  - [ ] On the isolated stack: sync, validate, deploy, promote by `admin2`, activation visible in `config_activations`

### CF-021 Loading in every process and shadow evaluation (wave C2, slot 2)

- **Owns:**
  - `apps/api/src/vibesoar_api/config_runtime/` (new: loader, per-request snapshot middleware, `setup(app)`);
  - `apps/worker/src/vibesoar_worker/config/` (new: the same loader for the worker);
  - `apps/api/src/vibesoar_api/authz/guard.py` (only the shadow hook);
  - `apps/api/src/vibesoar_api/health.py` and `apps/worker/src/vibesoar_worker/health.py` (only the `config` part of `/readyz`).
- **Tasks**
  - [ ] **The loader:**
    - polls the active version at most every 5 s;
    - loads the compiled value and checks its hash against the hash in the audit record of the promotion;
    - runs the guardrail suite and the version's access suite in the process;
    - only then swaps.

    On failure it keeps the old version, writes `config.load_refused`, and the version becomes `degraded`. With no loadable version, `/readyz` fails (`config_unavailable`, G16). It writes `config_loads` with a heartbeat, and the metric `knots_config_version_info{domain,version}`.
  - [ ] **The snapshot:** each request and each worker task reads `active_policy()` once, and the kernel hook writes its version as `policyVersion`.
  - [ ] **Shadow evaluation:** while a version is `in_test`, every `authorize()` (and every policy call of the worker's automations and routing) is also decided with the candidate:
    - the answer is dropped;
    - counts per minute are flushed to `config_shadow_evaluations`: same, newly allowed, newly denied, per role, action, ticket type and reason pair;
    - no user, ticket or value is kept;
    - it is bounded (a candidate that raises counts as `error`, never fails the request).
  - [ ] **Approvals in flight:** `policy_version` is stored at submission, and decisions use the stricter requirement (ADR 0017, CF-T13).
  - [ ] **The integrity sweep:** hourly, the PROD commit is recompiled from git and compared with the active hash.
- **Acceptance criteria**
  - [ ] Two API processes on the isolated stack switch within 10 s of a promotion; no request mixes versions (test with a version that changes a read in the middle of a list)
  - [ ] A tampered `compiled` value (SQL as the owner, in the test) is refused by the loader and the version is marked degraded
  - [ ] Shadow evaluation of an unchanged candidate reports 100 % same; GP-009 removed in a candidate shows `newly_denied: analyst_l1 ticket.read firewall_request`; the request latency p95 grows by under 2 ms (benchmark in the report)
  - [ ] A waiting firewall request keeps its two steps after a candidate with one step is promoted (test)

### CF-022 Impact report and simulation (wave C2)

- **Owns:** `packages/policy/src/vibesoar_policy/config/impact.py` (new, pure) and `apps/api/src/vibesoar_api/access_simulation/` (new: `POST /config/rbac/simulations`, the impact computation called by CF-020 through a function it exports)
- **Tasks**
  - [ ] **The structural diff** of two `PolicySet`s, as role × action × ticket type, with wider, narrower or both (ADR 0017 section 3).
  - [ ] **The people:** every active user × reachable role sets (`users.roles`, `group_ids`, `clearance`): gains and losses; read count changes by type and classification through each version's `reader_scope` under that person's row security; the report is stored with its SHA-256 and its directory sync time.
  - [ ] **The simulation** as in ADR 0017. Callers:
    - `platform_admin` gets counts only, never a `ticketId`;
    - `auditor`;
    - the owner team;
    - `soc_lead` for people of their teams.

    A `ticketId` is only allowed when the caller reads it under PROD (otherwise 404). Every simulation is audited (`access.simulated`, without results).
- **Acceptance criteria**
  - [ ] Unit tests: GP-009 removed shows every person eligible for `analyst_l1`, `analyst_l2`, `incident_responder` or `soc_lead` losing `ticket.read` on the three firewall types (scope `global` back to `provenance`) and nobody gaining; demo v2 (C14) shows `pfrei` gaining `need-to-know:hr` and nobody losing
  - [ ] API tests: an admin's simulation has no ticket ids and no titles; a ticket probe for an item the caller cannot read is 404; every call writes one audit record
  - [ ] For the demo directory, the impact report is computed in under 10 s

### CF-023 The demo content: `config/rbac/` and its access suite (wave C2)

- **Owns:**
  - `config/` (new, repository root, like `flows/`: `config/rbac/*.yaml` = the baseline, `config/rbac/tests/*.yaml`, `config/README.md`);
  - `scripts/demo_config.py` (new);
  - `scripts/demo_reset.sh` (one step `config`, after `flows`);
  - the `Makefile` target `demo-config`.
- **Tasks**
  - [ ] **About 60 access cases** in the bank's words, each with a `why`, translated from today's policy tests:
    - the portal (ADR 0012);
    - four-eyes per path;
    - CID masked and revealed;
    - canary items (G3 of GAPS);
    - admin and auditor;
    - GP-009, as in the ADR sample.

    The pinned cases are the ones a rollback must never break.
  - [ ] **`demo_config.py`:** commits `config/rbac/` to `var/flows-repo` as `admin1`; sync; the baseline activation; then version 2 (C14) by `admin1` in TEST with `SVC-REQ` as the change item, its shadow evaluation running. It stops there: owner approval and promotion happen live in the demo (CF-040).
- **Acceptance criteria**
  - [ ] The suite passes on the baseline (`make config-test`) and fails with named cases on a document without GP-009
  - [ ] After a live reset on an isolated stack, Admin → Access configuration shows version 1 in PROD and version 2 in TEST

### CF-024 Evidence and point in time (wave C2)

- **Owns:** `apps/api/src/vibesoar_api/config_evidence/` (new: `GET .../versions/{v}/evidence`, `GET /config/{domain}/as-of`)
- **Tasks**
  - [ ] **The evidence bundle** per version: commit, author, structural diff, impact report hash and totals, shadow summary, both suites' results, approvals with times, change work item, activations, the processes that loaded it, rollbacks. It is exported as JSON and as a printable page (sanitized markdown), for auditors and platform admins, and audited as a read.
  - [ ] **As-of:** the version active at a time (from `config_activations`). "Could person X do Y on item Z at time T" is evaluated for an auditor, with the directory facts KNOTS recorded at that time (`directory.roles_synced`, `directory.groups_synced`).
- **Acceptance criteria**
  - [ ] API tests: the bundle holds no record values; the as-of answer follows a promotion and a rollback; only `auditor` and `platform_admin` read it

### CF-030 UI: Admin → Access configuration (wave C3, slot 3)

- **Owns:** `apps/web/src/config/` (new: pages and routes under Admin), `apps/web/src/admin/` (only the menu entry), `apps/web/src/i18n/` (the new keys)
- **Tasks**
  - [ ] **Domains and versions:** PROD and TEST, statuses, "loaded by n of n processes".
  - [ ] **The diff** as a role × action matrix with the per-type reads, wider in one colour and narrower in another (theme tokens), plus the text diff.
  - [ ] **The impact report:** gainers and losers, with the counts.
  - [ ] **"What would this person see and do":** choose a person and roles, PROD and the candidate side by side.
  - [ ] **The access suite** and the guardrail results; the shadow evaluation chart; the promote dialog with the gate checklist, the confirmations and `restorePrevious`; owner approval; mark degraded; rollback.
  - [ ] **For auditors:** the evidence bundle and an as-of picker.
- **Acceptance criteria**
  - [ ] Vitest for every page, a11y tests, all strings in the catalog, responses validated with the generated zod schemas
  - [ ] On the isolated stack: the gate refuses `admin1` for its own version with the reason shown; `admin2` promotes after `sbrunner`'s owner approval

### CF-031 UI matrix editor (wave C3, only if C2 stays as recommended)

- **Owns:** `apps/web/src/config/editor/` (new), `apps/api/src/vibesoar_api/config_editor/` (new: `POST /config/{domain}/proposals`), `packages/knots-sdk/src/knots/repository_writer.py` (new: local git writer with plumbing commands only and no shell, author the signed-in admin, committer `knots-api`; a GitLab writer stub that opens a merge request)
- **Tasks**
  - [ ] Edit a cell (role × action → scope, per-type read), approvals and attributes in forms that produce the same YAML a person would write. "Propose" commits and syncs, and the version enters the life cycle like any commit.
  - [ ] The writer is a deployment switch (`VIBESOAR_CONFIG_UI_EDITOR`, default off); it writes only `config/`, never `flows/`.
- **Acceptance criteria**
  - [ ] The editor cannot produce a document the compiler refuses without showing the path; the commit author is the signed-in admin; one audit record per proposal
  - [ ] With the switch off the route answers 404 and the API process cannot write the repository (test)

### CF-040 End to end, the first change, security review (wave C4, slot 4)

- **Owns:**
  - `e2e/tests/` (new spec files);
  - `e2e/operators/` (the demo change's steps);
  - `docs/threat-model.md` (a new section 14 "Configuration as content", rows CF-T1 to CF-T15 from ADR 0017);
  - `docs/customer-demos.md` and `docs/demo-script.md` (one demo step);
  - `CONFIG_SUMMARY.md`.
- **Tasks**
  - [ ] **e2e:**
    - the life cycle of demo version 2 (C14) through the UI: `admin1` deploys with `SVC-REQ`, `sbrunner` approves as owner, `admin2` promotes, `pfrei` then sees `uebaHr` unmasked;
    - a version that removes GP-009 is promoted, then marked degraded by `pfrei` and rolled back by `admin1`, and `avogel` reads FW-REQ-31402 again;
    - `admin1` cannot promote its own version;
    - the evidence bundle as `auditor1`.
  - [ ] **The security review** of the new surface (document parsing, the gate, loader integrity, the simulation as an oracle, the editor's writer, break-glass), with no open High or Medium.
  - [ ] **Demo step:** "the user's own rule, GP-009, is one line with its reason; here is who it affects; here is the change going through four-eyes".
- **Acceptance criteria**
  - [ ] The e2e specs pass on the isolated stack after a live reset; `vs-audit verify` OK; every config event is in the audit trail with `policyVersion`
  - [ ] The threat model rows have tests named for each mitigation

### Later (a later run, outlined only; each one: schema, guardrails, suite, owner approval, migration with a golden snapshot)

- **CF-050 `detection`:** `routing.yaml` and `suppressions.yaml`. Guardrails: never high or critical, mails never auto-closed. Owner: SOC lead. Shadow evaluation over real signals, as for flows.
- **CF-051 `sla`:** `sla_policies` and `VULNERABILITY_SLA_DAYS`.
- **CF-052 `compliance`:** reporting regimes and control frameworks (NFR-13). Owner: the compliance officer.
- **CF-053 `connectors`:** step providers and connector instances, secret references only.
- **CF-054 `platform`:** the behaviour settings now in env (ADR 0017 section 1), with the env bounds.
- **CF-055 `response`:** automation rule definitions and playbooks. Switching rules on and off stays operational.

## 4. After the issues

1. **E2E on an isolated stack:** full reset, the e2e suite with the new specs, `demo-play` with 0 failed.
2. **knots-test:** push and deploy with the homelab kit, then run the demo change (C14) there once.
3. **knots-prod:** propose the tag; deploy only after the user says so.
4. Write `CONFIG_SUMMARY.md`.

## 5. Waves

| Wave | Issues | Why |
| --- | --- | --- |
| C0 | CF-001 | Contracts, migration 0018, the kernel's `policyVersion`, the realm group, ADR 0017 accepted. One agent |
| C1a | CF-010 | Owns the policy package; everything after it builds on `active_policy()` |
| C1b | CF-011, CF-012 | The document and its proof of no behaviour change, and the API consumers, in parallel (disjoint paths) |
| C2 | CF-020, CF-021, CF-022, CF-023, then CF-024 | Life cycle, loading and shadow, impact and simulation, demo content; CF-024 starts as the first one finishes (at most 4 agents) |
| C3 | CF-030, CF-031 | UI; CF-031 only if C2 stays as recommended |
| C4 | CF-040 | End to end, the first change, review |

No two issues own the same path. CF-011 and CF-022 both live in `packages/policy/src/vibesoar_policy/config/`, but CF-022 owns only `impact.py` and starts after CF-011 is merged.
