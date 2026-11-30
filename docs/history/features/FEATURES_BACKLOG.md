# KNOTS features backlog: the SOC's daily work, owners, configuration and secrets

Tenth backlog, after `NOTEBOOKS_BACKLOG.md`. `CLAUDE.md`, the NFRs, the earlier backlogs and ADRs still apply. Where this file disagrees with them, this file wins. Run state lives in `FEATURES_PROGRESS.md`.

What the user asked for (2026-11-12), and what this backlog makes of it:

| User's words | Issue |
|---|---|
| "implement 1": propose a firewall change from the UI | FT-010 |
| "4, yes definitely": the owner team on Platform › Capabilities | FT-011 |
| "6, build out the UEBA capabilities, also consider a feed from a mature UEBA solution like Gurucul or Exabeam" | FT-020, FT-021 |
| "7, an easy but compliant way for the SOC to suppress things; maybe each playbook should allow for a config JSON where guardrails and config have to be set" | FT-030, FT-031 |
| "definitely 8": SLA policies as versioned configuration | FT-040 |
| "9 ok, lower prio": reporting regimes and control frameworks as configuration | FT-050 |
| "10 yes, secrets fetched from an external source like HashiCorp Vault or AKV (fake something or a simple open-source one for now)" | FT-060, FT-061 |
| "12 ok": the outbox accepts forged events | FT-080 |
| The orchestrator's fixes, proposed on 2026-11-12 | FT-001, FT-002, FT-003 |

Not in this run, by the user's decision:

- **Act on a phishing verdict automatically:** Microsoft Defender for Office 365 already does this (automated investigation and response, ZAP).
- **A full LGTM stack** (Loki, Grafana, Tempo, Mimir) and the API's `/metrics`: when there is a first customer.
- **Signed commits or verified pushers (item 11):** in production the content repository is the bank's GitLab with a protected `main` (merge requests only, no force push), and KNOTS takes the author from the authenticated merge request, not from the commit. The demo's local repository stays as it is (threat model KT-N7). Built with the first customer's GitLab; FT-090 records the decision in the threat model.

## 0. How the run works

As in the NOTEBOOKS run (`NOTEBOOKS_BACKLOG.md` section 0, `scripts/orchestration/README.md`, `AGENT_BRIEF.md`, `var/orchestration/briefs/rules.md`):

- one worktree and one agent per issue (`.worktrees/<branch>`, branch `vs-<id>-<short-name>`);
- **at most 4 agents at a time**; at most one slot stack (Docker) at a time on this PC;
- merges one at a time through `scripts/orchestration/mergequeue.sh`; at most 3 attempts per issue;
- push only to `origin` and to the bare repository on knots-test, never a force push; knots-prod only with the user's OK;
- never weaken a test, an acceptance criterion or a security rule; no real names, customers or credentials;
- agents never touch a stack they did not start, never the `vibesoar-*` containers, never the `vibesoar` database.

**Frozen paths.** Contracts (`packages/contracts*`), migrations, the API kernel and the policy are frozen unless an issue owns them. A needed change goes into the agent's report under "Contract change needed", as an exact diff; the orchestrator applies it as a `[CONTRACT]` commit on the agent's branch. Issues in one wave that each change contracts regenerate `openapi.json` and `packages/contracts-ts`: the orchestrator merges them one at a time and regenerates on the next branch.

**Migration numbers.** The latest migration on `main` is `0035_action_run_chains.py`. Each migration takes the next free number when its issue starts; at merge the orchestrator sets `down_revision` to the head at that moment.

**The demo keeps working.** `make demo-reset`, `make demo-play` (0 failed), `make demo-showcase` and `e2e/operators/` pass at the end of the run (FT-090). An issue that changes what the demo shows says so under "e2e change needed", and FT-090 restores the demo.

**Configuration as content (ADR 0017).** Every new configuration domain of this run (FT-030, FT-031, FT-040, FT-050, FT-061) follows ADR 0017's life cycle exactly: a safe YAML reader, a strict schema, guardrails in code, a suite, sync, deploy to TEST with a justification, impact, owner approval bound to the hashes, four-eyes promotion, degraded, bounded rollback, break-glass, loading with verification, and a golden snapshot of today's behaviour as version 1. No domain changes behaviour on the day it is merged: version 1 is today's values, byte for byte where today has values.

**Stop and ask.** The run stops for the user at:

1. FT-030's ADR 0025 (suppressions and guardrails): the orchestrator reviews it, and shows the user its decisions before FT-030 builds and FT-031 starts;
2. FT-021: if no public API documentation of the chosen UEBA product is reachable, the agent reports what it modelled on;
3. FT-060: if a provider needs a new container image (OpenBao), the image, its licence and its size go to the user before compose changes.

**Isolated stacks.** Slot k uses compose project `knots-ft-k`, `E2E_IMAGE_TAG=ft-k`, env file `var/isolated-ft-k.env`, and the GAPS ports shifted by (60 + k) × 100 (`e2e/stack/README.md`, "The isolated stack").

| Slot | Issue | Why it needs a stack |
| --- | --- | --- |
| 1 | FT-003 | the full e2e suite in more than one order |
| 2 | FT-060 | the worker resolves connector secrets from the external provider against the mock world |
| 3 | FT-090 | the run's proof: live reset, the full e2e suite, `demo-play`, `demo-showcase` |

## 1. Waves

| Wave | Issues | Starts |
| --- | --- | --- |
| F1 | FT-001, FT-002, FT-010, FT-011 | now |
| F2 | FT-003, FT-020, FT-021, FT-030 (ADR first), FT-040, FT-060, FT-080 | as F1 slots free, in this order: FT-030, FT-060, FT-040, FT-020, FT-021, FT-080, FT-003 |
| F3 | FT-031 (after ADR 0025 accepted), FT-061 (after FT-060), FT-050 | as F2 slots free |
| F4 | FT-090 | after everything else is merged |

## 2. Issues

### Wave F1

#### FT-001 The editor page says when the editor is off

- **Found:** with `KNOTS_EDITOR` off (the default), `/admin/capabilities/<capability>/notebooks/<notebook>/edit` shows the browser's raw 502 from `/editor/`.
- **Build:** the edit page knows whether the editor is on (from the API, not by probing `/editor/`) and, when it is off, says so in the page with the one-line how-to (`KNOTS_EDITOR=on`, `docs/homelab.md` section 7). No change when the editor is on. Find out first which API field or route already says it; if none, a contract change.
- **Owns:** the edit page and its messages in `apps/web/src/capabilities/` (or wherever the edit page lives), `apps/api/src/vibesoar_api/notebook_drafts/` (only a read of the editor switch), their tests.
- **Acceptance:** a Vitest for both states; the API test for the switch; i18n strings in the catalog; `make check`.

#### FT-002 Every life-cycle route commits before it answers

- **Found (BD-011, BD-015):** the deploy, promote, degrade and rollback routes still answer before their transaction commits, so a fast follow-up request can act on old state. Draft submit and discard change git before the database commit (`notebook_drafts/service.py`), so a failed commit leaves git and the database disagreeing.
- **Build:** each route commits before it answers, as BD-011 and BD-015 did for theirs. Draft submit and discard: the database decides first and git follows, or a failed commit is compensated so that git and the database never disagree; say which and why.
- **Owns:** the route and service modules involved (find them: `apps/api/src/vibesoar_api/notebooks/`, `notebook_drafts/`, `connector_content/`, `config/` as needed), with their tests.
- **Acceptance:** for each route, a test that fails before the fix (a follow-up request right after the answer sees the new state); for drafts, a test where the commit fails and git is unchanged (or compensated); no assertion weakened; `make check`.

#### FT-010 Propose a firewall change from the UI

- **Found:** `createFirewallChange` exists in the API; the change assessment (`ChangeAssessmentPanel`) shows only on changes proposed through the API. Open follow-up of the LIVE run: `FirewallChange.assessment` and `FirewallRule.recertification` in the contract.
- **Build:** a "Propose change" form from a firewall rule (modify, narrow, remove) and from a ticket (new rule), that creates an `FW-REQ` or `FW-CHG` through the existing API. Before submit it shows the assessment (path analysis, risk, conflicts with existing rules, provenance of the rules it touches) as a preview. After submit the ticket follows the request workflow: four-eyes approval (requester ≠ approver, NFR-05), push with dry-run preview (NFR-16), verify. The demo: narrowing rule `#88` (Office-Clients to Srv-Finance SMB) to Finance only, linked to `FW-REQ-31402`.
- **Owns:** `apps/web/src/firewall/`, `apps/api/src/vibesoar_api/firewall/` (only what the form needs), their tests, the firewall README sections. Contract additions are a contract change.
- **Acceptance:** Vitest for the form, the preview and validation; API tests for any route change; the e2e flow written as a new spec file under `e2e/tests/` (proven in FT-090); every mutating call one audit record and one activity entry; i18n; `make check`.

#### FT-011 The owner team on Platform › Capabilities

- **Builds on:** ADR 0024 (accepted 2026-11-12, `CODEOWNERS` semantics), section O8's follow-up.
- **Build:** the capability page shows the **owner in force** (team name and how it came to be: shipped baseline or the promotion that set it, with version, date, approver and promoter), and a **declared, pending owner** when a commit declares another `ownerGroupId` that no promoted version carries yet ("ownership moves to `soc-l2` when the next request notebook of detection is promoted; the CISO office approves"). The owner history: each change of owner in force with its promotion. One resolver: the same code the gate uses (`owner in force`), never a second implementation.
- **Owns:** `apps/api/src/vibesoar_api/capabilities/` (read only, using the gate's resolver), the capability page in `apps/web/src/capabilities/`, their tests. The contract field on `CapabilityPage` is a contract change.
- **Acceptance:** API tests for baseline, promoted change, pending change, missing and unknown owner; Vitest for each state; deny by default (who may read it: the same readers as the capability page); `make check`.

#### FT-012 Notebooks in tier folders inside each capability

- **Asked:** the user, 2026-11-13: "create subfolders for all the notebooks so they are not all in one big list ... maybe tier makes more sense". The editor opens one capability folder (detection: 31 notebooks in one list).
- **Build:** inside each capability, `bronze/` (Bronze and Bronze requests), `silver/`, `gold/`, `act/`, `decide/`; `capability.yaml`, `fixtures/`, `scenarios/`, `tests/` stay where they are. **Notebook ids and file names do not change** (`detection/bronze-defender-endpoint`, file `bronze/bronze-defender-endpoint.ipynb`): flows, canaries, promotions, approvals, hashes keyed by id and the history keep working. Every place that maps an id to a path or a path to an id goes through one resolver (connector SDK); a notebook in the wrong tier folder, or still at the old flat path, is refused with a reason code. Existing installations: one move commit in the content repository (a `vs-` command or the sync, idempotent, audited, owner approval not needed because nothing changes but the path; say so in the report if you find otherwise), open editor drafts from before the move still submit (git rename detection, test), the demo flows repository and the homelab reset follow. The editor's kernel launcher still finds `capability.yaml` (it searches upwards).
- **Owns:** `capabilities/`, the path handling in `packages/connector-sdk` (content), `apps/worker` (notebooks, connectors, kernels, catalogs), `apps/api` (notebooks, connector_runtime, connector_content), `infra/editor/`, `scripts/capabilities_baseline.py`, `scripts/demo_config.py`, their tests and READMEs. Contracts do not change; if one must, it is a contract change.
- **Acceptance:** every notebook in its tier folder; `make check` (notebooks-test 88 of 88 included); a test that the flat layout is refused after the move and that the move command is idempotent; an old draft submits; `make demo-reset` on a slot shows the folders in the editor and every capability still on Gold.

### Wave F2

#### FT-003 End-to-end specs independent of their order

- **Found:** `09-audit`, `03-live`, `06-admin`, `08-layers` (and `18-capabilities` test 11 after `08-connectors`) pass only after other specs ran; pfrei's role state leaks between specs.
- **Build:** each spec sets up what it needs (or uses a fixture) and leaves the shared state as it found it. No spec is removed, skipped or weakened.
- **Owns:** `e2e/tests/`, `e2e/fixtures/` (or the helpers folder), `e2e/stack/` scripts only if needed.
- **Acceptance:** on slot 1, the suite passes in its normal order, in reverse order, and each named spec alone; the evidence is the three Playwright reports.

#### FT-020 UEBA: the risk explained, to the people allowed to see it

- **Found:** the web shows the public UEBA score only; the HR factors (`uebaHr`, `confidential`, need-to-know topic `hr`) reach the people who now hold that topic (CONFIG run C14) but are never shown.
- **Build:**
  - per user, a risk page: the score over time, the contributing factors with their weights and the events behind each (sign-ins, privilege use, data access, peer-group deviation), the linked tickets and entities;
  - the HR factors show only to holders of the topic; everyone else sees that a masked factor exists, never its value (NFR-07); each unmasked read one sensitive-read audit record;
  - from the page, "open a case" creates an incident with the factors as context;
  - the factor list and weights stay what the UEBA worker computes today (no change of score).
- **Owns:** `apps/web/src/ueba/`, `apps/api/src/vibesoar_api/` UEBA read routes (find the module; new routes are a contract change), their tests.
- **Acceptance:** API tests for masking per role and topic and for the audit record; Vitest for each state; the demo user with the highest score shows a story an analyst can follow; `make check`.

#### FT-021 A feed from an external UEBA product

- **Decide and report first:** Exabeam (New-Scale Analytics) or Gurucul, by the published API documentation reachable from here. Prefer the one whose API is documented publicly; give the URLs. If neither is reachable, stop and report (stop point 2).
- **Build:**
  - a mock of that product in `packages/connectors-mock/` (fictional users of the demo world, `.example` domains): notable users or risk scores, the anomalies behind them, paging and auth as the real API documents them;
  - its connector and Bronze, Silver notebooks under `capabilities/ueba/`, so the external score lands as UEBA Gold next to the built-in one, with its source named;
  - the UEBA capability's `detect` step provider can be `builtin`, the external product, or both (the step-provider model of `CLAUDE.md` section 1); with both, the page of FT-020 shows each score with its source, never a blended number that hides one;
  - default: the built-in score only, so the demo is unchanged until switched.
- **Owns:** the new mock module and its tests, the new connector folder and notebooks under `capabilities/ueba/`, their tests. Changes to existing UEBA notebooks, the Gold contract or the step providers are contract changes. The golden wire log stays frozen: the new product's requests go to a new golden file.
- **Acceptance:** `notebooks test` for every new notebook; the broker's sealing and declared-requests rules hold for the new source (tests); the switch off changes nothing (equivalence on the demo world); `make check`.

#### FT-030 Suppressions the SOC can set, inside guardrails the owners set (ADR 0025 first)

- **The user's ask:** "an easy but compliant way for the SOC to suppress things; maybe each playbook should allow for a config JSON where guardrails and config have to be set."
- **Step 1, the ADR (stop point 1):** write `docs/adr/0025-...md` with the design below, and stop. The orchestrator reviews it with the user before step 2.
  - **Two levels.** The *guardrails* are versioned content under ADR 0017 (a new domain, `config/detection/`, CF-050), owned by the SOC lead, approved and promoted like any configuration. The *suppressions themselves* are operational records the SOC creates in the UI within those guardrails, without a commit: easy for the analyst, compliant because the limits are reviewed content.
  - **A suppression** names: a scope (detection rule or source, plus entity, entity kind or attribute match), a reason, the creating ticket, an expiry, and what happens to a match (close as suppressed with a system note, or lower priority). Never silent: every match is counted, kept and searchable.
  - **Guardrails (examples to settle):** never for high or critical; mails never auto-closed; the maximum expiry (for example 30 days, renewable with a review); the widest scope allowed per role; a second approver (SOC lead) above a scope or duration; requester ≠ approver (NFR-05); a suppression that would have hidden a later true positive raises a review.
  - **Playbook configuration (for FT-031):** each playbook declares a configuration schema (JSON Schema) with its guardrails (blast radius, allowed targets, approval above a risk class); the values are versioned content in the same way, and a playbook without a complete configuration cannot run.
  - **Evidence:** per suppression, its matches, its approvals and its expiry; a report for internal audit.
- **Step 2, after the ADR is accepted:** build the suppressions: the domain with its schema, guardrails, suite and golden version 1 (no suppressions, today's behaviour), the records and their migration, the API, the analyst's "Suppress similar" in the ticket and the signal view with a preview of what it would have matched in the last 30 days, the SOC lead's approval inbox, expiry and review.
- **Owns:** `docs/adr/0025-*.md`; then `config/detection/`, a new API module `apps/api/src/vibesoar_api/suppressions/`, the worker's matching step (the module where signals become tickets; find it), `apps/web/src/` new `suppressions/` folder and the ticket and signal view entries, a new migration, their tests. Policy and contracts are contract changes.
- **Acceptance (step 2):** guardrail tests (each one refuses with a reason code); a suppression never hides a high or critical signal (test); every match is counted and visible; expiry ends it (test with a frozen clock); one audit record and one activity entry per create, approve, renew and expire; the domain's version 1 changes no detection outcome (equivalence on the demo world); `make check`.

#### FT-040 SLA policies as versioned configuration

- **Found:** `sla_policies` (database, seeded) and `VULNERABILITY_SLA_DAYS` (environment) decide every SLA clock; ADR 0017 CF-051 planned this domain.
- **Build:** the `sla` domain under ADR 0017: `config/sla/` with per ticket type and priority the response and resolution targets, business hours or 24/7, pause states, and the vulnerability days per severity; guardrails (a target can only be shortened without the owner's approval; never longer than the regulatory clock where one applies; every ticket type has a policy); owner: the head of SOC operations, or the CISO office until a team exists (ADR 0024 M1 pattern). Version 1 is today's values, byte for byte. A promotion applies to new tickets; running clocks keep their policy (say why, or propose otherwise).
- **Owns:** `config/sla/`, the SLA code in `apps/api/src/vibesoar_api/tickets/sla.py` and `apps/worker/src/vibesoar_worker/detection/sla.py` and `vulnerability_priority/` (only the SLA lookups), the domain's compiler and suite (where the RBAC domain's live), a migration if needed, their tests. The admin page entry for the new domain follows the existing Access configuration pages; changes to shared config UI are a contract change.
- **Acceptance:** golden snapshot equal to today's values; tests that each guardrail refuses; a promoted shorter target applies to the next new ticket (test); `make check`.

#### FT-060 Secrets from an external provider: HashiCorp Vault API and Azure Key Vault

- **Found:** `vibesoar_connector_sdk.secrets.SecretsProvider` with a development file provider; the database stores references only (NFR-08).
- **Build:**
  - a provider for the **Vault KV v2 HTTP API** (works with HashiCorp Vault and OpenBao), auth by AppRole, the role id and secret id read from files (never env values in logs);
  - a provider for **Azure Key Vault** (`GET {vault}/secrets/{name}`, OAuth client credentials against Entra ID);
  - both with timeouts, a short cache with a maximum age, rotation (a new version is picked up without a restart), and redaction of every value handed out (the existing `SecretRedactor`);
  - for the demo: a fake Key Vault in the mock world (`packages/connectors-mock/`) and, if the user agrees (stop point 3), OpenBao in compose; otherwise a Vault-API mock in the mock world;
  - selection by one setting (`VIBESOAR_SECRETS_PROVIDER=file|vault|azure-key-vault`), default `file`, so nothing changes until switched;
  - the provider's own bootstrap credential, its rotation and the break-glass path in `docs/runbook.md`.
- **Owns:** `packages/connector-sdk/src/vibesoar_connector_sdk/secrets.py` and new modules beside it, new mock modules in `packages/connectors-mock/`, the worker's provider wiring (find it), `docs/runbook.md` (the secrets section), their tests. Compose and homelab changes after stop point 3, in `infra/`.
- **Acceptance:** provider tests against the mocks (found, not found, denied, timeout, rotated, value never logged or returned by the API); on slot 2 the worker resolves every demo connector's secrets through the chosen provider and the demo plays; `make check`.

#### FT-080 The outbox refuses forged events

- **Found:** threat model F-OUTBOX-APPEND (Low): `app_rw` may append outbox events for any ticket (`WITH CHECK (true)`), also one it cannot see, so a compromised API could add forged history that the activity consumer turns into notes and the audit writer chains. Related: LT-C5 (the API and the worker share the login `vibesoar_app`).
- **Find out first and report:** what a database-side check can bind an event to (the session's actor setting, the ticket's visibility, the event kind per writer), and whether separate logins for the API and the worker are feasible in this run (migrations, compose, homelab, the realm unaffected).
- **Build:** the append check (a ticket the session can see, the actor equal to the session's actor, the event kinds each writer may emit), and separate logins if the finding says they are feasible; the threat model rows updated.
- **Owns:** a new migration, the outbox writer (`packages/db/`), `packages/audit/` (only the consumer side if needed), `docs/threat-model.md` (the two rows), their tests. Compose and homelab changes for separate logins are a contract change, given as a diff.
- **Acceptance:** a test where an event for an invisible ticket, or with another actor, is refused by the database; every existing writer still writes (the full suite); `make check`.

### Wave F3

#### FT-031 Playbooks with a required configuration and guardrails

- **After:** ADR 0025 accepted.
- **Build:** as ADR 0025 decides: each playbook declares its configuration schema and guardrails; the values are versioned content (the `response` domain, CF-055); a playbook whose configuration is missing or outside its guardrails cannot start (reason code); the preview shows the configuration in force. Version 1 is today's behaviour for every shipped playbook.
- **Owns:** `apps/worker/src/vibesoar_worker/playbooks/`, the shipped playbook files, `config/response/`, their tests. Contracts (`vibesoar_contracts.playbooks`) are a contract change.
- **Acceptance:** per guardrail a refusing test; version 1 equivalence for every shipped playbook; `make check`.

#### FT-061 Connector instances as configuration, secret references only

- **After:** FT-060.
- **Build:** ADR 0017's `connectors` domain (CF-053, ADR 0018 K9): connector instances (product, base URL, tenant, the secret reference, the step providers per capability) as versioned content with owner approval of a new instance or a new base URL; the worker loads them like every domain; version 1 is today's single mock-world instance from the environment.
- **Owns:** `config/connectors/`, the worker's instance loading, the compiler and suite, a migration if needed, their tests.
- **Acceptance:** a new base URL needs the owner approval (test); a reference that the provider cannot resolve degrades that connector only (NFR-12, test); version 1 equivalence; `make check`.

#### FT-050 Reporting regimes and control frameworks as configuration (lower priority)

- **Build:** ADR 0017's `compliance` domain (CF-052, NFR-13): FINMA, Swiss ISG (BACS) and DORA regimes and the control framework as versioned content owned by the compliance officer; version 1 is today's data.
- **Owns:** `config/compliance/`, `packages/compliance/` loading, its tests.
- **Acceptance:** version 1 equivalence of every deadline and control; a deadline change needs the owner approval (test); `make check`.

#### FT-022 Pick the UEBA score source: built in, Exabeam, or both

- **After:** FT-020 and FT-021 merged.
- **Found in FT-021:** Exabeam's data reaches Silver (`silver.ueba_risk_alerts`) and Gold (`ueba.external_risk`), but nothing selects it: UEBA's `detect` step still names only `builtin`.
- **Build:** the UEBA `detect` provider `builtin`, `exabeam` or `builtin+exabeam` (a `ProviderId`, owner approval as every provider switch); the user's external score under `attributes.uebaExternal.exabeam`; FT-020's risk page shows both scores side by side with their sources, the external one marked as Exabeam's alert risk (its public API has no per-user score). Default stays `builtin`.
- **Owns:** the UEBA capability's provider wiring, FT-020's risk page and route serializer, their tests. Contracts are a contract change.
- **Acceptance:** with `builtin` nothing reads Exabeam's data (test); with both, the page shows both and which is which (Vitest, API test); the switch needs the owner approval (test); `make check`.

#### FT-081 A database login of its own for the worker

- **After:** FT-080 merged.
- **Found in FT-080:** the append check's login registration (`outbox_system_logins`) only becomes a boundary once the worker connects with its own login. FT-080 gave the infra change as a diff (`var/orchestration/handoffs/ft081-worker-login.diff`: compose, homelab, Makefile, `demo_reset`).
- **Build:** apply and prove that diff on an isolated slot: the worker's login `vibesoar_worker` registered, the API's login refused a system kind even in system scope; the homelab needs `make homelab-init` before `up` (runbook).
- **Owns:** `infra/docker-compose.yml`, the homelab kit, the Makefile targets the diff touches, `scripts/demo_reset.py`, `.env.example`, the runbook section, their tests.
- **Acceptance:** the refusal test on a live stack; `make demo-reset` and the e2e suite pass on the slot; `make check`.

#### FT-062 The API's connector runtime follows the connectors domain

- **After:** FT-061 merged.
- **Found in FT-061:** the worker resolves connector instances from the loaded `connectors` version; the API's own connector runtime (`vibesoar_api.connector_runtime`: instances, loader, activation) still builds them from the environment. That equals version 1, but a promoted version 2 (a new base URL, a remapped secret reference) would reach the worker and not the API.
- **Build:** mirror the worker's change: the API's instances come from the loaded version (bound per request as the worker binds per job), the loader rebuilds a broker when its instance changes, an unresolvable reference degrades that connector only. Also: the step-provider consumer switch (FT-061 contract 3) gets tests of its own, and a polled reload against a database replaces the unit-only drift test.
- **Owns:** `apps/api/src/vibesoar_api/connector_runtime/`, their tests.
- **Acceptance:** a promoted v2 with a new base URL reaches the API's broker (test); an unresolvable reference degrades that connector only (test); `make check`.

#### FT-091 The users enrichment finds become nodes of the entity graph (bug)

- **Found in FT-081's slot run:** `e2e/tests/20-ueba-risk.spec.ts` failed: `user:u10227` (SEC-INC-48198) was never in the graph, so UEBA skipped it (`not_in_graph`) and the risk API answered 404.
- **Root cause:** only detection's `ensure_entities`, the seed and the joiner route create `user:` nodes. A "history" story's alerts are never ingested, so its user was found by enrichment in AD and Entra but never written to the graph. Not a regression; the spec had never passed on a stack.
- **Build:** after the sections, every user that `identity_risk` or `access` found becomes a `user` node if the graph does not know it (as BD-006 does for firewall rules); a known user only gains the source.
- **Owns:** `apps/worker/src/vibesoar_worker/enrichment/`, its tests.
- **Acceptance:** a test that fails before the fix; 20-ueba-risk alone passes after a fresh reset on a slot; `make check`.

### Wave F4

#### FT-092 Suppressions follow-ups: the SOC lead step, the intake after a reset, the menu (bug)

Found in FT-030 step 2c's slot run (`FEATURES_PROGRESS.md`, 2026-11-14).
- **Build:**
  - **The SOC lead step:** K. Zimmermann (team `soc-leads`, capability `orchestration`) is refused the `soc_lead` step of a suppression with `approver_lacks_role`, because `decideSuppression` requires a detection or UEBA team. ADR 0025 Q1 says the SOC leads own detection. The `soc_lead` step accepts a `soc_lead` in the detection owner group (`owner_for(settings, DETECTION)`), with a refusing and an allowing test; the peer step is unchanged.
  - **Intake after a reset:** `--force-recreate worker` can kill a running `vibesoar.signals.poll`; the job stays `doing`, holds its lock, and no source is polled again. A stalled-job recovery in the worker (procrastinate's stalled jobs, retried or failed after the heartbeat's maximum age), with a test; `demo_reset.sh` only if the worker can't do it alone.
  - **The menu:** `/signals` and `/suppressions` get sidebar entries for the roles that read them; specs 07, 14 and 15 are updated to the new menu, not loosened.
  - **The incident's suppressed-context section** renders nothing on a 404 (a reader of a masked `cid` incident), not "unavailable".
  - **Tests the run left open:** e2e for renew, withdraw, flag, the downgrade outcome and suspend-all; the 30-day request with K. Zimmermann's SOC lead step (S9 step 4); the detection shadow evaluation against a real deploy-test window; the suppression inbox over HTTP; the API-side true-positive scan.
- **Owns:** `apps/api/src/vibesoar_api/suppressions/`, the worker's stalled-job recovery, `apps/web/src/suppressions/`, the sidebar entries, `e2e/tests/21-suppressions.spec.ts` and the menu checks of specs 07, 14 and 15; their tests.
- **Acceptance:** the tests above; 21, 07, 14 and 15 pass alone after a fresh reset on a slot; three resets in a row leave signal intake running; `make check`.

#### FT-093 Configuration follow-ups: the demo flows repository, the 503 scope, the migration paths

Found in FT-040, FT-050, FT-031 and FT-030.
- **Build:**
  - `scripts/demo_config.py` commits `config/sla`, `config/compliance`, `config/connectors`, `config/detection` and `config/response` to the demo flows repository, as it does `config/rbac`.
  - `e2e/tests/13-config.spec.ts` scoped to the RBAC card (six domains are listed now, so "Sync from the repository" matches six buttons).
  - **A broken SLA or compliance version** answers 503 to every request today. Scope it: a domain that cannot load fails closed only for the routes that need it (ticket creation and SLA computation for `sla`, reporting obligations for `compliance`), with a reason code and a readiness warning; every other route keeps working (NFR-12). An ADR addendum to the configuration ADR records it.
  - The runbook's SLA and compliance migration paths, and `vs-config adopt` for compliance as it exists for the others.
  - SLA3's 24 h ceiling against a shorter reporting deadline: find whether a reporting clock can be shorter than the SLA ceiling allows, and either refuse such a version in the guardrails or document why not.
  - The response impact report shows the preview comparison, not only the structural diff (FT-031).
- **Owns:** `apps/api/src/vibesoar_api/config/`, `scripts/demo_config.py`, `e2e/tests/13-config.spec.ts`, the runbook's configuration sections, the configuration ADR's addendum; their tests.
- **Acceptance:** a test per refusal and per scoped 503; 13-config passes alone after a fresh reset on a slot; `make check`.

#### FT-094 e2e and UEBA follow-ups

Found in FT-003, FT-091 and FT-081.
- **Build:**
  - 01 "4:30 purge mail": the Recent runs card refreshes when the run succeeds (the UI bug, with a Vitest test).
  - 11 "sign out with Keycloak stopped" flakes: find the cause (the readiness poll never sees Keycloak down) and fix it, or prove it is the test and fix the test without loosening it.
  - Spec 19 declares `changesWorld("rule #88 narrowed")`, and 01's rule #88 checks hold on a narrowed rule.
  - Spec 20 calls `ensureC14InProd` in a `beforeAll`.
  - Spec 18 test 7's wait for the definitions goes, now that the invalidate fix is in.
  - The risk page's "Linked work items" for a history story's user (SEC-INC-48198 has no `entityRef` link).
  - The audit record count after a reset varies (3272 against 3316): prove it is timing only, or fix it.
- **Owns:** the e2e specs named, the runs card, the UEBA risk page, the history stories' seed links; their tests.
- **Acceptance:** each named spec passes alone after a fresh reset and in the full suite on a slot; `make check`.

#### FT-090 The run's proof, docs and security review

- **Order (2026-11-14):** after FT-092, FT-093 and FT-094 are merged. They take the run's code follow-ups listed below; what they leave open, FT-090 records in the summary. FT-090 also records ADR 0026 (third-party image licences) in the threat model and the summary, and the follow-ups left from FT-060 step 2: the API's connector secrets through OpenBao, OpenBao in the homelab kit (needs TLS), `make images-sbom` and the `sbom:images` job's first run.
- **Build:**
  - on slot 3: live reset, the full e2e suite (with FT-003's order independence and FT-010's new spec), `demo-play` 0 failed, `demo-showcase`, `vs-audit verify`;
  - the security review of the new surface (suppressions, guardrails, the secrets providers, the UEBA feed, the firewall form, the outbox check), with no open High or Medium;
  - the threat model: the new rows, and KT-N7's production answer (protected `main` in the bank's GitLab, the author from the authenticated merge request);
  - demo steps in `docs/customer-demos.md` and `docs/demo-script.md`: the analyst narrows rule #88 from the UI; the SOC suppresses a noisy rule within its guardrails; the owner page shows the CISO office;
  - `FEATURES_SUMMARY.md`.
  - follow-ups found in the run: `scripts/demo_config.py` commits `config/sla`, `config/compliance` and `config/connectors` to the demo flows repository; `e2e/tests/13-config.spec.ts:572` scoped to the RBAC card (four domains are listed now); a broken SLA or compliance version answers 503 for every request (decide fail-closed per domain or degrade); the runbook's SLA and compliance migration paths and a `vs-config adopt` for compliance; SLA3's 24 h ceiling against a shorter reporting deadline; the owner group per domain (`compliance-office` proposal, FT-050). From FT-031, FT-030 and FT-091: `scripts/demo_config.py` also commits `config/detection` and `config/response`; the response impact report shows the preview comparison, not only the structural diff; the detection shadow evaluation against a real deploy-test window, the suppression inbox over HTTP and the API-side true-positive scan get tests; the risk page's "Linked work items" for a history story's user (SEC-INC-48198 has no entityRef link); the audit record count after a reset varies (3272 against 3316), check it is timing only.
- **Owns:** `e2e/` (restoring the demo only), `docs/threat-model.md`, `docs/customer-demos.md`, `docs/demo-script.md`, `FEATURES_SUMMARY.md`.
- **Acceptance:** the proof's results in the summary; every finding fixed with a test or accepted as Low with a reason.
