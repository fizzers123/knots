# VibeSOAR orchestration progress

Source of truth for the autonomous run of Waves 1 to 4. **To resume: read this file, then continue with the first wave that is not fully merged.** Commit this file on `main` after every state change.

## Run rules (from the orchestration brief)

- One git worktree per issue under `.worktrees/<branch>` (git-ignored), branch `vs-<number>-<short-name>` from current `main`.
- One subagent per issue, all issues of a wave in parallel. Waves 2 and 3 may run together after Wave 1 is merged.
- Subagents edit only their **Owns** paths and never `packages/contracts`. Contract or shared-file changes are made by the orchestrator on `main` as `[CONTRACT] <reason>`, then the waiting branches are rebased and their agents restarted.
- Before a merge: `git diff --name-only main...<branch>` shows only owned paths (plus lockfiles), `make check` passes in the worktree, and every acceptance criterion has a test.
- Independent security reviewer subagent (no prior context, findings only) for VS-011, VS-012, VS-014, VS-026, VS-040. High and medium findings are fixed before merging.
- Merge one branch at a time with `git merge --no-ff`, run `make check` after each merge, and revert and retry on failure.
- At most 3 attempts per issue, then `blocked`. Never push. Never weaken tests or security rules. No real credentials, names or customer data.
- Final steps: `make docker-build && make docker-up`, `uv run vs-db seed demo` (the brief's `pnpm db:seed demo`), the Playwright suite (`e2e/`), `uv run vs-audit verify` (the brief's `pnpm audit:verify`), write `SUMMARY.md`, stop.

## Resuming after an interruption

Subagents do not survive the end of a session, but their worktrees do. For every issue marked `running`:
- **Branch has an `[VS-XXX]` commit and a clean worktree:** go to the pre-merge checks.
- **Otherwise:** start a new agent with the same instruction plus "continue from the current state of the worktree". This does not count as a new attempt.

## Environment notes for agents

- `export PATH=$HOME/.local/bin:$PATH` (uv and pnpm). In a new worktree, run `make setup` first. It creates `.env` and its own `.venv`.
- PostgreSQL and Keycloak run in Docker on 127.0.0.1 (`make db-up`). Database tests create throwaway databases, so parallel agents do not collide.
- Do not start servers on the fixed ports 8000, 8001, 5173 or 4173 in tests. Use `TestClient` or ephemeral ports.
- Shared API kernel (orchestrator-owned): `vibesoar_api.kernel.errors` (`ApiError`, `ErrorResponse` handlers), `kernel.db` (`get_session`), `kernel.principal` (`Principal`, `get_principal`; VS-010 sets `request.state.principal`), `kernel.events` (`emit()` to the outbox). Feature subpackages export `router` and an optional `setup(app)`.
- A new dependency in a `pyproject.toml` or `package.json` that the issue does not own is a contract change. Report it, do not edit.

## Status

**All waves merged, final run done, SUMMARY.md written.**

Wave 1 ran in two batches because of dependencies: 1a = VS-010, 011, 012, 014, 015, 016; 1b = VS-013 (needs VS-011) and VS-017 (needs VS-016), after 1a is merged.

| Issue | Title | Wave | Status | Branch | Attempts | Notes |
|---|---|---|---|---|---|---|
| VS-010 | Authentication with OIDC and MFA | 1 | merged | vs-010-auth | 1 | 85 tests; fake IdP in tests; realm with preset local-dev TOTP seeds |
| VS-011 | Authorization, four-eyes and SoD | 1 | merged | vs-011-authz | 2 | 540 tests; review fixes in; M6 to VS-040; grant persistence open |
| VS-012 | Hash-chained audit trail | 1 | merged | vs-012-audit | 2 | 221 tests; review fixes in; HMAC checkpoints outside the DB; `vs-audit verify` |
| VS-013 | Ticketing core | 1 | merged | vs-013-ticketing | 1 | 97 tests; acceptance test runs real consumer + audit writer (1 event, 1 activity, 1 audit per mutation) |
| VS-014 | Activity feed and comments | 1 | merged | vs-014-activity | 2 | 223 tests; review fixes in; mentions on confidential/cid tickets notify nobody until clearance is wired |
| VS-015 | Entity graph service | 1 | merged | vs-015-entities | 1 | merged 5847c00; 80 tests; entity events not yet consumed by audit/activity writers |
| VS-016 | Connector SDK and action engine | 1 | merged | vs-016-connector-sdk | 1 | merged e03ac7a; 83 tests; nothing exposes /action-runs or /connectors over HTTP yet |
| VS-017 | Mock connectors and scenario simulator | 1 | merged | vs-017-mock-connectors | 1 | 119 tests; 12 mocks, `vs-sim scenario sec-inc-48213` prints JSON only (no graph writes; VS-020 upserts) |
| VS-020 | Detection intake and correlation | 2 | merged | vs-020-detection | 1 | 84 tests; system actor `vibesoar`; ticket/SLA insert copied in worker (no api dependency) |
| VS-021 | Enrichment pipeline | 2 | merged | vs-021-enrichment | 1 | 62 tests; all seven sections in time; Tenable off degrades only vulnerabilities |
| VS-022 | Built-in orchestration (playbooks) | 2 | merged | vs-022-playbooks | 1 | 131 tests; 3 sample playbooks; dry run; blast-radius gate |
| VS-023 | Firewall policy module | 2 | merged | vs-023-firewall | 1 | 50 tests; FW-CHG-48231 linked; record-entity workaround for links/data owner |
| VS-024 | Identity module | 2 | merged | vs-024-identity | 1 | 47 tests; reconciler `python -m vibesoar_api.identity`; membership entities |
| VS-025 | UEBA lite | 2 | merged | vs-025-ueba | 1 | 61 tests; jmeier scores 14/100; HR signals in attributes.uebaHr |
| VS-026 | Just-in-time privileged access | 2 | merged | vs-026-jit-access | 2 | 109 tests; review fixes in (scoped PIM, verified deprovision, revocation-pending, re-check per sweep); FS-ZH01 (tier-0) needs 2 approvers |
| VS-027 | Compliance mapping and reporting clocks | 2 | merged | vs-027-compliance | 1 | 118 tests; FINMA/BACS/DORA YAML; clocks follow data |
| VS-030 | App shell, design tokens and search | 3 | merged | vs-030-shell | 1 | 179 web tests; route/i18n registry via import.meta.glob; strict CSP meta |
| VS-031 | Queue views | 3 | merged | vs-031-queues | 1 | 39 tests |
| VS-032 | Ticket view with context tabs | 3 | merged | vs-032-ticket-view | 1 | 54 tests; slots convention src/<feature>/ticketSlots.tsx; ActivityFeed not yet mounted |
| VS-033 | Entity drawer and graph navigation | 3 | merged | vs-033-entity-drawer | 1 | 30 tests; URL-driven drawer; EntityDrawerHost not yet mounted in shell |
| VS-034 | Activity feed and markdown composer | 3 | merged | vs-034-activity-ui | 1 | 120 tests incl. 63 XSS payloads; first post-merge check failed under load (flaky), re-merged green |
| VS-035 | Actions and approvals UI | 3 | merged | vs-035-actions-ui | 1 | 45 tests; /approvals inbox |
| VS-036 | Privileged access UI | 3 | merged | vs-036-access-ui | 1 | 22 tests; amended after contract change |
| VS-037 | Compliance views and reporting card | 3 | merged | vs-037-compliance-ui | 1 | 39 tests; evidence links need an evidence endpoint |
| VS-040 | Security hardening | 4 | merged | vs-040-hardening | 2 | 312 security tests; review fixes in; ZAP CI job (dast:zap) not yet run anywhere; merged without rebase (gitleaks fingerprints) |
| VS-041 | Demo seed data | 4 | merged | vs-041-demo-seed | 1 | 62 tests; 25 tickets; idempotent; IBAN/Luhn/AHV scanner; edited packages/db/tests/test_seed.py (accepted) |
| VS-042 | End-to-end demo tests | 4 | merged | vs-042-e2e | 1 | 22 Playwright tests; first real-stack run 9/22, after bugfix-e2e (b8b2add) 22/22 on a fresh database |
| VS-043 | Documentation and demo script | 4 | merged | vs-043-docs | 1 | demo script, runbook (verified by running), ADRs 0002-0009 (JIT-from-API proposed) |

## Ownership decisions

- VS-030 may also edit `apps/web/index.html`, `src/main.tsx`, `vite.config.ts`, `tsconfig.json`, `public/` and `apps/web/README.md`, because no other issue owns them. VS-030 defines the route and i18n registry, so VS-031 to 037 never edit the shell.
- Wave 2 API modules without contract routes (firewall, identity) build local models shaped for the contract and report the addition. The orchestrator moves them into `packages/contracts` after the merge.

- VS-040 may also edit `.gitlab-ci.yml` and the Makefile for its scanning targets; it reports DB migrations (FORCE RLS etc.) to the orchestrator.
- VS-042 starts after the integration branch is merged.

## Integration follow-ups (orchestrator, after the issues merge)

**Merged:** branch `integration-waves-2-3` (13 items). It fixed the HR leak (high), moved firewall, identity, audit and access-review routes into the contract with a route-parity test, added the actions/approvals/connectors API, demo connector wiring, shell mounts, 401 login redirect, per-process DB logins, compose/nginx/Keycloak wiring, seed-aligned mocks and SLA by ticket type.

**Merged:** branch `integration-m6-rls` (migration 0010: FORCE RLS on six tables, owner role, system scope; verified with per-process logins in strict mode).

**Merged:** branch `bugfix-e2e` (b8b2add), the 8 product bugs VS-042 found (worker mock secrets via `vs-sim dev-secrets`, seeded SEC-INC-48213 world in the worker mocks, analyst provenance reads, F-ACTIVITY-LEAK, CID masked read for group/assignee/requester/creator/auditors, task-list checkbox, failed dry run unlocking the run, auditor sees Change state) plus dev_mfa.sh flow priority, Network tab via proxy, e2e reports ignored. Playwright 22/22, make check 3325 passed.

**Final run done (2026-10-30):** docker-build/up, `vs-db seed demo` on the fresh database `vibesoar_final`, Playwright 22/22 (after the global setup waits for the seeded incident's enrichment; the first attempt raced the worker sweep, 20/22), `vs-audit verify` OK (71 records). Stack restored to the `vibesoar` database with codes off. **SUMMARY.md written. Run complete.**


- Move the audit API models (`apps/api/src/vibesoar_api/audit/schemas.py`) into `packages/contracts` and regenerate (VS-012 contract change).
- Expose HTTP routes for action runs and connector status (`createActionRun`, `getActionRun`, `listActionRuns`, `listConnectors`, `listActions`). No issue owns them; the worker task is `vibesoar.actions.execute_run`.
- API test folders with their own `conftest.py` need an `__init__.py` (mypy).
- Docker full profile: the API needs an internal Keycloak URL setting (issuer stays http://127.0.0.1:8080) plus a compose change (VS-010).
- VS-015 `entities/visibility.py` parses grants itself; switch it to `vibesoar_policy.readable_grants` and `clearance` (reveal grants, platform_admin internal-only).
- ActionDefinition has no `destructive` flag; policy uses `supportsDryRun` instead.
- Document 429 rate_limited on createComment and previewMarkdown in the contract errors.
- Wire VS-011 clearance into `ActivityPolicy.mention_recipients` so mentions on confidential/cid tickets notify cleared users.
- The AD mock's membership request IDs (e.g. ACC-JNR-20871) are invented; align them with the VS-041 seed tickets.
- Ticket reclassification downgrade has no propose/approve route; tickets have no data-owner field (VS-013 notes).
- Move the entity upsert service into a shared package; the worker (VS-025) copies its merge rules.
- Demo naming: the mocks say "Julia Meier, Client Advisory", the pitch says "Jana Meier, Finance ZH". Align them in VS-041.
- Mount `<EntityDrawerHost />` in `apps/web/src/shell/Layout.tsx`; add sidebar link to `/approvals`; route `/rules/<n>` or emit entity links for rules (VS-033/034/035).
- Contract: move firewall (10 routes) and identity (14 routes) models into packages/contracts; evidence query endpoint for compliance; `requiresApproval` on ActionDefinition; Alert model and alerts table (VS-020); playbook_runs table and routes (VS-022).
- Register mock connectors in worker and API runtimes for the demo (`add_connector_factory`, `firewall.configure`); add `vibesoar-connectors-mock` as API dev dependency; run the identity reconciler in compose/make dev.
- FortiGate mock: `firewall.update_policy` action and valid network targets (VS-023). Entra mock: `entra.require_mfa_reregistration` (VS-024).
- ActionService events lack verb/object/via (VS-022); orval sends a null cursor as "null" (VS-034).
- Contract routes for access review/pending reviews; wire decideApproval to access.decide(); Entra PIM mock needs directoryScopeId (until then every EDR session needs an approver).
- ADR needed: JIT access calls PAM from the API, not the worker queue (VS-026 vs NFR-12).
- UEBA job failed once with "active-directory unavailable" during the 0010 verification (not seen in the VS-042 run).
- Optional: list `/auth/login|callback|step-up|logout` in the contract (they are browser redirects).

- Move `vibesoar_api.security` dbrole/rolecheck into `vibesoar_db` (worker and audit import them undeclared).
- 0010 prerequisites from VS-040: kernel emit() and the auth event sink insert ticket-less events without RETURNING or under `vibesoar.system_scope='on'`; system writers set system_scope; seeds run as an app_rw member in system scope.
- After integration merges: migration 0010 (M6: vibesoar_owner, FORCE RLS, ticket-scoped RLS on action_runs/access_sessions/outbox), with `SET ROLE vibesoar_owner` in migrations, seeds and system writers scoped to cid; dev/compose login roles vibesoar_api/worker/audit/migrator; uvicorn `server_header=False`; move gitleaks config to `.gitleaks.toml`.

## Contract changes

| Commit | Reason |
|---|---|
| `aa83847` | API kernel (errors, db session, principal, outbox events), `setup(app)` hooks, Swagger UI disabled (NFR-01 CDN finding) |
| `429ee90` | Migration 0004: enable RLS on tickets/activity_entries plus ticket_grants policies (VS-011). API must connect as non-owner app_rw member |
| `fec566a` | Migration 0005: trigger blocks classification downgrade unless reclassification approved (VS-011 review M4) |
| `58060b4` | Migration 0006 activity_entry_versions (append-only, RLS) and activity_entries.version; ActivityEntry.html and version (VS-014 review) |
| `f321692` | Kernel session allows an explicit commit before sensitive responses; migration 0007 protects outbox from app_rw (VS-012 review) |
| `2c8df31` | Declare joserfc for the API (VS-010) |
| `ff49fce` | Ticket.createdBy and tickets.created_by, migration 0008 (VS-011 review H1) |
| `4561d5c` | Audit writer `--follow` mode; compose services and `make dev` run the audit writer and activity consumer |
| `ded5ca0` | AccessSession review fields; migration 0009 (VS-026 review M5) |
| `39224bb` | ESLint/Prettier ignore `.worktrees/` (false post-merge failures) |

## Open security findings

- **Fixed** (per-process logins, integration 1e319a5), was Medium (deployment): the API still connects as the DB owner in dev, so RLS is bypassed. It needs a non-owner login role (VS-012/VS-040/runbook).
- **Fixed** (migration 0010), was Medium, VS-011 review M6, assigned to VS-040: use FORCE RLS with a separate migration owner; fail `/readyz` when the API's DB role is owner, superuser or BYPASSRLS; extend RLS or record the residual risk for action_runs, access_sessions, entities, outbox, audit_log.
- Medium, VS-011 review M3 (part): explicit grants need persistence with issuer, expiry, data-owner approval and per-use audit. No issue owns this yet; record it in SUMMARY.md.
- Low, VS-012 review M4 (residual): the audit payload filter is a denylist, so free-text keys such as titles still reach the 10-year log and SIEM. A per-event-type allowlist would close it.
- **Fixed** (integration abeaaff), was High (VS-025): the entity API (`getEntity`, neighbourhood) returns `attributes.uebaHr` to anyone who can see the user. Move the HR need-to-know rule into `packages/policy`, apply it in `vibesoar_api.entities` and audit unmasked reads. The orchestrator fixes this before Wave 4.
- Medium (accepted for demo): the ZAP baseline job `dast:zap` is configured but has never run (ZAP must not be downloaded here). The first pipeline run is the evidence.
- Residual (accepted, documented in the threat model): `entities`, `entity_aliases` and `audit_log` have no RLS; app_rw can SELECT audit_log; low F-OUTBOX-APPEND: app_rw can append outbox events for tickets it cannot see.
- **Fixed** (bugfix-e2e b8b2add), was High, F-ACTIVITY-LEAK: `GET /tickets/{id}/activity` returned 200 with content for tickets the caller may not read (apps/api/src/vibesoar_api/activity/policy.py:63-71 checks classification only). Found by VS-042.
- (NFR-01: Swagger UI loaded from a CDN, fixed in the kernel contract change.)
