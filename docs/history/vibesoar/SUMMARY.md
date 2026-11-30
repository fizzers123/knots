# VibeSOAR demo: summary of the autonomous run

Waves 0 to 4 of `VIBESOAR_BACKLOG.md` are built and merged on `main`. Every one of the 28 issues is merged, and none is blocked. The final check on 2026-10-30 ran on a fresh database with codes on:

- **Containers:** the whole stack came up in containers.
- **Seed:** the demo seed loaded.
- **Playwright:** 22 of 22 tests passed.
- **Audit:** `vs-audit verify` reported the chain intact.

Nothing was pushed. The run state, attempt counts and decisions are in [PROGRESS.md](PROGRESS.md).

## What was built

A self-hosted ticket and response platform for the security team of a bank. The scenario is fictional: Example Privatbank AG, Zurich. Everything runs offline, with no CDN, SaaS or telemetry.

| Area | Issues | What exists |
|---|---|---|
| Foundation | VS-001 to 003 | uv and pnpm workspaces, one `Makefile`, the Pydantic contracts with the generated OpenAPI, TS client, zod schemas and MSW mocks, the PostgreSQL schema with Alembic, and CI |
| Sign-in and authorization | VS-010, 011 | OIDC with Keycloak, MFA enforced through `amr`/`acr`, step-up for privileged actions, 15 min idle and 8 h absolute sessions. Roles plus attribute rules, four-eyes approval and segregation of duties. Row level security forced in the database (migration 0010) |
| Audit | VS-012 | Append-only, hash-chained audit log written by a separate process with its own login. HMAC checkpoints kept outside the database. `vs-audit verify` and `export` (JSON lines, RFC 5424 syslog) |
| Ticketing | VS-013, 014 | Tickets with typed IDs (`SEC-INC-…`, `FW-REQ-…`, `ACC-…`, `SVC-REQ-…`) and workflows per type. A GitLab-style activity feed with markdown sanitized on the server and in the browser. Every change gives one activity entry and one audit record through the outbox |
| Entity graph and connectors | VS-015 to 017 | Users, devices, IPs, rules and more, each resolved once and linked, with provenance. A connector SDK with an action catalog, dry run, blast-radius limits, retries and idempotency keys. Twelve mock products (Defender, FortiGate, AD, Entra, Tenable, CyberArk, …) and a scenario simulator |
| Capabilities | VS-020 to 027 | Detection intake and correlation. Enrichment into seven context sections, where an outage degrades one section only. Built-in playbooks. Firewall policy with rule provenance (rule #88 back to FW-REQ-31402). Identity with a reconciler. UEBA lite. Just-in-time privileged access via PAM/PIM with automatic revocation. Compliance mapping and reporting clocks for FINMA, BACS (ISG) and DORA, defined as data |
| Web app | VS-030 to 037 | React shell with strict CSP and search, queues, the ticket view with context tabs, the entity drawer, the activity feed and markdown editor, actions and approvals, the privileged access UI, and the compliance and reporting views. Every string goes through the i18n catalog |
| Hardening, seed, tests, docs | VS-040 to 043 | Security headers, CSRF, rate limits, a database role check at startup, SBOM, licence allowlist, SAST and secret scan jobs. Demo seed with 25 tickets. Playwright suite. Runbook, demo script, threat model and ADRs 0001 to 0009 |

Beyond the issues, I made three integration rounds:
- **`integration-waves-2-3`:** wired the modules together. This covered the contract routes for firewall, identity, audit, actions and connectors, the demo connectors, per-process database logins and the compose stack.
- **`integration-m6-rls`:** added forced row level security.
- **`bugfix-e2e`:** fixed the eight product bugs the first end-to-end run found (9 of 22 passing at that point), including the security finding F-ACTIVITY-LEAK.

## How to run the demo

Requirements:
- Docker
- `uv` and `pnpm` on `PATH` (`~/.local/bin`)

```sh
make setup                          # dependencies from the lockfiles, .env, mock tokens
make docker-build && make docker-up # postgres, keycloak, migrate, api, worker, writers, web
uv run vs-db seed demo              # the Example Privatbank AG scenario (idempotent)
```

Sign in:
1. Open `http://127.0.0.1:8000/api/v1/auth/login?returnTo=/queues/mine`.
2. Sign in as `rkeller` with password `local-dev-only-rkeller`.
3. Enter the one-time code for that user's seed. The seeds and a one-line code generator are in [infra/keycloak/README.md](../../../infra/keycloak/README.md) and [docs/runbook.md](../../runbook.md) section 4.4.
4. Always use `127.0.0.1`, never `localhost`.

The web app is on `http://127.0.0.1:4173`.

Further notes:
- **Who to sign in as:** each demo user shows a different part of the product. `rkeller` works the incident, `msteiner` and `rhuber` approve, and `auditor1` reads everything read-only. `admin1` deliberately sees no business data (NFR-04).
- **Skipping the code on a laptop:** run `make dev-mfa-off`, then `make docker-up`. `make dev-mfa-on` restores it. The API refuses this switch unless `VIBESOAR_ENVIRONMENT=local` and every URL is local.
- **Following the story:** the walkthrough is [docs/demo-script.md](../../demo-script.md), with SEC-INC-48213 in ten minutes. Rehearse on a fresh seed (`make demo-reset`), because the walkthrough and the Playwright suite resolve the incident.
- **Running the suite yourself:** see [e2e/README.md](../../../e2e/README.md). It runs on its own database (`e2e/stack/docker-compose.e2e.yml`) and needs codes on.

## Test results

| Check | Result |
|---|---|
| `make check` (mypy strict, ruff, tsc, ESLint, Prettier, type-ignore ban, pytest, Vitest) | Passes. 3325 Python tests passed, 1 skipped. 555 web tests and 129 generated-client tests passed |
| `make docker-build && make docker-up` | All services healthy. API `/readyz` reports `dbRole: ok` with the per-process logins |
| `uv run vs-db seed demo` | Exit 0, on a fresh database and again on the developer database (idempotent) |
| Playwright suite (`make e2e`, 22 tests: demo walkthrough, negative tests, audit) | **22 passed** in 1.2 min, on the fresh database `vibesoar_final` |
| `uv run vs-audit verify` | `OK: 71 records` after the e2e run, and `OK: 59 records` on the developer database. Both warn that no checkpoints are configured (see the findings) |

What the end-to-end run found and how it was resolved:
- **First run:** 9 of 22 tests passed. The suite found eight product bugs, all fixed on `bugfix-e2e` with regression tests.
- **One test change:** `02-negative` expected a CID ticket's real title. The policy masks that title without need-to-know, so the test now checks the masked heading and that the title never appears. That makes the test stricter.
- **Final run, first attempt:** 20 of 22 passed. The suite started one second after the seed, before the worker's sweep had enriched the incident. The suite's setup now waits for all seven sections of SEC-INC-48213. Every content check is unchanged.

## Blocked issues

None. Five issues needed a second attempt because their security review found high or medium issues, which were fixed before merging: VS-011, VS-012, VS-014, VS-026 and VS-040. Every other issue merged on the first attempt.

## Open security findings

Fixed findings are listed in [PROGRESS.md](PROGRESS.md) and [docs/threat-model.md](../../threat-model.md). These remain:

| Severity | Finding | Status |
|---|---|---|
| Medium | Explicit ticket grants (VS-011 review M3) have no store with issuer, expiry, data-owner approval and per-use audit. The policy and row level security honour grants, but nothing issues one outside the tests, so need-to-know beyond group and clearance is impossible today. That fails closed | Open, no issue owns it |
| Medium | The ZAP baseline (`dast:zap` CI job) is configured but has never run; ZAP could not be downloaded here | Accepted for the demo. The first pipeline run is the evidence |
| Medium | Sessions live in API process memory. Every API restart signs everybody out, and the API is not stateless (NFR-12) | Open. A database-backed `SessionStore` is the fix; the interface exists |
| Medium | No vault-backed `SecretsProvider` for production (NFR-08). The demo uses the dev secrets file | Open, documented in the runbook |
| Low | The audit payload filter is a denylist, so free-text keys such as titles reach the 10-year log and the SIEM (VS-012 review M4, residual) | Open. A per-event-type allowlist would close it |
| Low | `vs-audit verify` in the container stack has no checkpoint file configured, so removing records from the tail of the chain would go unnoticed | Configure `VIBESOAR_AUDIT_CHECKPOINT_FILE` (runbook 8.1), as the demo script does |
| Low (F-OUTBOX-APPEND) | `app_rw` can append outbox events for tickets it cannot see | Accepted residual, threat model |
| Residual | `entities`, `entity_aliases` and `audit_log` have no row level security, and `app_rw` can read `audit_log` | Accepted residual, threat model |
| Design | JIT access calls PAM from the API rather than through the worker queue (ADR 0005, proposed); this differs from NFR-12 | Needs a decision |
| Note | The local-dev switch that skips codes (`VIBESOAR_AUTH_LOCAL_DEV_SKIP_MFA`) refuses to start outside `VIBESOAR_ENVIRONMENT=local` with local URLs. Sessions it creates are marked `local-dev-no-mfa` | By design, tested |

Known functional gaps that are not security findings:
- Mentions on confidential and CID tickets notify nobody yet.
- Downgrading a ticket's classification has no propose-and-approve route.
- Playbook runs have no table or HTTP routes.
- The worker copies the entity merge rules instead of sharing them.
- Seeded tickets are enriched by the worker's 10-second sweep, not when the seed writes them, and resolved tickets are not enriched again.

## Contract changes

Contract and shared-file changes were made only by the orchestrator, on `main`, as `[CONTRACT] <reason>`. Oldest first:

| Commit | Change |
|---|---|
| `aa83847` | API kernel and module setup hooks; Swagger UI disabled (NFR-01, it loaded from a CDN) |
| `429ee90` | Row level security with ticket grants (migration 0004) |
| `fec566a` | Classification downgrades blocked unless approved (migration 0005) |
| `58060b4` | Comment versions and server-rendered activity HTML (migration 0006) |
| `f321692` | Audit-safe session commits and an outbox protected from `app_rw` (migration 0007) |
| `2c8df31` | `joserfc` declared for the API |
| `ff49fce` | Ticket creator recorded (migration 0008) |
| `4561d5c` | Audit writer and activity consumer run continuously |
| `ded5ca0` | After-the-fact review of JIT access persisted (migration 0009) |
| `fc0ec5e` | Web dependencies for Wave 3 |
| `abeaaff` | HR need-to-know rule in the policy package, applied and audited by the entity API |
| `41b7d36` | Firewall, identity and audit models and routes in the contract |
| `f5e4f8e` | HTTP routes for actions, action runs, approvals and connectors |
| `782bd6c` | Demo wiring of the mock connectors, plus the mock actions the modules need |
| `bda4721` | Shell: entity drawer, approvals link, rule references, login redirect |
| `6360fed` | 429 on `createComment` and `previewMarkdown`; action events read as sentences |
| `e00666c` | Activity feed mounted on the ticket page; longer XSS test timeouts |
| `dc26226` | Operation examples for all three workflows and the full SEC-INC-48213 context |
| `1e319a5` | Per-process database logins, compose wiring for API, Keycloak and nginx, dev defaults |
| `bd1d524` | README links the runbook and demo script and drops the disabled `/docs` |
| `0d8de13` | Tickets choose the SLA policy by type family |
| `452b343` | Mock connector demo data aligned with the seed |
| `841d261` | Threat model: ZAP finding listed, statuses updated |
| `d863733` | Database role check moved into `vibesoar_db` |
| `da3193a` | Migration 0010: `vibesoar_owner`, forced and ticket-scoped row level security (VS-011 review M6) |
| `f072038` | Migration 0010 documented: backup role, residual risks, roles |

Earlier, also by the orchestrator:
- `39224bb`: ESLint and Prettier ignore `.worktrees/`.
- `13639ff`: nginx resolves the API container per request.
- `ef622af`: the local-dev switch for one-time codes.

The deviations from the architecture table are recorded as ADRs 0002 to 0009 in [docs/adr/](../../adr).
