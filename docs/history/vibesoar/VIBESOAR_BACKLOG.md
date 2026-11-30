# VibeSOAR demo backlog

Implementation plan for a basic, runnable demo of VibeSOAR. Written to be split across several coding agents in VS Code. Each issue is self-contained: it says what to build, which files the agent owns, what it depends on and when it is done.

Target customer for every decision: **the security team of a large bank** (Swiss parent, possibly EU subsidiaries). When in doubt, choose the option a bank's CISO, internal audit and FINMA would accept.

UI reference: the "Unified alert" view of the original pitch, a mock-up kept outside the repository: one ticket page that shows the alert with its entities, its activity feed and its actions together. Match its behaviour, not necessarily its pixels.

---

## 0. How to use this file

1. Run **Wave 0** with one agent. It creates the repo, the contracts and the database. Nothing else starts before it is merged.
2. Run each later wave in parallel. Issues inside a wave do not depend on each other.
3. Give each agent exactly one issue plus sections 1 to 4 of this file as context.
4. An agent only edits the paths listed under **Owns**. Owning a Python module path (for example `apps/api/src/vibesoar_api/tickets/`) includes its test folder (`apps/api/tests/tickets/`). If it needs a change elsewhere, it writes the request into its PR description under "Contract change needed" and stops there.
5. Branch name `vs-<number>-<short-name>`. PR title `[VS-<number>] <title>`.

### Global definition of done

- [ ] `make typecheck`, `make lint` and `make test` pass (mypy, ruff and pytest for Python; tsc, ESLint and Vitest for TypeScript)
- [ ] Python: mypy strict, no `Any`, no `# type: ignore`. TypeScript: strict mode, no `any`, no `@ts-ignore`
- [ ] Every input crossing a boundary (HTTP, queue, connector) is validated with Pydantic in the backend; the web app validates API responses with the generated zod schemas
- [ ] Every mutating endpoint writes one audit record and one activity entry
- [ ] No secrets, tokens or real customer data in code, tests, fixtures or logs
- [ ] New UI strings go through the i18n catalog
- [ ] README section for the module added or updated

### Prompt template for an agent

```
You are implementing issue VS-XXX of the VibeSOAR demo.
Read sections 1 to 4 of VIBESOAR_BACKLOG.md and the issue below.
Only edit files under the paths listed in "Owns".
Use the contracts in packages/contracts. Do not change them.
Finish when every acceptance criterion and the global definition of done are met.
Open a PR with a checklist of the acceptance criteria.
```

---

## 1. Product in one page

- **Base:** a ticket system. Every capability owns one or more assignment groups.
- **Capabilities:** detection, orchestration, firewall policy, identity management, UEBA, sandbox, ticketing.
- **Steps per capability:** detect, investigate, act, track. Each step is done either by VibeSOAR itself (built in) or by an established product that VibeSOAR works with (for example Splunk, XSOAR, Tufin, SailPoint). Track is always VibeSOAR.
- **Always integrated, never replaced:** EDR, firewalls, Active Directory, Entra ID, email security, NAC, PAM, vulnerability scanners, threat intel, sandboxes.
- **Entity graph:** users, devices, IPs, domains, files, processes, mails, firewall rules, zones, vulnerabilities, shares, groups and applications are resolved once and linked.
- **Provenance:** every firewall rule and every permission links to the request ticket that created it, with owner, reason and approvals.
- **Activity feed:** GitLab-style. Markdown comments plus a system note for every action.
- **Just-in-time privileged access:** Connect inside a ticket activates the role through PAM. The ticket is the justification. Step-up MFA still applies.
- **Compliance:** control mapping with live evidence and reporting clocks for the regimes that apply to the bank.

### Demo scenario (seed data)

Example Privatbank AG, Zurich, with an EU subsidiary.

- `SEC-INC-48213` Malware contained on `LAPTOP-ZH-0412`. Phishing mail with ZIP, opened with vulnerable 7-Zip, credential stealer reached C2 `203.0.113.47` through the proxy. Defender isolated the device.
- Firewall rule `#88` Office-Clients to Srv-Finance SMB, created by `FW-REQ-31402` in 2022 for Finance staff only but opened to all clients "until FSSO is live".
- About 20 further tickets across all queues (incidents, firewall changes, access requests, joiner, mover, leaver, access reviews, rule recertifications, vulnerabilities, problems).
- All names, hosts, IPs (documentation ranges only) and domains (`.example`) are fictional.

---

## 2. Non-functional requirements for a bank

Issues reference these by ID.

| ID | Requirement |
|---|---|
| NFR-01 | **Self-hosted and offline.** Runs fully inside the bank's network, including air-gapped. No runtime calls to external SaaS or CDNs. Fonts and assets are bundled. No telemetry. |
| NFR-02 | **Data residency.** All data stays in the customer's environment. Nothing leaves without an explicit, configured connector. |
| NFR-03 | **Identity.** SSO through OIDC (Keycloak in the demo, ADFS or Entra ID later). MFA enforced through the `acr` claim. Step-up authentication for privileged actions. Session timeout 15 minutes idle, 8 hours absolute. |
| NFR-04 | **Authorization.** Deny by default. Roles plus attribute rules (assignment group, ticket classification, data owner). Roles in the demo: `analyst_l1`, `analyst_l2`, `incident_responder`, `approver`, `auditor` (read only), `platform_admin` (no business data by default). |
| NFR-05 | **Segregation of duties and four-eyes.** Requester and approver must differ. Risk class per action decides whether a second person must approve. Admins cannot approve their own changes. |
| NFR-06 | **Audit trail.** Append-only, hash-chained, covers every write and every read of sensitive data. Exportable as JSON lines and syslog to the bank's SIEM. A verify command proves the chain is intact. Retention configurable, default 10 years. |
| NFR-07 | **Client confidentiality (bank client secrecy).** Tickets and fields carry a classification. Client identifying data (CID) is masked for roles without need to know, never written to application logs and never sent in notifications. |
| NFR-08 | **Secrets.** Connector credentials come only from a secrets provider interface (demo: local dev vault, later HashiCorp Vault or CyberArk). Never stored in the database, never logged, never returned by the API. |
| NFR-09 | **Encryption.** TLS on every hop in non-local setups. Encryption at rest is delegated to database and disk, documented in the runbook. |
| NFR-10 | **Supply chain.** Lockfiles committed (`uv.lock`, `pnpm-lock.yaml`), exact versions, CycloneDX SBOM generated in CI, license allowlist, dependency audit in CI. |
| NFR-11 | **Secure coding.** Schema validation at every boundary (Pydantic in the backend, zod in the web app), output encoding, markdown sanitized on the server and the client, strict CSP without inline scripts, CSRF protection for cookie sessions, rate limits on auth and mutating endpoints. |
| NFR-12 | **Resilience.** Stateless API. Connector actions run through a durable queue with retries and idempotency keys. A connector outage degrades one context section, never the whole ticket. Documented break-glass path that works without VibeSOAR. |
| NFR-13 | **Regulatory reporting.** Reporting regimes are data, not code. Demo regimes: FINMA, Swiss ISG (BACS), DORA for the EU subsidiary. See VS-027. |
| NFR-14 | **Languages.** English in the demo, catalog ready for German, French and Italian. |
| NFR-15 | **Observability.** Structured logs without sensitive data, Prometheus metrics, `/healthz` and `/readyz`. |
| NFR-16 | **Automation safety.** Destructive actions show a dry-run preview, need confirmation and respect blast-radius limits (for example at most 5 devices isolated per run without approval). |

---

## 3. Architecture decisions

| Topic | Decision | Reason |
|---|---|---|
| Repo | uv workspace for Python, pnpm workspace for TypeScript, root `Makefile` as the single entry point | Parallel agents, shared contracts, one command set for both stacks |
| Backend language | Python 3.13, mypy strict | Team preference; strict typing through mypy and Pydantic |
| Frontend language | TypeScript strict, Node 22 LTS | Required by the browser stack; limited to `apps/web`, `packages/contracts-ts` and `e2e/` |
| API | FastAPI, Pydantic v2, OpenAPI generated by FastAPI | Typed, schema first, OpenAPI built in |
| Contracts | Pydantic models in `packages/contracts` are the source of truth. `openapi.json` is exported from them, and orval generates the TypeScript client, zod schemas and MSW mocks into `packages/contracts-ts` | One source of truth across two languages |
| Database | PostgreSQL 16, SQLAlchemy 2 (async, psycopg 3), Alembic migrations | Mature, typed, installs offline from a wheelhouse |
| Queue | Procrastinate on PostgreSQL | No extra component for the demo |
| Worker | Separate Python process for connector calls and playbooks | Isolates credentials and failures from the API |
| Auth | Keycloak in docker-compose with a realm export, Authlib for OIDC in the API | Realistic OIDC with MFA, offline |
| Web | React 18, Vite, TanStack Router and Query, CSS modules with design tokens | Simple, well known to agents |
| Markdown | markdown-it-py with HTML disabled plus nh3 on the server. The web app renders previews through the API and sanitizes again with DOMPurify | One renderer, so preview equals the stored result; defense in depth |
| Logs and metrics | structlog (JSON), prometheus-client | NFR-15 |
| Tests | pytest for the backend, Vitest for web units, Playwright for end to end | Fast feedback |
| Lint and format | ruff for Python, ESLint and Prettier for TypeScript | One tool per stack |
| Events | Domain events written to an outbox table, consumed by activity and audit writers | Every action produces exactly one activity entry and one audit record |

### Repository layout

```
vibesoar/
  pyproject.toml         uv workspace root (Python members: apps/api, apps/worker, packages/* except contracts-ts)
  uv.lock
  pnpm-workspace.yaml    TypeScript members: apps/web, packages/contracts-ts, e2e
  pnpm-lock.yaml
  Makefile               setup, dev, typecheck, lint, test, build for both stacks
  apps/
    api/                 FastAPI app (Python)
    worker/              Procrastinate workers, connector runner, playbooks (Python)
    web/                 React app (TypeScript)
  packages/
    contracts/           Pydantic models, workflow data, openapi.json export (Python)
    contracts-ts/        generated from openapi.json: TS client, zod schemas, MSW mocks (never edited by hand)
    db/                  SQLAlchemy models, Alembic migrations, seed (Python)
    policy/              authorization, four-eyes, JIT access rules (pure functions, Python)
    audit/               hash-chained audit writer and verifier (Python)
    markdown/            markdown render and sanitize (Python)
    connector-sdk/       connector interface and action catalog (Python)
    connectors-mock/     simulated Defender, FortiGate, AD, Entra, mail, sandbox, Tenable, NAC, CyberArk, Entra PIM (Python)
    compliance/          control frameworks and reporting regimes as data (Python)
  infra/
    docker-compose.yml   postgres, keycloak, api, worker, web
    keycloak/            realm export with demo users
  docs/
    adr/  threat-model.md  runbook.md  demo-script.md
  e2e/                   Playwright tests (TypeScript)
```

### Python conventions

- src layout. The import name is `vibesoar_<folder>` with dashes as underscores, for example `apps/api/src/vibesoar_api/` and `packages/connector-sdk/src/vibesoar_connector_sdk/`.
- Feature modules are subpackages, for example `apps/api/src/vibesoar_api/tickets/`, with tests in `apps/api/tests/tickets/`.
- Each API module exports a `router`, each worker module exports its tasks. The apps discover them by convention, so feature issues never edit `main.py`.
- JSON field names are camelCase (Pydantic alias generator). Python attributes and database columns are snake_case.
- CLIs are console scripts run through uv: `uv run vs-db migrate`, `uv run vs-db seed <scenario>`, `uv run vs-audit verify`, `uv run vs-audit export`, `uv run vs-sim scenario <name>`, `uv run vs-contracts openapi`.

---

## 4. Domain model (contract summary)

The full Pydantic models live in `packages/contracts` (VS-002). Names here are binding and are the JSON field names; Python attributes are their snake_case form.

- **Ticket** `id` (`<DOMAIN>-<TYPE>-<number>`, for example `SEC-INC-48213`; prefixes per type below), `type`, `title`, `state`, `priority`, `classification` (`internal`, `confidential`, `cid`), `assignmentGroupId`, `assigneeId`, `requesterId`, `parentId`, `createdAt`, `slaPolicyId`
- **TicketType** `incident`, `threat_hunt`, `problem`, `firewall_change`, `firewall_request`, `access_request`, `joiner`, `mover`, `leaver`, `access_review`, `rule_recertification`, `vulnerability`, `service_request`
- **Ticket ID prefixes** (domain, then type):
  - `SEC-INC` incident, `SEC-HUN` threat_hunt, `SEC-PRB` problem, `SEC-VUL` vulnerability
  - `FW-CHG` firewall_change, `FW-REQ` firewall_request, `FW-RCT` rule_recertification
  - `ACC-REQ` access_request, `ACC-JNR` joiner, `ACC-MVR` mover, `ACC-LVR` leaver, `ACC-REV` access_review
  - `SVC-REQ` service_request
- **Workflow** per type: allowed states and transitions. Incident: `new`, `in_progress`, `contained`, `eradication`, `recovery`, `resolved`. Requests (all `FW-*` and `ACC-*` types and `service_request`): `open`, `waiting_for_approval`, `approved`, `rejected`, `implemented`, `closed`. Task (threat_hunt, problem, vulnerability): `open`, `in_progress`, `resolved`, `closed`.
- **Capability** `detection`, `orchestration`, `firewall_policy`, `identity`, `ueba`, `sandbox`, `ticketing`
- **StepProvider** for each capability and step (`detect`, `investigate`, `act`): `builtin` or a product connector id
- **AssignmentGroup** `id`, `name`, `capability`, `members`
- **Entity** `id` (`<kind>:<key>`), `kind`, `displayName`, `attributes`, `sources` (connector ids)
- **Edge** `from`, `to`, `kind` (for example `owns`, `member_of`, `runs_on`, `allowed_by`, `created_by_request`)
- **Provenance** `objectId` (rule or permission), `requestTicketId`, `businessOwnerId`, `technicalOwnerGroupId`, `reason`, `approvals`, `nextReviewAt`
- **ActivityEntry** `ticketId`, `kind` (`system` or `comment`), `actorId`, `via` (connector or module), `textMd`, `entityRef`, `eventRef`, `createdAt`
- **ActionDefinition** `id`, `capability`, `riskClass` (`low`, `medium`, `high`, `critical`), `paramsSchema`, `supportsDryRun`, `blastRadiusLimit`
- **ActionRun** `id`, `actionId`, `ticketId`, `params`, `status`, `requestedBy`, `approvedBy`, `idempotencyKey`, `result`
- **Approval** `subjectType`, `subjectId`, `step`, `approverId`, `decision`, `note`, `decidedAt`
- **AccessSession** (JIT) `id`, `ticketId`, `targetEntityId`, `role`, `pamProvider`, `account`, `method`, `startedAt`, `expiresAt`, `endedAt`, `endReason`, `recordingRef`
- **ReportingRegime** `id`, `name`, `authority`, `criteria`, `deadlines` (relative to `discovered`, `classified` or a previous submission)
- **ReportingObligation** `ticketId`, `regimeId`, `assessment`, `deadlines`, `submissions`

---

## 5. Waves overview

```mermaid
graph LR
  W0[Wave 0: VS-001 to VS-003] --> W1[Wave 1: core platform VS-010 to VS-017]
  W1 --> W2[Wave 2: capabilities VS-020 to VS-027]
  W1 --> W3[Wave 3: web UI VS-030 to VS-037]
  W2 --> W4[Wave 4: VS-040 to VS-043]
  W3 --> W4
```

Waves 2 and 3 can run at the same time. UI agents code against the OpenAPI contract and use MSW mocks until the backend issue lands.

| Wave | Issues | Parallel |
|---|---|---|
| 0 | VS-001, VS-002, VS-003 | No, one agent in order |
| 1 | VS-010 to VS-017 | Yes, 8 agents |
| 2 | VS-020 to VS-027 | Yes, 8 agents |
| 3 | VS-030 to VS-037 | Yes, 8 agents |
| 4 | VS-040 to VS-043 | Yes, 4 agents |

---

## 6. Issues

### Wave 0: foundation

#### VS-001 Monorepo scaffold and local stack
- **Depends on:** none
- **Owns:** repo root, `infra/`, the skeletons of `apps/api/` and `apps/worker/` (`pyproject.toml`, `main.py`, module discovery), `apps/web/package.json`, `packages/*/pyproject.toml`, `packages/contracts-ts/package.json`, `e2e/package.json`, CI config
- **Size:** M

**Tasks**
- [ ] uv workspace with `uv.lock` for all Python members, pnpm workspace for `apps/web`, `packages/contracts-ts` and `e2e`
- [ ] Root `Makefile` with `setup`, `dev`, `build`, `typecheck`, `lint`, `test`, each running both stacks
- [ ] Shared Python config: mypy strict with the Pydantic plugin, ruff (lint and format), pytest
- [ ] Shared TypeScript config: `tsconfig` (strict), ESLint, Prettier, Vitest
- [ ] `infra/docker-compose.yml` with PostgreSQL 16 and Keycloak, ports bound to localhost only
- [ ] Empty apps `api` (FastAPI), `worker` (Procrastinate) and `web` that start and expose `/healthz`
- [ ] Module discovery: the API mounts the `router` of every subpackage of `vibesoar_api`, the worker registers the tasks of every subpackage of `vibesoar_worker`
- [ ] CI: `uv sync --locked` and `pnpm install --frozen-lockfile`, typecheck, lint, test, `pip-audit` and `pnpm audit`, CycloneDX SBOM for both ecosystems, license allowlist check for both
- [ ] Keep `docs/adr/0001-stack.md` in line with section 3 of this file

**Acceptance criteria**
- [ ] `make setup && make dev` starts everything locally with `docker compose up`
- [ ] Works with the network disconnected after the first install; a wheelhouse and the pnpm store allow a fully offline reinstall (NFR-01)
- [ ] CI fails on a high severity advisory or a non-allowlisted license in either ecosystem (NFR-10)

#### VS-002 Contracts package
- **Depends on:** VS-001
- **Owns:** `packages/contracts/`, `packages/contracts-ts/`
- **Size:** M

**Tasks**
- [ ] Pydantic v2 models for every type in section 4, camelCase aliases for JSON
- [ ] Workflow definitions per ticket type as data with a `can_transition(type, from_state, to_state)` helper
- [ ] Error model (`code`, `message`, `details`) and pagination model
- [ ] REST route list with request and response models (tickets, queues, activity, markdown preview, entities, actions, approvals, access sessions, compliance, reporting, search)
- [ ] `uv run vs-contracts openapi` writes `packages/contracts/openapi.json` from the models
- [ ] orval config that generates the TypeScript client, zod schemas and MSW handlers with fixture data into `packages/contracts-ts`, so UI agents can work before the API exists

**Acceptance criteria**
- [ ] `openapi.json` builds and validates
- [ ] CI fails if `packages/contracts-ts` is out of date with `openapi.json`
- [ ] Every schema has at least one valid and one invalid fixture test
- [ ] Classification and CID fields exist on Ticket and ActivityEntry (NFR-07)

#### VS-003 Database schema, migrations and seed framework
- **Depends on:** VS-002
- **Owns:** `packages/db/`
- **Size:** M

**Tasks**
- [ ] SQLAlchemy 2 models and Alembic migrations for all entities in section 4, plus `outbox`, `audit_log`, `secrets_ref` (references only, never values)
- [ ] Indexes for queue lists, ticket lookups, entity neighbourhood queries
- [ ] Row level security policies prepared for classification (enabled later in VS-011)
- [ ] Seed runner with named scenarios, an empty `demo` scenario filled by VS-041
- [ ] Separate database roles: `app_rw`, `audit_append` (insert only on `audit_log`), `readonly`

**Acceptance criteria**
- [ ] `uv run vs-db migrate` and `uv run vs-db seed demo` run on an empty database
- [ ] `audit_append` cannot update or delete rows in `audit_log` (test proves it) (NFR-06)

### Wave 1: core platform

#### VS-010 Authentication with OIDC and MFA
- **Depends on:** VS-001, VS-002
- **Owns:** `apps/api/src/vibesoar_api/auth/`, `infra/keycloak/`
- **Size:** M

**Tasks**
- [ ] Keycloak realm export: demo users `rkeller` (analyst_l2), `avogel` (analyst_l1), `msteiner` (approver, Network Security), `rhuber` (approver, business owner), `auditor1` (auditor), `admin1` (platform_admin). TOTP required for all.
- [ ] Authorization code flow with PKCE through Authlib, server-side session in an HTTP-only, Secure, SameSite=Strict cookie
- [ ] Reject sessions without MFA in the `acr` or `amr` claim
- [ ] Step-up endpoint: forces re-authentication and stamps `stepUpAt` on the session
- [ ] Idle timeout 15 minutes, absolute 8 hours (NFR-03)

**Acceptance criteria**
- [ ] Login without MFA fails with a clear error
- [ ] `require_step_up(max_age_seconds)` FastAPI dependency is available for other modules
- [ ] No tokens appear in logs (test with a log capture)

#### VS-011 Authorization, four-eyes and segregation of duties
- **Depends on:** VS-002
- **Owns:** `packages/policy/`, `apps/api/src/vibesoar_api/authz/`
- **Size:** L

**Tasks**
- [ ] Pure function `can(subject, action, resource, context)` with deny by default
- [ ] Rules for roles in NFR-04 plus attributes: group membership, assignee, classification, data owner
- [ ] Four-eyes engine: approval requirements per action risk class and per request type, requester must not equal approver, admin self-approval blocked (NFR-05)
- [ ] JIT access policy: allow auto-approval only if the user is assignee of an open incident with priority high or critical and the target entity is linked to that ticket. Maximum 4 hours. Everything else needs an approver.
- [ ] CID masking helper used by API serializers (NFR-07)
- [ ] Enable row level security from VS-003 for classified tickets

**Acceptance criteria**
- [ ] Table-driven tests cover every role and risk class
- [ ] A test proves an approver cannot approve their own request
- [ ] A test proves `platform_admin` cannot read a `cid` ticket without an explicit grant

#### VS-012 Hash-chained audit trail
- **Depends on:** VS-003
- **Owns:** `packages/audit/`, `apps/api/src/vibesoar_api/audit/`
- **Size:** M

**Tasks**
- [ ] Audit record: `seq`, `at`, `actorId`, `action`, `resource`, `outcome`, `sourceIp`, `prevHash`, `hash` (SHA-256 over canonical JSON plus `prevHash`)
- [ ] Writer that consumes the outbox and appends with the `audit_append` database role
- [ ] Read-access audit for sensitive resources (tickets with classification `cid`, access sessions, secrets references)
- [ ] `uv run vs-audit verify` CLI that walks the chain and reports the first broken link
- [ ] Export as JSON lines and RFC 5424 syslog to a configurable target

**Acceptance criteria**
- [ ] Tampering with one row is detected by `vs-audit verify` (test)
- [ ] `auditor` role can search and export, nobody can edit (NFR-06)

#### VS-013 Ticketing core
- **Depends on:** VS-002, VS-003
- **Owns:** `apps/api/src/vibesoar_api/tickets/`, `apps/api/src/vibesoar_api/queues/`
- **Size:** L

**Tasks**
- [ ] CRUD for tickets with workflow enforcement from `packages/contracts`
- [ ] Assignment groups per capability, assignment, reassignment, child tasks for other groups
- [ ] Queue endpoints: by group, "assigned to me", counts per queue
- [ ] SLA policies (for example High: containment 1 hour, analyst review 4 hours, resolution 3 working days) with due timestamps
- [ ] Approve and reject endpoints for request tickets using VS-011
- [ ] Every mutation emits a domain event to the outbox

**Acceptance criteria**
- [ ] Invalid transitions return `409` with the allowed next states
- [ ] Each mutation creates exactly one activity entry and one audit record (integration test)

#### VS-014 Activity feed and comments
- **Depends on:** VS-003
- **Owns:** `apps/api/src/vibesoar_api/activity/`, `packages/markdown/`
- **Size:** M

**Tasks**
- [ ] Outbox consumer that turns domain events into system notes with a clear sentence: actor, verb, object, tool used, for example "R. Keller ran Reset password and revoke sessions via Identity"
- [ ] Comment endpoint storing raw markdown, max 20 000 characters
- [ ] Markdown renderer: markdown-it-py with raw HTML disabled, task lists (mdit-py-plugins), code blocks, links limited to `https`, then nh3
- [ ] `POST /markdown/preview` returns the same sanitized HTML that is stored, used by the web composer (VS-034), which sanitizes again with DOMPurify
- [ ] Reference parsing: ticket IDs (`SEC-INC-48213`), firewall rules (`#88`), mentions (`@rkeller`). Only link references the reader is allowed to see.
- [ ] Mentions create an in-app notification without ticket content (NFR-07)
- [ ] Filters: all, comments, history

**Acceptance criteria**
- [ ] XSS test suite (script tags, `javascript:` links, image onerror, SVG) renders inert (NFR-11)
- [ ] Comments cannot be edited after 15 minutes and edits keep the previous version in the audit trail

#### VS-015 Entity graph service
- **Depends on:** VS-003
- **Owns:** `apps/api/src/vibesoar_api/entities/`
- **Size:** M

**Tasks**
- [ ] Upsert entities and edges from connectors with source attribution
- [ ] Identity resolution rules: `jmeier`, `jmeier@corp.example` and the Entra object id resolve to one user node
- [ ] Neighbourhood query with depth limit and per-kind filters
- [ ] Provenance lookup: `GET /entities/:id/provenance` returns the request ticket, owners, reason, approvals, next review
- [ ] Search endpoint across entities and tickets, permission aware

**Acceptance criteria**
- [ ] Rule `#88` returns provenance pointing to `FW-REQ-31402` in the seeded data
- [ ] Search never returns entities the caller may not see

#### VS-016 Connector SDK and action engine
- **Depends on:** VS-002, VS-003
- **Owns:** `packages/connector-sdk/`, `apps/worker/src/vibesoar_worker/actions/`
- **Size:** L

**Tasks**
- [ ] Connector interface (Python `Protocol`, async): `describe()`, `health()`, `fetch_events(since)`, `fetch_inventory()`, `query(kind, params)`, `execute(action_id, params, *, dry_run, idempotency_key)`
- [ ] Action catalog with Pydantic params models, risk class, dry-run support, blast-radius limit (NFR-16)
- [ ] Execution through Procrastinate with retries, exponential backoff, idempotency keys, timeouts
- [ ] Approval gate: runs that need four-eyes wait in `waiting_for_approval`
- [ ] Secrets provider interface with a dev implementation reading from a git-ignored local file (NFR-08)
- [ ] Circuit breaker per connector, status exposed for the UI (NFR-12)

**Acceptance criteria**
- [ ] The same idempotency key never executes twice (test)
- [ ] A failing connector marks only its context section as degraded
- [ ] Connector credentials never appear in action results, logs or API responses (test)

#### VS-017 Mock connectors and scenario simulator
- **Depends on:** VS-016 contract only (can start from the interface in VS-002)
- **Owns:** `packages/connectors-mock/`
- **Size:** L

**Tasks**
- [ ] In-memory mocks: Defender for Endpoint, Defender for Office 365, FortiGate, FortiNAC, Active Directory, Entra ID, Entra PIM, CyberArk, Tenable, ANY.RUN, threat intel, Citrix
- [ ] Each mock implements the SDK, returns realistic payload shapes and supports the actions used in the demo (isolate, live response, block IOC, purge mail, reset password, revoke sessions, add or remove group member, push firewall object, start scan, log off session, activate role, check out account, start recorded session)
- [ ] Scenario engine that replays the SEC-INC-48213 timeline from section 1 with configurable speed
- [ ] Failure injection flags (timeout, 500, rate limit) for resilience tests

**Acceptance criteria**
- [ ] `uv run vs-sim scenario sec-inc-48213` creates the Defender alert and all related data
- [ ] No mock opens a network socket outside localhost

### Wave 2: capabilities

#### VS-020 Detection intake and correlation
- **Depends on:** VS-013, VS-015, VS-016
- **Owns:** `apps/worker/src/vibesoar_worker/detection/`
- **Size:** M

**Tasks**
- [ ] Poll or receive alerts from detection sources, normalise to the contract
- [ ] Deduplicate and correlate alerts on the same entities within a time window into one ticket
- [ ] Route to the assignment group from a routing table (capability, severity, entity kind)
- [ ] Built-in detection provider: a small Sigma-style rule runner over seeded events

**Acceptance criteria**
- [ ] The Defender alert for LAPTOP-ZH-0412 creates SEC-INC-48213 in SOC L1 within 5 seconds in the simulator
- [ ] A second alert on the same device within 30 minutes is attached, not duplicated

#### VS-021 Enrichment pipeline
- **Depends on:** VS-015, VS-016
- **Owns:** `apps/worker/src/vibesoar_worker/enrichment/`
- **Size:** M

**Tasks**
- [ ] On ticket creation, fan out to connectors and fill context sections: endpoint, network, email, sandbox, identity and risk, vulnerabilities, access
- [ ] Network section: NAC zone, firewall rules matching the device paths with hit counts and provenance links
- [ ] Access section: groups and resources of the user with the request that granted each one
- [ ] Each section stores source, fetched at and degraded status

**Acceptance criteria**
- [ ] SEC-INC-48213 shows all seven sections within 15 seconds in the simulator
- [ ] Turning off the Tenable mock degrades only the vulnerabilities section

#### VS-022 Built-in orchestration (playbooks)
- **Depends on:** VS-016
- **Owns:** `apps/worker/src/vibesoar_worker/playbooks/`, `packages/contracts/src/vibesoar_contracts/playbooks/` (new folder only)
- **Size:** M

**Tasks**
- [ ] YAML playbooks validated by Pydantic: steps are actions, conditions, approval gates, child tasks for groups
- [ ] Sample playbooks: credential stealer response, phishing purge, IOC block
- [ ] Dry-run of a whole playbook showing every action and target before execution (NFR-16)
- [ ] Overlay mode stub: start and track a playbook in an external SOAR through a connector

**Acceptance criteria**
- [ ] Running the credential stealer playbook on SEC-INC-48213 creates the expected activity entries in order
- [ ] A step above the blast-radius limit stops and asks for approval

#### VS-023 Firewall policy module
- **Depends on:** VS-013, VS-015, VS-016
- **Owns:** `apps/api/src/vibesoar_api/firewall/`
- **Size:** L

**Tasks**
- [ ] Import rulebases and hit counts from the FortiGate mock
- [ ] Every rule carries provenance: business owner, technical owner, request ticket, reason, approval notes, next recertification
- [ ] Rules without provenance are flagged as orphaned and create a recertification ticket
- [ ] Simple path analysis: can source zone reach destination zone on port, and through which rule
- [ ] Change request flow: propose change from a ticket, risk check (overlap, shadowing, usage over 90 days), four-eyes approval, push, verify
- [ ] Recertification campaigns per owner

**Acceptance criteria**
- [ ] Proposing to narrow rule #88 from SEC-INC-48213 creates FW-CHG-48231 linked to the incident and to FW-REQ-31402
- [ ] The requester of a change cannot approve it (NFR-05)

#### VS-024 Identity module
- **Depends on:** VS-013, VS-015, VS-016
- **Owns:** `apps/api/src/vibesoar_api/identity/`
- **Size:** L

**Tasks**
- [ ] Joiner, mover, leaver workflows from role templates (for example Finance Accountant)
- [ ] Access requests approved by the group owner, provisioned to AD and Entra through connectors
- [ ] Provenance for every membership and permission
- [ ] Access reviews per group owner with confirm and revoke decisions
- [ ] Response actions: reset password, revoke sessions, require MFA re-registration, temporary group removal that reverts when the incident closes
- [ ] Leaver runs at the scheduled time automatically

**Acceptance criteria**
- [ ] Jana Meier's three groups each show their request ticket
- [ ] A temporary removal is restored automatically when SEC-INC-48213 is resolved, and both events appear in the activity feed

#### VS-025 UEBA lite
- **Depends on:** VS-015
- **Owns:** `apps/worker/src/vibesoar_worker/ueba/`
- **Size:** M

**Tasks**
- [ ] Peer groups from AD department attributes
- [ ] Explainable score from a few factors (off-hours activity, bulk downloads, unusual sign-in location, HR signals, malware on own device)
- [ ] Score stored on the user entity with factor breakdown
- [ ] Overlay mode: import scores from an external UEBA connector instead

**Acceptance criteria**
- [ ] Jana Meier scores 14 of 100 with the factor list shown in the demo
- [ ] HR signals are only visible to roles with HR need to know (NFR-07)

#### VS-026 Just-in-time privileged access
- **Depends on:** VS-010, VS-011, VS-016
- **Owns:** `apps/api/src/vibesoar_api/access/`
- **Size:** L

**Tasks**
- [ ] `POST /tickets/:id/access-sessions` with target entity
- [ ] Flow: policy check (VS-011), justification from the ticket, step-up MFA (VS-010), role activation (Entra PIM mock or CyberArk mock), credential checkout, session start with recording reference
- [ ] Method per target: isolated device uses EDR live response, servers use RDP through the PAM proxy
- [ ] Extend (counts against the 4 hour maximum) and end session
- [ ] Automatic revocation when the ticket is resolved or the session expires
- [ ] Every step written to the activity feed and the audit trail

**Acceptance criteria**
- [ ] Connecting from SEC-INC-48213 to FS-ZH01 needs no typed justification but does require step-up MFA
- [ ] Connecting to a device not linked to the ticket requires an approver
- [ ] Resolving the ticket ends all its sessions within one minute (test)

#### VS-027 Compliance mapping and reporting clocks
- **Depends on:** VS-013
- **Owns:** `packages/compliance/`, `apps/api/src/vibesoar_api/compliance/`
- **Size:** L

**Tasks**
- [ ] Control framework as data with mapping to capabilities and evidence queries. Start with NIS2 Article 21 for the demo. Prepare the format for FINMA operational resilience requirements and DORA.
- [ ] Reporting regimes as data, demo set:
  - **FINMA (Guidance 05/2020):** initial report within 24 hours, full report within 72 hours through the FINMA platform. The 24-hour report may go through the BACS tool and be forwarded to FINMA.
  - **Swiss ISG (BACS):** report within 24 hours of discovery, completion within 14 days.
  - **DORA (EU subsidiary):** initial notification within 4 hours of classification as major and no later than 24 hours after becoming aware, intermediate report within 72 hours of the initial notification, final report within one month of the latest intermediate report. Weekend and holiday extensions configurable.
- [ ] Assessment per incident with criteria, suggestion with evidence links, and a human decision
- [ ] Deadline computation from discovery, classification or previous submission
- [ ] Draft generation from the ticket and its entity graph, with CID removed by default
- [ ] Mark as submitted with the authority reference. VibeSOAR never submits automatically.

**Acceptance criteria**
- [ ] Changing a deadline in the regime data changes the clock without code changes
- [ ] Draft text for SEC-INC-48213 contains IOCs, root cause and measures, and no client identifying data
- [ ] README states clearly that compliance must validate the regime data before production use

### Wave 3: web UI

All UI issues use design tokens from VS-030 and the API client, zod schemas and MSW mocks generated into `packages/contracts-ts` (VS-002). They use the mocks until the backend issue is merged. Keyboard accessible, visible focus, works at 1280px and 400px widths.

#### VS-030 App shell, design tokens and search
- **Depends on:** VS-002
- **Owns:** `apps/web/src/shell/`, `apps/web/src/styles/`, `apps/web/src/i18n/`
- **Size:** M

**Tasks**
- [ ] Layout: top bar with search, sidebar with queues grouped by capability, Compliance section, main area
- [ ] Design tokens for light and dark theme, bundled fonts (NFR-01)
- [ ] Global search across entities and tickets with keyboard navigation
- [ ] i18n catalog with English strings (NFR-14)
- [ ] Strict CSP meta and no inline scripts (NFR-11)

**Acceptance criteria**
- [ ] Lighthouse accessibility score of at least 90
- [ ] No request to an external host when loading the app

#### VS-031 Queue views
- **Depends on:** VS-030
- **Owns:** `apps/web/src/queues/`
- **Size:** S

**Tasks**
- [ ] Queue list with type, title, priority, state, created, SLA badge
- [ ] "Assigned to me", per group queues, counts from the API
- [ ] Assign to me, approve and reject for request tickets

**Acceptance criteria**
- [ ] Every row opens the ticket, keyboard included

#### VS-032 Ticket view with context tabs
- **Depends on:** VS-030
- **Owns:** `apps/web/src/ticket/`
- **Size:** L

**Tasks**
- [ ] Header with ID, title, state, severity, SLA, group, source, affected user, reporting chip
- [ ] Context tabs: overview, endpoint, network (zone diagram and rules with provenance), email, sandbox, identity and risk, vulnerabilities, access
- [ ] Right rail: reporting duty, privileged access, assignment, child tasks, suggested actions
- [ ] Degraded section state when a connector is down
- [ ] CID masking shown as a labelled placeholder

**Acceptance criteria**
- [ ] SEC-INC-48213 renders all tabs from mock data and from the real API
- [ ] State and severity changes use the workflow and show allowed transitions only

#### VS-033 Entity drawer and graph navigation
- **Depends on:** VS-030
- **Owns:** `apps/web/src/entities/`
- **Size:** M

**Tasks**
- [ ] Drawer inside the app frame with type, title, sources, fields, actions, related entities
- [ ] Back stack for walking the graph
- [ ] Provenance block for rules, groups and shares with a link to the request ticket
- [ ] Every entity mention anywhere in the UI opens the drawer

**Acceptance criteria**
- [ ] Path rule #88 to FW-REQ-31402 to M. Steiner's comment works with keyboard only

#### VS-034 Activity feed and markdown composer
- **Depends on:** VS-030
- **Owns:** `apps/web/src/activity/`
- **Size:** M

**Tasks**
- [ ] GitLab-style feed: system notes as compact lines, comments as cards with avatar, handle and time
- [ ] Filter all, comments, history
- [ ] Composer with Write and Preview tabs, toolbar (bold, italic, code, link, list, task list, quote), Ctrl+Enter to send
- [ ] Preview through `POST /markdown/preview` (VS-014), sanitized again with DOMPurify, references become links
- [ ] Same component used on every ticket type

**Acceptance criteria**
- [ ] The XSS suite from VS-014 renders inert in the browser (Playwright)
- [ ] Preview equals the stored result

#### VS-035 Actions and approvals UI
- **Depends on:** VS-030
- **Owns:** `apps/web/src/actions/`
- **Size:** M

**Tasks**
- [ ] Action buttons from the catalog with risk class badge
- [ ] Dry-run preview listing targets before execution
- [ ] Confirmation for high risk, approval request for four-eyes actions
- [ ] Pending approvals inbox for approvers

**Acceptance criteria**
- [ ] A high risk action cannot run with one click
- [ ] The UI never offers approve on the user's own request

#### VS-036 Privileged access UI
- **Depends on:** VS-030
- **Owns:** `apps/web/src/access/`
- **Size:** M

**Tasks**
- [ ] Connect buttons on the ticket, on device drawers and in the rail
- [ ] Step list with live progress, step-up MFA prompt, countdown, extend and end
- [ ] Session list on the ticket with recording references

**Acceptance criteria**
- [ ] The step-up prompt appears before role activation
- [ ] Resolving the ticket updates the access card to ended without reload

#### VS-037 Compliance views and reporting card
- **Depends on:** VS-030
- **Owns:** `apps/web/src/compliance/`
- **Size:** M

**Tasks**
- [ ] Control framework view with coverage, capabilities, outside scope and live evidence links
- [ ] Reporting deadlines view across incidents
- [ ] Reporting card on the ticket: assessment, deadlines with countdown, draft editor, copy, mark as submitted
- [ ] "Decision support, not legal advice" label everywhere it applies

**Acceptance criteria**
- [ ] Deadlines shown match the API to the minute
- [ ] Copy works or falls back to selecting the text

### Wave 4: hardening and demo

#### VS-040 Security hardening
- **Depends on:** Waves 1 to 3
- **Owns:** `apps/api/src/vibesoar_api/security/`, `docs/threat-model.md`
- **Size:** M

**Tasks**
- [ ] Security headers, CSP, CORS locked to the web origin, rate limits
- [ ] STRIDE threat model with a focus on the core as a tier-0 asset: connector credentials, write access to AD and firewalls, JIT abuse, audit tampering
- [ ] SAST (Semgrep with Python and TypeScript rules) and secret scanning (gitleaks) in CI
- [ ] Dependency review and SBOM published per build

**Acceptance criteria**
- [ ] OWASP ZAP baseline scan has no high findings
- [ ] Threat model lists every mitigation with the issue that implements it

#### VS-041 Demo seed data
- **Depends on:** VS-003, data contracts from waves 1 and 2
- **Owns:** `packages/db/src/vibesoar_db/seed/demo/`
- **Size:** M

**Tasks**
- [ ] Organisation, users, assignment groups, entities and edges from section 1
- [ ] SEC-INC-48213 timeline with comments from A. Vogel and R. Keller
- [ ] About 20 further tickets across all queues, including FW-REQ-31402, FW-CHG-20231, FW-CHG-18877, ACC-REQ-27760, ACC-REQ-29815, ACC-REQ-30551, SEC-INC-47702 with on-time reports
- [ ] Only fictional names, `.example` domains and documentation IP ranges

**Acceptance criteria**
- [ ] `uv run vs-db seed demo` is idempotent
- [ ] A scan for real-looking IBANs, card numbers or AHV numbers finds nothing

#### VS-042 End-to-end demo tests
- **Depends on:** Waves 1 to 3
- **Owns:** `e2e/`
- **Size:** M

**Tasks**
- [ ] Playwright scripts that follow `docs/demo-script.md`
- [ ] Login with TOTP, open SEC-INC-48213, walk rule #88 to FW-REQ-31402, run actions, comment with markdown, connect through JIT, assess reporting, mark a report submitted, resolve and verify automatic revocation
- [ ] Negative tests: self-approval blocked, CID masked for L1, XSS inert, audit chain verifies after the run

**Acceptance criteria**
- [ ] Full suite runs in CI against docker-compose in under 10 minutes

#### VS-043 Documentation and demo script
- **Depends on:** none (can start early, finish last)
- **Owns:** `docs/`
- **Size:** S

**Tasks**
- [ ] `docs/demo-script.md`: a 10 minute walkthrough for a bank security team
- [ ] `docs/runbook.md`: install offline (wheelhouse, pnpm store, container images), backup, restore, key rotation, break-glass without VibeSOAR
- [ ] ADRs for every decision that differs from section 3

**Acceptance criteria**
- [ ] A new engineer can install and run the demo from the runbook without help

---

## 7. Open questions to settle before production (not for the demo)

- Which identity provider the bank uses for SSO, and how step-up is signalled
- Which PAM product is in place, and whether its API allows role activation per ticket
- Retention periods for audit and activity data per the bank's records policy
- Whether ticket content with client identifying data may be stored at all, or only referenced
- Which reporting regimes apply per legal entity, validated by Compliance and Legal
- Whether VibeSOAR itself falls under outsourcing or critical ICT third-party rules when hosted by a vendor
