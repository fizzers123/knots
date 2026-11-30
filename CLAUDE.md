# CLAUDE.md

KNOTS, a demo of a self-hosted SOAR platform. The binding plan is the running wave's backlog at the repository root (`*_BACKLOG.md`): its owner's decisions, its rules and your issue. `docs/history/vibesoar/VIBESOAR_BACKLOG.md` is the original plan, kept for the domain's background; sections 1 to 4 below condense it. Where this file or the original plan disagrees with the running wave's backlog, the running wave's backlog wins.

Target customer for every decision: **the security team of a large bank** (Swiss parent, possibly EU subsidiaries). When in doubt, choose what a bank's CISO, internal audit and FINMA would accept.

## Hard rule: stay inside "Owns"

**Never edit paths outside the "Owns" list of the issue you are working on.** Owning a Python module path such as `apps/api/src/vibesoar_api/tickets/` includes its test folder `apps/api/tests/tickets/`. The contracts (`packages/contracts/` and `packages/contracts-ts/`) are no exception: they change only through an issue that owns them or a contract diff.

If you need a change outside your Owns, do not make it and do not work around it, not even with a feature flag. Write the exact diff to `var/orchestration/handoffs/<id>-contract-<n>.diff`, check that it passes `git apply --check` on your HEAD, run `make check` with it applied and revert it, then name it with its reason under "Contract change needed" in your final report, and stop there. The orchestrator decides and applies it ([docs/vibe-coding.md](docs/vibe-coding.md), section 4).

## Working rules

1. Waves run one after another. The issues inside a wave do not depend on each other and run in parallel, each in its own worktree; an issue that needs another's result says "after <id>".
2. Work on exactly one issue at a time, using that issue, its wave's backlog and this file as context.
3. Use the contracts in `packages/contracts`. Do not change them, except through a contract diff (Hard rule above).
4. Branch `vs-<id>-<short-name>`, merge title `[<ID>] <title>`, merged by the local merge queue (`scripts/orchestration/mergequeue.sh`); the final report, not a pull request body, carries the acceptance checklist with its evidence.
5. You are done when every acceptance criterion and the global definition of done are met.

## Commands

`uv` and `pnpm` must be on PATH ([README](README.md#prerequisites)). Run `make help` for every target.

- `make setup`: install from lockfiles. `make dev`: run the local stack.
- `make check`: typecheck, lint and test for both stacks. Run it before every commit.
- `make check` needs PostgreSQL: run `make db-up` (PostgreSQL and Keycloak only) or keep `make dev` running first. The database tests use `VIBESOAR_TEST_DATABASE_URL`, else `.env`'s `VIBESOAR_DATABASE_URL`, and skip without a reachable server; `VIBESOAR_REQUIRE_DB=1` turns those skips into failures, as CI does.
- Per stack: `make py-typecheck py-lint py-test` or `make ts-typecheck ts-lint ts-test`.
- New dependencies: pin exact versions (`uv add --bounds exact`, `pnpm add` saves exact). Changing `pyproject.toml` or `package.json` outside your Owns list is a contract change.

## Vibe-coding kit

KNOTS is built by one agent per issue. This file is the agent's entry point. The loop around it is described in [docs/vibe-coding.md](docs/vibe-coding.md), with a worked example. It covers wave backlogs, briefs, the design stop, contract diffs, the merge queue, the guard, the progress file and the owner's decisions.

- Read your brief, `scripts/orchestration/AGENT_BRIEF.md`, the standing rules (templates in `scripts/orchestration/briefs/`) and your issue in its `*_BACKLOG.md`.
- Work in `.worktrees/<branch>`. Run heavy commands such as `make check` through `scripts/orchestration/guard.sh`, called by its absolute path.
- A change outside your Owns goes to `var/orchestration/handoffs/<id>-contract-<n>.diff`. The orchestrator applies it as a `[CONTRACT] (for <id>)` commit and merges through `scripts/orchestration/mergequeue.sh`.

## Global definition of done

- `make typecheck`, `make lint` and `make test` pass (mypy, ruff, pytest for Python; tsc, ESLint, Vitest for TypeScript)
- Python: mypy strict, no `Any`, no `# type: ignore`. TypeScript: strict mode, no `any`, no `@ts-ignore`
- No comments: say it with names (a variable, an extracted function, a named constant). Only `# WORKAROUND(<issue id or upstream link>): <what and until when>` and `# EXTERNAL(<system>): <what the external dependency requires>` stay; `make lint` refuses any other (VL-1, `packages/lint/README.md`). Docstrings, and in TypeScript `/** */` doc blocks directly before a declaration, are allowed and are where the why goes (NFR and ADR references, security reasoning)
- Every input crossing a boundary (HTTP, queue, connector) is validated with Pydantic in the backend; the web app validates API responses with the generated zod schemas
- Every mutating endpoint writes one audit record and one activity entry
- No secrets, tokens or real customer data in code, tests, fixtures or logs
- New UI strings go through the i18n catalog
- README section for the module added or updated

## 1. Product

- Base is a ticket system. Every capability owns one or more assignment groups.
- Capabilities: detection, orchestration, firewall policy, identity management, UEBA, sandbox, ticketing.
- Steps per capability: detect, investigate, act, track. Each step is either built in or done by an integrated product (Splunk, XSOAR, Tufin, SailPoint, ...). Track is always KNOTS.
- Always integrated, never replaced: EDR, firewalls, AD, Entra ID, email security, NAC, PAM, vulnerability scanners, threat intel, sandboxes.
- Entity graph: users, devices, IPs, domains, files, processes, mails, firewall rules, zones, vulnerabilities, shares, groups and applications are resolved once and linked.
- Provenance: every firewall rule and permission links to the request ticket that created it, with owner, reason and approvals.
- Activity feed: GitLab-style, markdown comments plus a system note for every action.
- JIT privileged access: Connect inside a ticket activates the role through PAM. The ticket is the justification; step-up MFA still applies.
- Compliance: control mapping with live evidence and reporting clocks for the bank's regimes.
- UI reference: the "Unified alert" view of the original pitch, a mock-up kept outside the repository: one ticket page that shows the alert with its entities, its activity feed and its actions together. Match behaviour, not pixels.

**Demo scenario (seed data):** Example Privatbank AG, Zurich, with an EU subsidiary.
- `SEC-INC-48213`: malware contained on `LAPTOP-ZH-0412`. Phishing mail with ZIP, opened with vulnerable 7-Zip, credential stealer reached C2 `203.0.113.47` via the proxy. Defender isolated the device.
- Firewall rule `#88` Office-Clients to Srv-Finance SMB, created by `FW-REQ-31402` in 2022 for Finance only, but opened to all clients "until FSSO is live".
- About 20 further tickets across all queues.
- Everything is fictional: documentation IP ranges only, `.example` domains only.

## 2. Bank NFRs

Issues reference these IDs.

| ID | Requirement |
|---|---|
| NFR-01 | Self-hosted and offline, air-gap capable. No runtime calls to SaaS or CDNs, fonts and assets bundled, no telemetry. |
| NFR-02 | Data residency. Nothing leaves without an explicit, configured connector. |
| NFR-03 | OIDC SSO (Keycloak in demo). MFA enforced via `acr` claim, step-up for privileged actions. Session 15 min idle, 8 h absolute. |
| NFR-04 | Deny by default. Roles plus attribute rules (assignment group, classification, data owner). Roles: `analyst_l1`, `analyst_l2`, `incident_responder`, `approver`, `auditor` (read only), `platform_admin` (no business data by default). |
| NFR-05 | Segregation of duties and four-eyes. Requester ≠ approver. Risk class decides if a second approver is needed. Admins cannot approve their own changes. |
| NFR-06 | Audit trail: append-only, hash-chained, every write and every read of sensitive data. Export as JSON lines and syslog. Verify command. Retention configurable, default 10 years. |
| NFR-07 | Client confidentiality. Tickets and fields carry a classification. CID is masked without need to know, never in app logs, never in notifications. |
| NFR-08 | Secrets only via a secrets provider interface. Never in the DB, never logged, never returned by the API. |
| NFR-09 | TLS on every hop outside local setups. Encryption at rest delegated to DB and disk, documented in the runbook. |
| NFR-10 | Supply chain: committed lockfiles (`uv.lock`, `pnpm-lock.yaml`), exact versions, CycloneDX SBOM in CI, license allowlist, dependency audit in CI. |
| NFR-11 | Secure coding: schema validation at every boundary (Pydantic backend, zod web), output encoding, markdown sanitized server and client, strict CSP without inline scripts, CSRF protection for cookie sessions, rate limits on auth and mutating endpoints. |
| NFR-12 | Resilience: stateless API, connector actions via durable queue with retries and idempotency keys. A connector outage degrades one context section, never the whole ticket. Documented break-glass path. |
| NFR-13 | Reporting regimes are data, not code. Demo: FINMA, Swiss ISG (BACS), DORA. |
| NFR-14 | English in the demo, catalog ready for German, French, Italian. |
| NFR-15 | Structured logs without sensitive data, Prometheus metrics, `/healthz` and `/readyz`. |
| NFR-16 | Destructive actions: dry-run preview, confirmation, blast-radius limits (e.g. max 5 devices isolated per run without approval). |

## 3. Architecture decisions

**Backend is Python, only the browser side is TypeScript.** See `docs/adr/0001-stack.md`.

| Topic | Decision |
|---|---|
| Repo | uv workspace (Python) + pnpm workspace (TypeScript), root `Makefile` as single entry point |
| Backend language | Python 3.13, mypy strict |
| Frontend language | TypeScript strict, Node 22 LTS, only in `apps/web`, `packages/contracts-ts`, `e2e/` |
| API | FastAPI, Pydantic v2, OpenAPI generated by FastAPI |
| Contracts | Pydantic models in `packages/contracts` are the source of truth. `openapi.json` is exported from them; orval generates TS client, zod schemas and MSW mocks into `packages/contracts-ts` (never edit by hand) |
| Database | PostgreSQL 16, SQLAlchemy 2 (async, psycopg 3), Alembic migrations |
| Queue | Procrastinate on PostgreSQL |
| Worker | Separate Python process for connector calls and playbooks (isolates credentials and failures) |
| Auth | Keycloak in docker-compose with realm export, Authlib in the API |
| Web | React 18, Vite, TanStack Router and Query, CSS modules with design tokens |
| Markdown | markdown-it-py (HTML disabled) + nh3 on the server. Web previews go through `POST /markdown/preview` and are sanitized again with DOMPurify |
| Logs and metrics | structlog (JSON), prometheus-client |
| Tests | pytest (backend), Vitest (web units), Playwright (e2e) |
| Lint and format | ruff (Python), ESLint + Prettier (TypeScript) |
| Events | Domain events go to an outbox table, consumed by activity and audit writers: every action yields exactly one activity entry and one audit record |

Deviations from this table need an ADR in `docs/adr/`.

```
pyproject.toml, uv.lock          uv workspace root
pnpm-workspace.yaml, pnpm-lock.yaml
Makefile                         setup, dev, build, typecheck, lint, test (both stacks)
apps/
  api/              FastAPI app (Python)
  worker/           Procrastinate workers, connector runner, playbooks (Python)
  web/              React app (TypeScript)
packages/
  contracts/        Pydantic models, workflow data, openapi.json export (Python)
  contracts-ts/     generated TS client, zod schemas, MSW mocks (TypeScript)
  db/               SQLAlchemy models, Alembic migrations, seed (Python)
  policy/           authorization, four-eyes, JIT rules (pure functions, Python)
  audit/            hash-chained audit writer and verifier (Python)
  markdown/         markdown render and sanitize (Python)
  connector-sdk/    connector interface and action catalog (Python)
  connectors-mock/  simulated Defender, FortiGate, AD, Entra, mail, sandbox, Tenable, NAC, CyberArk, Entra PIM (Python)
  compliance/       control frameworks and reporting regimes as data (Python)
infra/              docker-compose.yml (postgres, keycloak, api, worker, web), keycloak/ realm export
docs/               adr/, threat-model.md, runbook.md, demo-script.md
e2e/                Playwright tests (TypeScript)
```

**Python conventions**
- src layout, import name `vibesoar_<folder>` with dashes as underscores: `apps/api/src/vibesoar_api/`, `packages/connector-sdk/src/vibesoar_connector_sdk/`.
- Feature modules are subpackages (`apps/api/src/vibesoar_api/tickets/`), tests in `apps/api/tests/tickets/`.
- Each API module exports a `router`, each worker module its tasks. The apps discover them by convention, so feature issues never edit `main.py`.
- JSON fields are camelCase (Pydantic alias generator); Python attributes and DB columns are snake_case.
- CLIs: `uv run vs-db migrate`, `uv run vs-db seed <scenario>`, `uv run vs-audit verify|export`, `uv run vs-sim scenario <name>`, `uv run vs-contracts openapi`.

## 4. Domain model

Full Pydantic models live in `packages/contracts` (VS-002). **These names are binding** and are the JSON field names; Python attributes use their snake_case form.

- **Ticket**: `id` (`<DOMAIN>-<TYPE>-<number>`, for example `SEC-INC-48213`; prefixes per type below), `type`, `title`, `state`, `priority`, `classification` (`internal` | `confidential` | `cid`), `assignmentGroupId`, `assigneeId`, `requesterId`, `parentId`, `createdAt`, `slaPolicyId`
- **TicketType**: `incident`, `threat_hunt`, `problem`, `firewall_change`, `firewall_request`, `access_request`, `joiner`, `mover`, `leaver`, `access_review`, `rule_recertification`, `vulnerability`, `service_request`
- **Ticket ID prefixes** (domain, then type):
  - `SEC-INC` incident, `SEC-HUN` threat_hunt, `SEC-PRB` problem, `SEC-VUL` vulnerability
  - `FW-CHG` firewall_change, `FW-REQ` firewall_request, `FW-RCT` rule_recertification
  - `ACC-REQ` access_request, `ACC-JNR` joiner, `ACC-MVR` mover, `ACC-LVR` leaver, `ACC-REV` access_review
  - `SVC-REQ` service_request
- **Workflow** per type (allowed states and transitions).
  - Incident: `new`, `in_progress`, `contained`, `eradication`, `recovery`, `resolved`
  - Requests (all `FW-*` and `ACC-*` types, service_request): `open`, `waiting_for_approval`, `approved`, `rejected`, `implemented`, `closed`
  - Task (threat_hunt, problem, vulnerability): `open`, `in_progress`, `resolved`, `closed`
- **Capability**: `detection`, `orchestration`, `firewall_policy`, `identity`, `ueba`, `sandbox`, `ticketing`
- **StepProvider**: per capability and step (`detect`, `investigate`, `act`): `builtin` or a connector id
- **AssignmentGroup**: `id`, `name`, `capability`, `members`
- **Entity**: `id` (`<kind>:<key>`), `kind`, `displayName`, `attributes`, `sources` (connector ids)
- **Edge**: `from`, `to`, `kind` (e.g. `owns`, `member_of`, `runs_on`, `allowed_by`, `created_by_request`)
- **Provenance**: `objectId`, `requestTicketId`, `businessOwnerId`, `technicalOwnerGroupId`, `reason`, `approvals`, `nextReviewAt`
- **ActivityEntry**: `ticketId`, `kind` (`system` | `comment`), `actorId`, `via`, `textMd`, `entityRef`, `eventRef`, `createdAt`
- **ActionDefinition**: `id`, `capability`, `riskClass` (`low` | `medium` | `high` | `critical`), `paramsSchema`, `supportsDryRun`, `blastRadiusLimit`
- **ActionRun**: `id`, `actionId`, `ticketId`, `params`, `status`, `requestedBy`, `approvedBy`, `idempotencyKey`, `result`
- **Approval**: `subjectType`, `subjectId`, `step`, `approverId`, `decision`, `note`, `decidedAt`
- **AccessSession** (JIT): `id`, `ticketId`, `targetEntityId`, `role`, `pamProvider`, `account`, `method`, `startedAt`, `expiresAt`, `endedAt`, `endReason`, `recordingRef`
- **ReportingRegime**: `id`, `name`, `authority`, `criteria`, `deadlines` (relative to `discovered`, `classified` or a previous submission)
- **ReportingObligation**: `ticketId`, `regimeId`, `assessment`, `deadlines`, `submissions`
