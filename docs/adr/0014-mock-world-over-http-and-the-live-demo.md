# ADR 0014: The mock world over HTTP and a live demo

- Status: accepted
- Date: 2026-10-31
- Decided in: `docs/history/live/LIVE_BACKLOG.md`, decisions L1 to L6 and L12
- Implemented in: LV-001 (contracts, migration 0014, policy), LV-010 (mock world over HTTP), LV-011 (story catalog), LV-014 (tags API), LV-020 (live demo reset and operators), LV-021 (UI), LV-030 (end to end)
- Builds on: ADR 0011 (flows), ADR 0013 (signal store and inventory)

## Context

Until now the demo's work items were written straight into the database by `vs-db seed demo`. Signals already passed the PROD flows, but their sources were Python objects inside the worker, not endpoints. The mock products that enrichment asks only knew `SEC-INC-48213`, so most incidents (for example `SEC-INC-48240`) showed empty endpoint, network and identity sections.

A bank evaluating KNOTS asks: "Does this run like production, or is it a slide show?" A seeded database cannot answer that. Its audit trail records a bulk load, not the work that produced the cases, and it says nothing about how the product behaves when a source is slow or down.

## Decision

### The mock world is a separate service with vendor-shaped APIs

- A container **`mock-world`** (`apps/mockworld`, FastAPI) serves the simulated products of Example Privatbank AG over HTTP, in the shape of the real vendor APIs: Defender XDR alerts and machines (Graph `security/alerts_v2`, `machines`), Sentinel `SecurityAlert` rows, O365 management activity, Entra `riskDetections`, FortiAnalyzer logs and FortiGate policies, FortiNAC hosts, AD/LDAP-like users and groups, Tenable vulnerabilities, ANY.RUN reports and the ServiceNow CMDB tables.
- Its state is in memory and built from the existing `vibesoar_connectors_mock` classes. There is no second implementation that could drift.
- **Every route needs a bearer token**, one per connector, from `vs-sim dev-secrets` through the secrets provider (NFR-08). The service listens only on the compose network and on `127.0.0.1`.
- An **admin API** (`/_world/*`: tenants, inject, plant, reset) has its own token, `mock-world/admin-token`. A connector token can never call it. The admin token lives in a **file of its own** (`VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE`, in compose the volume `mock-world-admin`), never in the connectors' dev secrets file. It is mounted only into the mock world and the worker, whose canary path alone reads it, and the demo reset copies it for its run into a private temporary file outside the repository. The API never sees it, and a scenario child gets neither the file's path nor the token (amended after the security review, LR-6).
- **Scenario runs use a narrower credential**, `mock-world/scenario-token`, in the connectors' file: it creates TEST tenants and injects into and deletes the tenants it created. The mock world refuses it on PROD and on every other admin route (reset, plant, the tenant list).
- **Tokens are bound to tenants.** A TEST tenant gets its own bearer token per product when it is created; the answer to the create call carries them once, to the creating client, and no listing repeats them. The product routes take only these on that tenant and refuse PROD's connector tokens there, and a tenant's tokens open neither PROD nor another tenant. PROD keeps the connector tokens.
- **Residual risk (demo):** in the worker container the scenario children run as the same user as the canaries, so a child that runs arbitrary code could still read the admin file from disk if it knew the path. Children run only the worker's own code and the sandboxed flows (Landlock, seccomp, ADR 0011); restricting the child's own file access with Landlock is the step that closes this. The API could create TEST tenants with the scenario token (bounded by the tenant limit, no effect on PROD). On a host stack (`make dev`) every process runs as the developer, so the separate file is a convention there, not a boundary.
- Every request and response is validated with Pydantic, on both sides.

### KNOTS reaches it like a real product

- `VIBESOAR_DEMO_CONNECTORS=http` is the compose default. The worker's connectors use an **HTTP transport of the connector SDK**: timeouts, retries with idempotency keys, a circuit breaker, response size and depth limits, and Pydantic validation of every response. Plain `http` goes only to `localhost`, loopback literals and an explicit allowlist of service names (`HttpPolicy.plain_http_hosts`, default `mock-world`; numeric, hex and octal labels are refused). Connector errors and health messages carry the service, the status and at most the product's error code (a slug of up to 64 characters); the product's error text never reaches KNOTS (LR-10, LR-11).
- `VIBESOAR_DEMO_CONNECTORS=mock` keeps the in-process mocks for unit tests.
- The flows stay sandboxed (ADR 0011, unchanged): the worker fetches, then the flow normalises. A flow never gets network access because the source moved behind HTTP.
- When `mock-world` is down, only the context sections and the source statistics degrade (NFR-12). The work item page still loads.

### Stories instead of seeded cases

- Every demo incident and hunt is a **story** in data (`packages/demo-stories`, YAML plus a typed model): its entities (device, user, IPs, domain, mail, file, firewall rule, vulnerability, host and service) and a timeline of product events relative to a start time.
- **Planting** a story writes it into every product that would really see it. Correlation and enrichment then find network, endpoint, identity, mail, sandbox and vulnerability data for each incident, not only for `SEC-INC-48213`.
- A coherence check ensures that every entity a story names resolves in the CMDB and the directory, and that every story produces at least one signal the PROD flows normalise.
- Background noise comes from the existing seeded generators.

### What stays seeded: migrated history

- The **history** stays seeded: the closed work items of the last 90 days, `FW-REQ-31402` from 2022, the organisation, the inventory baseline and the compliance decisions of closed cases.
- It is labelled like an import from the previous ticket system: every such work item carries the system tag **`migrated-history`**.
- Everything open or recent comes from live ingest and the operators.
- **Timestamps are never faked.** The audit chain records when things really happened (NFR-06). History predates the chain and is covered by the one audited `seed.applied` event, as before.

### Work item IDs of the live incidents

- All work item types share one number sequence (`ticket_number_seq`, ADR 0009). The seed sets where live numbers start, right after the history, with the database function **`ticket_numbers_start_at(next)`** (`vibesoar_db.models.START_TICKET_NUMBERS_AT`).
- The function runs only as the owner. It counts every ticket whatever its classification, and it refuses a start at or below an existing ticket number, so IDs never collide. The sequence may move back only over numbers that no ticket uses.
- Stories are planted in a fixed order with distinct observation times, so `SEC-INC-48213` stays the `LAPTOP-ZH-0412` case. The demo reset fails if an ID differs.
- Tests and operators find incidents by **story key** (a `storyKey` attribute on the signal's external ID), never by guessing an ID.

### Operators

- Playwright scripts in `e2e/operators/`, one per story, log in as the demo people (`rkeller`, `avogel`, `pfrei`, `msteiner`, `jmeier`, ...) and work the incidents to the story's target stage through the real UI: the portal for staff reports and requests, the second person for every approval.
- They only use the UI, never the database. The audit trail therefore shows real actions by real (demo) users at real times.
- `make demo-play` runs them after the reset. `make demo-reset` runs them at the end unless `PLAY=no`.

### Tags

- Work items carry **tags**, IDs from a catalog, never free text, so no client data ends up in a tag (NFR-07).
- **System tags** are set and removed by KNOTS only: `testing` (ADR 0015) and `migrated-history`. Nobody adds or removes them, not even `platform_admin` or `soc_lead`. The policy refuses it, and the database refuses it too: a row with a system tag is inserted or deleted only in system scope (migration 0014).
- **Team tags** come from a catalog that SOC leads manage (for example `phishing-campaign-2026-10`, `third-party`, `regulator-visible`, `lessons-learned`). Whoever may update a work item adds and removes them. Each change is one activity entry and one audit record. A deactivated team tag stays on its work items but cannot be added again.
- Lists, queues, queue counts and search filter by tag (`tag`: any of, `excludeTag`: none of). **`testing` is left out by default everywhere**; `includeTesting=true` (the "Show test items" switch, kept in the URL) brings it back.

## Consequences

- The demo behaves like production: the incidents are produced by the real flows from vendor-shaped data, the context is correlated across products, and the audit trail is truthful.
- One more container in the demo stack, with its own tokens. It is demo infrastructure: a bank replaces it with its real products and connectors, and nothing in the API or worker changes.
- The demo reset gets slower: it plants stories, waits for ingest and enrichment, and plays the operators. A seeded snapshot is no longer the source of the demo.
- The reset, `scripts/demo_flows.py` and `vs-stories` change only a local demo database: the URL is read as libpq will (the `host`, `hostaddr` and `service` parameters and `PGHOSTADDR`/`PGSERVICE` are refused, every host must be loopback), and the database must be missing, empty or carry the marker `COMMENT ON DATABASE ... IS 'knots-demo'`, which the reset sets on the database it creates (LR-9). A database from before this rule is marked once by hand; the reset prints the command.
- The ID check makes the reset strict. If ingest or correlation changes the order of incident creation, the reset fails loudly instead of showing a different story.
- Tags give the SOC its own labels without free text, and they are how test data is kept apart (ADR 0015).

## Alternatives considered

- **Keep seeding the open cases.** Rejected: it does not show the product working, and the audit trail would claim actions nobody took.
- **Mock products inside the worker process** (as before). Rejected: no network failure modes, no transport, no validation of responses; the worker would trust its own fakes.
- **WireMock-style recorded responses.** Rejected: static files drift from the connector mocks, and correlation needs one coherent world across products.
- **Free-text labels instead of a tag catalog.** Rejected: free text invites client names and IBANs (NFR-07), and it cannot be filtered reliably.
- **A `synthetic` flag on work items instead of a tag.** Rejected in favour of the general tag system: the same filter, chips and audit apply, and `testing` becomes one system tag among others.
