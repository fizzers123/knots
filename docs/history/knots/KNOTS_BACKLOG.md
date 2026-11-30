# KNOTS backlog: from the VibeSOAR demo to KNOTS

Second backlog, after `VIBESOAR_BACKLOG.md` (Waves 0 to 4, all merged). It turns the demo into **KNOTS**, a unified security management platform for the security team of a large bank, and adds what the first demo showed was missing. `CLAUDE.md`, the NFRs and the architecture decisions of the first backlog still apply. Where this file disagrees, this file wins.

Run state lives in `KNOTS_PROGRESS.md`. The run rules are the same as in the first run (section 0).

## 0. How the overnight run works

- **Merging:** one worktree and one agent per issue, and issues within a wave run in parallel. Each issue is merged after `make check`, its acceptance tests and an owned-paths check pass. Merges happen one at a time, `make check` runs after each, and a failed merge is reverted.
- **Contracts:** the orchestrator changes contracts and shared files, on `main`, as `[CONTRACT] <reason>`. Wave K0 does most of it up front, so the later waves rarely need one.
- **Security review:** an independent reviewer agent checks KN-011, KN-013, KN-014 and KN-015. High and medium findings are fixed before merging.
- **Attempts:** at most 3 per issue, then it is blocked with a reason.
- **Hard rules:** never push, never weaken a test or a security rule, and no real names, customers or credentials. Every person, company and domain is fictional, with documentation IP ranges and `.example` domains only.
- **The developer's stack:** one-time codes stay off for the developer (`.env.local-dev`). End-to-end runs use their own database (`e2e/stack/docker-compose.e2e.yml`), switch codes on for the run and switch them off again afterwards.
- **Priority if the night runs out:** K0, then K1, then K2, then K3. A wave that has started is finished before stopping.
- **Finish:** at the end, the developer database is reset to the new demo seed (`make demo-reset CONFIRM=yes`). Then come the Playwright suite and `vs-audit verify`, and `KNOTS_SUMMARY.md` is written.

## 1. Decisions taken for the night (change them in the morning)

| # | Decision | Default taken |
|---|---|---|
| D1 | Product name | **KNOTS**, written in capitals. Tagline: "One platform. Every security process. Connected." Logo: the knot from the reference image (two loops, five nodes, teal on dark green). Backronym: "Knits all Operations Together in Security" (the user's choice) |
| D2 | How deep the rename goes | Everything a person sees is renamed: UI, page titles, logo, colours, Keycloak login page, docs, README and demo script. Internal identifiers stay as they are (`vibesoar_*` packages, `VIBESOAR_*` variables, database `vibesoar`, realm `vibesoar`), because renaming them breaks every existing setup. An ADR records this; the internal rename is a separate, later issue (KN-090, not tonight) |
| D3 | Data flow authoring | **Jupyter notebooks**, not a low-code builder, for the **data flow**: ingesting a source, normalising it into signals, enrichment, correlation and routing. A notebook of this kind is a **flow**. Platform admins write flows, analysts do not (segregation of duties). Flows are **versioned in git** and **promoted from TEST to PROD**: a commit is deployed to TEST, and another platform admin approves its promotion to PROD. For now the git integration is a mock (a `FlowRepository` interface with a local implementation), so a real GitLab can replace it later. **Every flow has a test attached that covers all of its code**: no version is promoted without a passing test at 100% line coverage of the notebook, and CI runs every flow's test on every merge to `main`. The worker runs a flow in a separate process; it reads its input batch and emits records through the KNOTS SDK, which validates them. A flow has no network, no secrets and no actions. Admins see run metrics, never record contents, and write and test flows on synthetic data only. JupyterLab exists only as a local authoring container (`make notebooks`). Response playbooks for analysts (isolate, block, purge) stay as built in VS-022 |
| D4 | Staff portal login | Every employee signs in through the same Keycloak, with MFA, and has the new role `employee`. That role sees only the portal and the items the person raised or is named in. Requests use fixed fields chosen from catalogs; the justification is the only free text |
| D5 | Inventory terms | The ServiceNow-style inventory is a mock connector (`servicenow-cmdb`). **Service** (ID `AA-<4 digits>`, the application) has a responsible person and a criticality. **Service instance** (ID `AT-<4 digits>`) is one environment of a service: `DEV`, `TEST` or `PROD`. **Host** belongs to one service instance |
| D6 | Generic word in the UI | **Work item** is the umbrella term (the code keeps `ticket`). Section 2 has the full glossary |

## 2. Naming in KNOTS (glossary)

The UI, docs and i18n catalog use these terms, and only these. KN-001 writes them to `docs/glossary.md`, and the UI issues follow it.

| Term | Meaning | Code name |
|---|---|---|
| **Work item** | Anything KNOTS tracks, with an ID, owner, state and activity | `Ticket` |
| **Case** | A security investigation: incident, threat hunt, problem | ticket types `incident`, `threat_hunt`, `problem` |
| **Request** | Something someone asks for and someone approves: access, firewall, service, joiner, mover, leaver | `FW-*`, `ACC-*`, `SVC-REQ` |
| **Task** | Remediation and follow-up work: vulnerability, finding, exception | `SEC-VUL`, `SEC-FND`, `SEC-EXC` |
| **Review** | A recurring check: access review, rule recertification | `ACC-REV`, `FW-RCT` |
| **Security report** | A report by any employee ("I think I clicked a phishing link"). Triage turns it into a case or closes it | new type `security_report`, `SEC-RPT` |
| **Advisory** | Threat intelligence from outside (BACS, FS-ISAC-style feeds, vendors). Leads to hunts and vulnerabilities | new type `threat_advisory`, `SEC-ADV` |
| **Finding** | An audit, penetration test or regulator finding with a remediation due date | new type `finding`, `SEC-FND` |
| **Exception** | A time-limited risk acceptance, for example a legacy system that cannot be patched | new type `security_exception`, `SEC-EXC` |
| **Signal** | One item from a source (alert, event, reported mail) before it becomes or joins a case | new `Signal` |
| **Source** | A connected product that delivers signals (Microsoft Sentinel, Defender XDR, …) | connector with the `detect` step |
| **Connector** | The technical integration with a product, for signals, context or actions | `connector` |
| **Action** | One step on an integrated product (isolate a device, block an IP) | `ActionDefinition` / `ActionRun` |
| **Flow** | A Jupyter notebook for one step of the data flow: ingest a source, normalise it into signals, enrich, correlate or route. Platform admins write and approve flows; each has a test covering all its code | new `Flow` |
| **Playbook** | A response procedure on a case (isolate a device, block an IP, purge a mail), run by analysts with approvals | `Playbook` (VS-022) |
| **Automation** | A rule "when this happens, run that response playbook", which can be switched on and off | new `AutomationRule` |
| **Team** | People who work a queue together (SOC L1, Network Security, …) | `AssignmentGroup` |
| **Queue** | A list of work items for a team or a person | `Queue` |
| **Service / Service instance / Host** | Application (AA), its environment (AT: DEV, TEST, PROD) and the machines it runs on | entity kinds `service`, `service_instance`, `device` |
| **Service owner** | The person responsible for a service, shown next to every affected host | edge `owned_by` |
| **Shift handover** | The SOC's notes at the end of a shift: open cases, watch items, decisions | new `ShiftHandover` |
| **Requester, Assignee, Approver, Watcher** | People on a work item. A watcher follows a work item without working on it | `requesterId`, `assigneeId`, approvals, new watchers |

The existing ID prefixes stay. New prefixes: `SEC-RPT`, `SEC-ADV`, `SEC-FND`, `SEC-EXC`.

## 3. Waves

| Wave | Issues | Parallel | Content |
|---|---|---|---|
| K0 | KN-001 to KN-003 | No, orchestrator in order | Glossary and ADRs, contract changes, database and policy |
| K1 | KN-010 to KN-016 | Yes | Rebrand, lists API, inventory, signals and sources, notebook flows (after signals), staff portal API, new work item types |
| K2 | KN-020 to KN-026 | Yes, after K1 is merged | Lists UI, menu for every role, host and service panel, admin views, portal UI, flows UI, new types UI |
| K3 | KN-030 to KN-033 | Yes | Demo data v2, JupyterLab authoring, end-to-end and demo script v2, security review of the new surfaces |

---

## 4. Issues

### Wave K0: foundation (orchestrator)

#### KN-001 Glossary, ADRs and brand assets
- **Owns:** `docs/glossary.md`, `docs/adr/0010-*` to `0013-*`, `apps/web/public/brand/`
- **Tasks**
  - [ ] `docs/glossary.md` from section 2
  - [ ] ADR 0010: KNOTS rebrand of the product surface; internal identifiers kept (D2)
  - [ ] ADR 0011: Jupyter notebook flows for the data flow, with the trust model and the test requirement from D3
  - [ ] ADR 0012: the `employee` role and the staff portal (D4)
  - [ ] ADR 0013: inventory model (D5) and signals as their own store
  - [ ] Logo as an SVG drawn by hand from the reference image: two loops, five nodes, `currentColor`, works in light and dark. Favicon from the same SVG
- **Acceptance criteria**
  - [ ] The glossary covers every term the UI shows in the new issues
  - [ ] The logo works at 16 px and 64 px and loads no external font or asset (NFR-01)

#### KN-002 Contract changes for KNOTS
- **Owns:** `packages/contracts/`, `packages/contracts-ts/`
- **Tasks**
  - [ ] **Ticket types and workflows:** `security_report` (`new`, `triage`, `converted`, `closed`), `threat_advisory` (`open`, `assessing`, `applicable`, `not_applicable`, `closed`), `finding` (`open`, `remediation`, `risk_accepted`, `verified`, `closed`), `security_exception` (`requested`, `assessing`, `approved`, `rejected`, `active`, `expired`, `revoked`). The prefixes are in section 2
  - [ ] **Ticket fields:** `updatedAt`, `closedAt`, `source` (connector ID or `portal`), `serviceIds` (affected services), `dueAt` (findings, exceptions, vulnerabilities)
  - [ ] **`TicketQuery`** gains:
    - `sort` (`priority`, `createdAt`, `updatedAt`, `dueAt`, `state`, `id`) and `order`
    - multi-value `type`, `state`, `priority`, `classification` and `team`
    - `assignee`, `requester`, `q` (ID and title), `createdFrom`/`createdTo`
    - `status` (`open` | `closed` | `all`, default `open`)
    - `involved=me`: requester, assignee, creator, approver, watcher or mentioned
  - [ ] **Queues:** the same sort and filters on `listQueueTickets`. New personal queues `involved`, `requested_by_me` and `watching`
  - [ ] **Watchers:** `watchTicket` and `unwatchTicket`
  - [ ] **Comment visibility:** `ActivityEntry.visibility` (`internal` | `requester`). Requesters see only `requester` entries and the state changes of their own work items
  - [ ] **`Signal`** has `id`, `sourceId`, `externalId`, `kind`, `severity`, `title`, `observedAt`, `receivedAt`, `entityRefs`, `ticketId`, `disposition` (`new`, `correlated`, `suppressed`, `false_positive`). Routes `listSignals`, `getSignal`, and `getSourceStats` (counts per source and hour or day, last received, error rate, lag)
  - [ ] **Inventory:**
    - `Service` (`id` AA-…, `name`, `criticality` `tier0`…`tier3`, `dataClassification`, `ownerId`, `businessUnit`)
    - `ServiceInstance` (`id` AT-…, `serviceId`, `environment` DEV|TEST|PROD)
    - host attributes `serviceInstanceId`
    - routes `getService`, `listServices`, `getHostContext` (host → instance → service → owner)
    - ticket route `getTicketServices`
  - [ ] **Portal:**
    - `createSecurityReport` (category from a fixed list, when, what was affected from fixed choices, a description of at most 2000 characters)
    - `createAccessRequest` (for whom, entitlement from the catalog, start, end, justification)
    - `createFirewallRequest` (source and destination from the inventory or zones, service from a fixed port and protocol list, environment, temporary until, justification)
    - `listEntitlements` and `listMyRequests`
    - The justification and the report description are the only free text
  - [ ] **Flows:**
    - `Flow` (`id`, `name`, `stage` ingest|normalise|enrich|correlate|route, `sourceId`, `description`, `enabled`, `versions`)
    - `FlowVersion` (`version`, `commitSha`, `branch`, `notebookSha256`, `testSha256`, `testReport` with passed, tests run, line coverage percent and when it ran, `author`, `environment` none|TEST|PROD, `promotedBy`, `promotedAt`, `status` draft|tested|in_test|in_prod|retired)
    - `FlowRun` (`id`, `flowId`, `version`, `startedAt`, `endedAt`, `status`, `inputCount`, `outputCount`, `rejectedCount`, `errorSummary` without record contents)
    - routes to list and get flows, sync versions from the repository, get a version's test report, deploy a version to TEST, promote a version to PROD (another platform admin), enable and disable, and list runs per environment
  - [ ] **Automations:** `AutomationRule` (`id`, `name`, `trigger` signal kind / ticket created / state changed, `conditions`, `playbookId` (a VS-022 response playbook), `enabled`, `requiresApproval`). Routes to list, get, enable and disable, and list a rule's runs
  - [ ] **Shift handover:** `ShiftHandover` (`id`, `team`, `shiftStart`, `shiftEnd`, `author`, `notesMd`, `openItems`, `acknowledgedBy`). Routes to list, create and acknowledge
  - [ ] Fixtures and MSW mocks for every new model and route; the TS client regenerated
- **Acceptance criteria**
  - [ ] `openapi.json` builds, and the generated client is up to date
  - [ ] Every new schema has a valid and an invalid fixture test
  - [ ] Portal request schemas reject extra fields and free text outside `justification` and `description`

#### KN-003 Database, policy and seed hooks
- **Owns:** `packages/db/`, `packages/policy/`, `infra/keycloak/import/`
- **Tasks**
  - [ ] **Migration 0011:** the new ticket columns; tables `signals`, `services`, `service_instances`, `ticket_watchers`, `ticket_services`, `flows`, `flow_versions`, `flow_runs`, `automation_rules` and `shift_handovers`; `activity_entries.visibility`. Indexes for the new sorts and filters. Row level security on `signals`, `ticket_watchers` and `ticket_services`, scoped like tickets
  - [ ] **Policy:**
    - role `employee`, which may create portal items and read their own items in the requester view
    - involvement lets someone read a work item, still capped by classification, with CID masking unchanged
    - `platform_admin` sees source stats and automation rules but no business data
    - flows: only `platform_admin` deploys to TEST and promotes to PROD. The promoter is never the author of that commit, and promotion needs a passing test report at 100% coverage. Analysts cannot change flows
    - four-eyes for enabling an automation that runs actions of risk `medium` or higher
  - [ ] **Realm:** fictional employees with the `employee` role, including `jmeier` (Finance, the demo victim) and `tmeyer` (new joiner). The SOC lead `pfrei` gets the new role `soc_lead`, which manages automations and shift handovers. A second platform admin `admin2` exists, so flow versions can be promoted by someone other than their author
- **Acceptance criteria**
  - [ ] Migrate and seed run on an empty database
  - [ ] Policy tests show that an `employee` cannot read anything they did not raise or are not named on
  - [ ] Policy tests show that nobody promotes their own flow version to PROD, and that a version without a passing full-coverage test cannot be promoted

### Wave K1: backend and rebrand (parallel)

#### KN-010 Rebrand to KNOTS
- **Owns:** `apps/web/index.html`, `apps/web/src/shell/` (except `Sidebar.tsx`), `apps/web/src/styles/`, `apps/web/public/`, `infra/keycloak/themes/` (new), `README.md`, `docs/demo-script.md`, `docs/runbook.md` (name only)
- **Tasks**
  - [ ] Name, logo, favicon and page titles
  - [ ] Design tokens: the teal on dark green palette, with a light theme of the same hue and contrast checked to WCAG AA
  - [ ] A Keycloak login theme with the KNOTS name and logo, bundled locally with no external fonts. Realm display name "KNOTS"
  - [ ] Docs use the product name and the glossary terms
- **Acceptance criteria**
  - [ ] No visible "VibeSOAR" remains in the UI, the login page or the docs (a test greps the built app and the docs)
  - [ ] The CSP is unchanged, and the a11y tests pass in both themes

#### KN-011 Work item lists: sort, filter, closed items, involvement (security review)
- **Owns:** `apps/api/src/vibesoar_api/tickets/`, `apps/api/src/vibesoar_api/queues/` (or wherever queues live)
- **Tasks**
  - [ ] `TicketQuery` and the queue routes: every sort and filter, with cursor pagination that stays stable under a sort (keyset on the sort key and ID)
  - [ ] Closed and resolved items are listed with `status=closed` or `all`
  - [ ] The personal queues `involved`, `requested_by_me` and `watching`, plus watch and unwatch
  - [ ] Requester view: an employee sees the fields of their own work items, `requester`-visibility comments and state changes, nothing internal
- **Acceptance criteria**
  - [ ] Each sort and filter has a test, including paging across a sort
  - [ ] Involvement never lifts the classification cap, and CID masking holds in every list
  - [ ] An employee's `involved` list shows only their own items. Reading another person's item gives 404

#### KN-012 Inventory: ServiceNow-style CMDB
- **Owns:** `packages/connectors-mock/src/vibesoar_connectors_mock/servicenow/` (new), `apps/api/src/vibesoar_api/inventory/` (new), `apps/worker/src/vibesoar_worker/inventory/` (new)
- **Tasks**
  - [ ] Mock CMDB with about 15 services, 45 instances (DEV, TEST, PROD) and 120 hosts across Zurich, Geneva and the EU subsidiary. Each service has a fictional responsible person, criticality, data classification and business unit
  - [ ] A sync job writes services, instances and hosts into the entity graph, with the edges `instance_of`, `runs_on` and `owned_by`
  - [ ] `getHostContext` and `getTicketServices`: for each affected host, its instance and environment, the service with its criticality, and the responsible person
  - [ ] Enrichment adds the service context to a work item's affected hosts
  - [ ] The vulnerability SLA depends on environment and criticality: PROD tier 0 gets 7 days, DEV 90 days
- **Acceptance criteria**
  - [ ] `LAPTOP-ZH-0412` resolves to its workplace service, and `FS-ZH01` resolves to the Finance file service (PROD) and its owner
  - [ ] When the CMDB is unavailable, only the service panel is degraded (NFR-12)

#### KN-013 Signals and sources (security review)
- **Owns:** `apps/api/src/vibesoar_api/signals/` (new), `apps/worker/src/vibesoar_worker/signals/` (new), `apps/worker/src/vibesoar_worker/detection/`, `packages/connectors-mock/src/vibesoar_connectors_mock/sources/` (new)
- **Tasks**
  - [ ] Mock sources:
    - Microsoft Sentinel, Defender XDR, Defender for Office 365 and Entra ID Protection
    - FortiAnalyzer
    - a DLP gateway
    - the "Report phishing" mailbox
    - the staff portal (`portal`)
  - [ ] The signal store: every incoming item becomes a `Signal`, validated at the boundary. Detection correlates signals into work items and records the disposition. Duplicates and suppressions are counted, never dropped silently
  - [ ] A simulator with a realistic daily rhythm (quiet at night, peaks on weekday mornings) and a 30-day history for the dashboard
  - [ ] `getSourceStats` and Prometheus metrics per source: received, correlated, suppressed, errors, lag
- **Acceptance criteria**
  - [ ] A malformed signal is rejected and counted, and never reaches a work item
  - [ ] The stats match the stored signals (test)
  - [ ] A source outage shows as an error rate and a lag, and other sources are unaffected

#### KN-014 Notebook flows and automations (security review)
- **Depends on:** KN-012 and KN-013 merged (starts within K1 once both are in)
- **Owns:** `apps/worker/src/vibesoar_worker/flows/` (new), the `flows:test` job in `.gitlab-ci.yml`, `apps/worker/src/vibesoar_worker/signals/normalisers/`, `apps/api/src/vibesoar_api/flows/` (new), `apps/api/src/vibesoar_api/automations/` (new), `packages/knots-sdk/` (new member, the notebook SDK), `flows/` (new: one folder per flow with `flow.ipynb` and `test_flow.py`)
- **Tasks**
  - [ ] **Git (mocked):** a `FlowRepository` interface with a local implementation: a git repository under `flows/`, read with plain `git` commands (commits, author, changed files), and a sync that registers new commits as versions. A GitLab implementation can replace it later
  - [ ] **Environments:** a version is deployed to TEST, where it runs on the TEST pipeline with synthetic batches, and then promoted to PROD by another platform admin. PROD runs only the promoted version
  - [ ] **Execution:** the worker runs the version deployed in each environment for each enabled flow at its stage, with `nbclient` in a separate kernel process. The input batch goes in, records come out through the SDK and are validated with the contract models before they reach the store. Timeout, memory limit, no network, and none of the worker's secrets in its environment
  - [ ] **SDK:** `knots.batch()` for the input; `knots.emit_signal()`, `knots.emit_context_section()` and `knots.emit_entity()` for the output; read-only lookups in the inventory and entity graph. No actions, no ticket writes, no connector calls
  - [ ] **Tests are required:** each flow has `flows/<name>/test_flow.py` (pytest, synthetic fixtures) that runs the notebook end to end. Submitting a version runs the test in the same sandbox and measures line coverage over every code cell. Only a version with passing tests and 100% coverage can be promoted. The report is stored with the commit and the SHA-256 of both the notebook and the test. `make check` runs every flow's test, and a CI job (`flows:test` in `.gitlab-ci.yml`) runs them with the coverage gate on every merge to `main`
  - [ ] **Versions:** a changed notebook or test file is a new commit and does not run in PROD until it is promoted again
  - [ ] **Segregation of duties:** flow runs show counts, timings and errors without record contents. Analysts cannot change flows. Admins never see business data
  - [ ] **Flows to ship:** ingest and normalise each mock source from KN-013 (replacing the Python normalisers), and the CMDB enrichment from KN-012
  - [ ] **Automations:** trigger, conditions and a VS-022 response playbook. They can be switched on and off (audited), and four-eyes applies to enabling one with actions of risk medium or higher
- **Acceptance criteria**
  - [ ] A notebook cannot reach the network, read a secret or call a connector (tests try each and fail)
  - [ ] A version with a failing test, or below 100% coverage, cannot be promoted
  - [ ] A changed notebook or test file does not run in PROD until it is promoted again
  - [ ] The author of a commit cannot promote it to PROD
  - [ ] A record a flow emits that breaks the schema is rejected and counted, and never stored
  - [ ] Every source's signals arrive through its flow, and the sources dashboard numbers stay the same

#### KN-015 Staff portal API (security review)
- **Owns:** `apps/api/src/vibesoar_api/portal/` (new)
- **Tasks**
  - [ ] `createSecurityReport` creates `SEC-RPT-…` work items routed to SOC L1. If the report mentions a mail, it creates a signal for the "Report phishing" source
  - [ ] `createAccessRequest`: the entitlement comes from the catalog (inventory roles and AD groups). The SoD conflict check names conflicting entitlements, for example payment creation plus payment release. Approvals go to the line manager and then the service owner
  - [ ] `createFirewallRequest`: objects from inventory and zones, services from the port catalog, an environment, and temporary rules with an expiry. It routes to Network Security
  - [ ] `listMyRequests`, and the requester view of each item
  - [ ] Rate limits per user and CSRF as for every mutation; the justification text is sanitized as markdown
- **Acceptance criteria**
  - [ ] Every field except the justification and description is chosen from a catalog. Free text elsewhere answers 422
  - [ ] An employee cannot set priority, team, classification or assignee
  - [ ] An SoD conflict is shown to the requester and flagged to the approver

#### KN-016 New work item types and the shift handover
- **Owns:** `apps/api/src/vibesoar_api/reports/`, `advisories/`, `findings/`, `exceptions/`, `shifts/` (all new)
- **Tasks**
  - [ ] **Security report triage:** convert to an incident (linked, signals carried over) or close with a reason. The requester sees the outcome in plain language
  - [ ] **Advisory:** applicability check against the inventory. It creates hunts and vulnerabilities as children
  - [ ] **Finding:** a source (internal audit, external audit, penetration test, FINMA), remediation owner, due date and evidence
  - [ ] **Exception:** risk owner, compensating controls, an expiry no later than 12 months, and a reminder 30 days before expiry. It expires automatically
  - [ ] **Shift handover:** write it at the end of the shift with open cases picked automatically. The next shift acknowledges it, which is audited
- **Acceptance criteria**
  - [ ] The workflows follow the contract, and every change yields one activity entry and one audit record
  - [ ] An expired exception reopens the linked vulnerability

### Wave K2: UI (parallel, after K1)

#### KN-020 Work item list UI
- **Owns:** `apps/web/src/queues/`
- **Tasks**
  - [ ] A table with sortable columns: ID, title, type, state, priority, team, assignee, updated and due
  - [ ] A filter bar with type, state, priority, team, assignee, classification, a text search, and Open / Closed / All
  - [ ] Filters and sort live in the URL, so views can be shared and bookmarked
  - [ ] Optional columns and a density setting; keyboard navigation and screen reader announcements
- **Acceptance criteria**
  - [ ] Closed items appear under Closed and All
  - [ ] Sort and filter survive a reload
  - [ ] The a11y tests pass

#### KN-021 Menu and home for every role
- **Owns:** `apps/web/src/shell/Sidebar.tsx`, `apps/web/src/home/` (new), `apps/web/src/create/` (new)
- **Tasks**
  - [ ] Menu sections:
    - **My work**: assigned to me, my teams, approvals
    - **Involved**: requested by me, watching, involved
    - **Create**: the work items this role may open by hand, for example incident or hunt for analysts, request or finding for approvers
    - **Teams**
    - **Compliance**
    - **Automations**
    - **Admin**
    - **Portal**: report an issue, request access, request a firewall rule
  - [ ] Each role sees what it can use and nothing it cannot
  - [ ] A home page per role: counts, due today, SLA at risk, latest shift handover (SOC)
  - [ ] Manual creation forms for the allowed types, from the contract schemas
- **Acceptance criteria**
  - [ ] Every demo user, including `employee` and `platform_admin`, sees a non-empty, useful menu
  - [ ] A test checks the menu per role against the policy

#### KN-022 Hosts and services on a work item
- **Owns:** `apps/web/src/inventory/` (new), the ticket slot `apps/web/src/inventory/ticketSlots.tsx`
- **Tasks**
  - [ ] An "Affected hosts" panel on the work item: host, service instance (environment badge), service (AA, criticality) and responsible person. The person links to the entity drawer
  - [ ] An entity drawer view for services and instances
- **Acceptance criteria**
  - [ ] SEC-INC-48213 shows `LAPTOP-ZH-0412` with its service and owner, and rule #88 shows `FS-ZH01`
  - [ ] A degraded CMDB shows a degraded panel only

#### KN-023 Admin: sources and automations
- **Owns:** `apps/web/src/admin/` (new)
- **Tasks**
  - [ ] **Sources dashboard:**
    - incoming signals per source (stacked bars by hour for 24 hours or by day for 30 days)
    - per-source cards with received, correlated, suppressed, errors and lag
    - health and the last item received
    - charts built with the existing tokens, no chart CDN
  - [ ] **Automations:**
    - the list of rules with their trigger and response playbook, enable and disable with four-eyes where required, and recent runs with their outcome
- **Acceptance criteria**
  - [ ] `platform_admin` and `soc_lead` see the dashboard
  - [ ] The dashboard shows no business data, only counts and health

#### KN-024 Staff portal UI
- **Owns:** `apps/web/src/portal/` (new)
- **Tasks**
  - [ ] Forms for "Report a security issue", "Request access" and "Request a firewall rule". They are formal and step by step, with catalogs and pickers. The justification is the only free text
  - [ ] "My requests" with plain-language state, the requester-visible replies, and the option to add a reply
  - [ ] The SoD warning on access requests
- **Acceptance criteria**
  - [ ] `jmeier` can report a phishing mail and see its triage outcome
  - [ ] No internal note is ever shown to a requester (test against the MSW mocks and end-to-end)

#### KN-025 Flows UI (admin)
- **Owns:** `apps/web/src/flows/` (new)
- **Tasks**
  - [ ] Flows grouped by stage and source, with status, enabled, the current version and run metrics (input, output, rejected, duration)
  - [ ] A version view: the notebook rendered read-only (sanitized, outputs only as text or images), the test file, and the test report with coverage
  - [ ] A diff between versions (commits), with TEST and PROD shown side by side, and buttons to deploy to TEST and to promote to PROD. Promote is disabled for the commit's author and without a passing full-coverage report
  - [ ] Enable and disable a flow (audited)
- **Acceptance criteria**
  - [ ] Notebook HTML never runs a script (XSS tests as in VS-034)
  - [ ] The author cannot promote their own version
  - [ ] Only `platform_admin` (and `soc_lead`, read only) see flows

#### KN-026 New types UI and shift handover
- **Owns:** `apps/web/src/reports/`, `advisories/`, `findings/`, `exceptions/`, `shifts/` (all new)
- **Tasks**
  - [ ] **Security report:** a triage view, with "convert to incident" and "close with reason"
  - [ ] **Advisory:** the applicability result, and creating children
  - [ ] **Finding and exception:** pages with due date and expiry clocks
  - [ ] **Shift handover:** write it, list the past ones, acknowledge it
- **Acceptance criteria**
  - [ ] Each view follows the contract workflow and the glossary terms

### Wave K3: data, authoring, tests, review

#### KN-030 Demo data v2: a bank in motion
- **Owns:** the demo seed in `packages/db/` (`seed_demo/`), the realm users from KN-003 (data only)
- **Scope:** about 110 work items over the last 90 days, open and closed, in every queue and every state. All fictional (Example Privatbank AG, Zurich, with an EU subsidiary).
- **Scenarios**, with stages chosen so that each queue and the reporting view show variety:

  **Cases**

  | Case | Stage |
  |---|---|
  | SEC-INC-48213 malware | Contained, FINMA assessment pending (unchanged) |
  | E-banking credential phishing against clients, lookalike domain `examp1e-privatbank.example` | In progress. Takedown requested, FINMA assessment due |
  | DDoS on the e-banking portal | Recovery. DORA major ICT incident: initial report submitted, intermediate report due |
  | CEO fraud: a spoofed CFO mail asks Treasury for an urgent EUR 480,000 payment | Eradication. Payment stopped, "not reportable" decision recorded |
  | Client advisor's laptop lost on the train, encrypted, remote wipe confirmed | Resolved. CID assessment: not reportable |
  | A departing relationship manager exports a client list (DLP and UEBA) | In progress. CID, legal hold, insider risk team |
  | API token of the payments integration found on a public code site | Contained, token rotated |
  | A managed print provider reports a breach | In progress. DORA third-party notification |
  | Domain admin logon on a PROD server outside any JIT session | New, high |
  | Beacon on a TEST server of the Payments Hub service | Eradication |
  | Password spray against the VPN | New (unchanged) |
  | About 25 closed historic cases | Over the past 90 days |

  **Requests**
  - An access request with an SoD conflict: payment entry plus release.
  - A temporary firewall rule for vendor maintenance, which expires.
  - An emergency firewall change.
  - Joiner, mover and leaver work items. One leaver still has active PAM accounts.
  - A quarterly access review campaign, and a rule recertification campaign.
  - Service requests.

  **Tasks**
  - A critical vulnerability on an internet-facing PROD service: KEV-listed, 7-day SLA.
  - The same CVE on DEV with a 90-day SLA.
  - Findings from internal audit ("PAM sessions not reviewed within 30 days"), the regulator ("asset inventory incomplete") and a penetration test.
  - Exceptions: a legacy Windows server on Payments Hub TEST until 2027-03, and one expiring in 20 days.

  **Advisories and reports**
  - A BACS-style advisory about a VPN appliance vulnerability, leading to a hunt and a vulnerability.
  - A sector advisory on a phishing kit aimed at Swiss banks.
  - Security reports from employees: a phishing mail (converted to SEC-INC), a lost badge (closed), and a suspicious phone call (triage).

  **Operations**
  - Shift handovers for the last 5 days.
  - The 30-day signal history (KN-013).
  - The inventory (KN-012).
  - Flows for every mock source and the CMDB enrichment, promoted to PROD with their tests, and one newer version in TEST waiting for promotion.
  - Automations: phishing triage on, auto-isolation for critical EDR alerts off pending four-eyes.
- **Acceptance criteria**
  - [ ] Every queue has open and closed items
  - [ ] The reporting view shows several cases at different deadlines
  - [ ] Every demo user has items in "Involved"
  - [ ] The seed is idempotent, and the IBAN/AHV/real-name scanner from VS-041 passes

#### KN-031 JupyterLab authoring environment
- **Owns:** `infra/notebooks/` (new), Makefile target `notebooks`
- **Tasks**
  - [ ] A local-only container with JupyterLab, the KNOTS SDK and synthetic sample batches for every source. It is bound to 127.0.0.1 with token auth
  - [ ] It works offline, with wheels in the wheelhouse
  - [ ] It has a template flow (notebook plus test) and documentation: write, run the test with coverage (`make flow-test NAME=<flow>`), commit it, deploy it to TEST, and have another admin promote it to PROD
- **Acceptance criteria**
  - [ ] `make notebooks` opens JupyterLab with an example flow, and `make flow-test` reports its coverage
  - [ ] The container is not part of the `full` profile

#### KN-032 End-to-end tests and demo script v2
- **Owns:** `e2e/`, `docs/demo-script.md`
- **Tasks**
  - [ ] Keep the 22 existing tests. Add:
    - the portal: phishing report, then triage, then an incident
    - an access request with an SoD warning, approved by the line manager and then the service owner
    - lists: sort, filter, closed
    - a flow commit deployed to TEST, promoted to PROD by another admin, with its runs on the sources dashboard
    - the admin sources dashboard
    - a menu check per role
  - [ ] Demo script v2: the ten-minute story plus three five-minute add-ons (staff portal, flows and sources, inventory)
- **Acceptance criteria**
  - [ ] The full suite is green on a fresh seed

#### KN-033 Security review of the new surfaces
- **Owns:** `docs/threat-model.md`, `apps/api/tests/security/`
- **Tasks**
  - [ ] Threat model entries for the portal (the whole organisation as users), notebook execution (code from authors), signal intake (untrusted input at volume) and involvement-based reads
  - [ ] Security tests for each
- **Acceptance criteria**
  - [ ] No open high finding
  - [ ] Each medium finding is fixed or accepted with a reason

## 5. Later (not tonight)

- **KN-090** Internal rename (`vibesoar_*` to `knots_*`, environment variables, database and realm), with a migration guide.
- A database-backed session store (it would no longer sign everybody out on an API restart).
- A vault-backed secrets provider.
- Persisted ticket grants.
- The detection engineering catalog: detection rules as code with MITRE ATT&CK coverage, and tuning requests as work items.
- Major incident mode: war room, stakeholder updates, a communication log.
- Evidence locker: forensic artefacts with SHA-256 and a chain-of-custody log.
- Tabletop and purple team exercises as work items (DORA resilience testing).
