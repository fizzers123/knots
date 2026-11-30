# KNOTS gaps backlog: close the open gaps of the LIVE final run, then deploy to the homelab

Fourth backlog, after `VIBESOAR_BACKLOG.md`, `KNOTS_BACKLOG.md`, `LIVE_BACKLOG.md` and `SIMPLE_BACKLOG.md` (all merged). `CLAUDE.md`, the NFRs and the earlier decisions still apply; where this file disagrees with them, this file wins. The gaps are listed in `LIVE_SUMMARY.md`, section "Final run". Run state lives in `GAPS_PROGRESS.md`.

## 0. How the run works

Same as the LIVE run (`scripts/orchestration/README.md`, `AGENT_BRIEF.md`):
- one worktree and one agent per issue (`.worktrees/<branch>`), at most 4 agents at a time on this PC;
- merged one at a time with `scripts/orchestration/mergeseq.sh`, nothing heavy in parallel with a merge;
- at most 3 attempts per issue;
- push and pull only to `origin` (the GitLab server (`KNOTS_SITE_GIT_HOST` in the site file), allowed by the user on 2026-11-01) and to the bare repository on knots-test (step 3), never a force push; never weaken a test, an acceptance criterion or a security rule, no real names, customers or credentials;
- agents never touch a stack they did not start: e2e and stack proofs use an isolated compose project on other ports, torn down afterwards.

**Isolated stacks, one slot per issue** (`e2e/stack/README.md`, "The isolated stack"). GP-00N uses compose project `knots-gp-00N`, image tag `E2E_IMAGE_TAG=gp-00N`, its own env file `var/isolated-gp-00N.env` (database URL on its PostgreSQL port), and ports shifted by N × 100:

| Variable | Default (orchestrator only) | GP-00N |
|---|---|---|
| `E2E_PORT_POSTGRES` | 55433 | 55433 + N×100 |
| `E2E_PORT_KEYCLOAK` | 18080 | 18080 + N×100 |
| `E2E_PORT_API` | 18000 | 18000 + N×100 |
| `E2E_PORT_WORKER` | 18001 | 18001 + N×100 |
| `E2E_PORT_MOCK_WORLD` | 18010 | 18010 + N×100 |
| `E2E_PORT_WEB` | 14173 | 14173 + N×100 |

`DEMO_API_URL`, `DEMO_MOCK_WORLD_URL`, `E2E_WEB_URL`, `E2E_API_URL` and `E2E_KEYCLOAK_URL` follow the slot's ports. Tear the stack down with `down -v` and remove the slot's images when the issue is done. The scratch databases of `make check` live on the test server `127.0.0.1:5432` (`.env`), as in the earlier runs.

Contracts (`packages/contracts*`), migrations and policy are frozen unless an issue owns them. A needed contract change goes into the agent's report under "Contract change needed"; the orchestrator applies it as a `[CONTRACT]` commit before the merge.

## 1. Decisions (defaults, the user can change them)

| # | Decision | Default |
|---|---|---|
| G1 | Where rule #88 gets its activity entry | The **network enrichment** writes one system note per newly found effective rule on a device path, with `entityRef` = the rule (`firewall_rule:fw-zh-01-88`) and the request ticket in the text ("SMB to `FS-ZH01` allowed by rule #88, created by FW-REQ-31402"). Product behaviour, not demo data: any incident whose device crossed a rule with provenance gets it. Not again on refresh (idempotent per ticket and rule). Comments keep having no `entityRef` (no contract change) |
| G2 | Sign out without the Keycloak question | **Server-side logout**: on `POST /auth/logout` the API ends the Keycloak session with its stored refresh token (back channel, `client_id` + `refresh_token`), then the browser goes straight to the app's signed-out page. No `id_token_hint` through the browser: tokens stay out of URLs, browser history and proxy logs. If Keycloak is unreachable the KNOTS session still ends and the page says the single sign-on session may still be open (fail safe, NFR-12) |
| G3 | Who reads canary test items | Read only, never in a queue: the **SOC lead** and **platform admin** roles (the people who run and watch canaries) and **auditors**. Nobody can mutate them through the UI. Unchanged: they count nowhere (`vibesoar_policy.testing`) |
| G4 | Advisory vulnerabilities | A `vulnerability` created from an advisory gets its due date and its prioritisation decision like a scanner finding: from the hosts the advisory affects (inventory) and the Simple Vulnerability Prioritisation flow. With no affected host known, the due date comes from the SLA policy of the advisory's severity, and the decision says "no affected host known" instead of staying empty |

## 2. Issues

Every issue: the acceptance criteria below plus the global definition of done (`CLAUDE.md`). "Owns" includes the module's tests.

### GP-001 Rule #88 provenance in the live world (first, it breaks step 3 of demo A)
- **Owns:** `apps/worker/src/vibesoar_worker/enrichment/`, `apps/api/src/vibesoar_api/activity/notes.py` (only if a new event type needs its note text), `packages/demo-stories/` (the live reset's expectations for SEC-INC-48213), `e2e/tests/01-demo.spec.ts` (only to remove a workaround, never to relax an assertion)
- **Context:** the read of FW-REQ-31402 from an incident is granted when an activity entry of a readable ticket references the rule (`apps/api/src/vibesoar_api/tickets/service.py` around line 239). The old seed wrote that entry (`packages/db/src/vibesoar_db/seed/demo/tickets.py`); the live operators post comments through the UI, and `CommentCreate` has no `entityRef`.
- **Tasks**
  - [ ] The network section's enrichment writes one outbox event per newly found effective rule with provenance (decision G1), payload `entityRef` = the rule id; the activity consumer already copies `entityRef`
  - [ ] Idempotent: a refresh or the sweep never writes a second note for the same ticket and rule
  - [ ] One activity entry and one audit record per note; ids and counts only in logs
  - [ ] The live reset check expects the note on SEC-INC-48213
- **Acceptance criteria**
  - [ ] After a live reset on an isolated stack, SOC L2 (`rkeller`) on SEC-INC-48213 sees the provenance of rule #88 with its approvals, the request link opens FW-REQ-31402, and FS-ZH01 is in the affected hosts
  - [ ] The 4 rule-#88 tests of the e2e suite pass on that stack
  - [ ] A unit test proves one note per ticket and rule across repeated enrichments

### GP-002 "Back to the list" link
- **Owns:** `apps/web/src/queues/`, `apps/web/src/tickets/` (only the Previous / Next / back navigation)
- **Context:** `apps/web/src/queues/WorkItemTable.tsx` runs `rememberList` again with the ticket page's location, so "back to the list" points at the ticket.
- **Acceptance criteria**
  - [ ] From a queue, a filtered list (tag filter, "Show test items") and the search results, opening an item and clicking "back to the list" returns to that exact list with its filters (URL equal)
  - [ ] Previous / Next (`[` `]`) still walk the remembered list
  - [ ] A Vitest test reproduces the bug before the fix

### GP-003 Sign out without "Do you want to log out?"
- **Owns:** `apps/api/src/vibesoar_api/auth/`, `apps/web/src/shell/` (the sign-out action and the signed-out page), `infra/keycloak/` (only client settings needed for the back-channel logout), `docs/homelab.md` section 5, `e2e/tests/` sign-out spec
- **Tasks:** decision G2. Rate limit and CSRF as on every mutating auth endpoint; one audit record (`auth.logout`, with whether the IdP session was ended)
- **Acceptance criteria**
  - [ ] Sign out lands on the KNOTS signed-out page with no Keycloak page in between, and the next sign-in asks for the password again (the SSO session is gone)
  - [ ] No token appears in any URL (test on the redirect chain)
  - [ ] With Keycloak stopped, sign out still ends the KNOTS session and says so
  - [ ] Works behind Caddy (homelab profile) and on the developer stack

### GP-004 Advisory vulnerabilities get a due date and a decision
- **Owns:** `apps/worker/src/vibesoar_worker/vulnerability/`, `apps/worker/src/vibesoar_worker/vulnerability_priority/`, `flows/simple-vuln-priority/` (with its scenarios), `packages/demo-stories/src/vibesoar_demo_stories/stories/sec-vul-48260.yaml` and `sec-vul-48261.yaml`
- **Tasks:** analyse why SEC-VUL-48260/61 skip the due date (the inventory link sets `dueAt` only through linked hosts) and the decision; fix per decision G4; a scenario test for "advisory, hosts known" and "advisory, no host known"
- **Acceptance criteria**
  - [ ] After a live reset SEC-VUL-48260 and SEC-VUL-48261 show a due date and a prioritisation decision naming its source flow
  - [ ] The scanner path is unchanged (its scenario tests still pass unmodified)

### GP-005 FINMA "mark submitted" shows under Submissions (analyse first)
- **Owns:** `apps/api/src/vibesoar_api/compliance/`, `apps/web/src/compliance/`, `packages/compliance/`
- **Tasks:** first reproduce on an isolated stack and write the cause into the report (API not storing, response not carrying it, cache not invalidated, or the web filtering it out); then fix
- **Acceptance criteria**
  - [ ] After "mark submitted" on FINMA-DEMO-0001, the submission appears under Submissions without a reload, with time and actor, and survives a reload
  - [ ] One audit record and one activity entry per submission (unchanged or added)
  - [ ] A test at the layer where the bug was

### GP-006 Canary test items readable for the people who watch them
- **Owns:** `packages/policy/` (read rules for `testing` items of `knots-canary`), `apps/api/src/vibesoar_api/queues/` and `apps/api/src/vibesoar_api/tickets/` (only where the read decision is applied), `docs/customer-demos.md` (demo B step 6, only if the steps change)
- **Tasks:** decision G3; the security tests for "a real incident cannot become readable or hidden by this rule" (LR-1 still holds)
- **Acceptance criteria**
  - [ ] `pfrei` as SOC lead: any list → "Show test items" shows the canary items, striped and tagged *testing*; opening one works read only
  - [ ] An analyst L1/L2 still sees no canary item, with or without "Show test items"; the item is in no queue, SLA, report or notification
  - [ ] Policy unit tests for every role

### GP-007 UEBA reports Entra ID degraded after the reset
- **Owns:** `apps/worker/src/vibesoar_worker/ueba/`, `apps/mockworld/` (only if the mock answers wrongly), `flows/simple-ueba/`
- **Tasks:** analyse on an isolated stack after a reset (which call degrades: sign-ins, risk detections, paging, timing at reset); fix the cause, not the status
- **Acceptance criteria**
  - [ ] After a live reset the UEBA source status shows Entra ID `ok`, and the users are scored from it
  - [ ] A real Entra outage still shows `degraded` (test)

### GP-008 Homelab on public names behind a TLS-terminating proxy (added 2026-11-01, user approved)
- **Why:** the user publishes both VMs through their reverse proxy (LAN address `<KNOTS_SITE_PROXY>`): `<KNOTS_SITE_TEST_HOSTNAME>` and `<KNOTS_SITE_TEST_AUTH_HOSTNAME>` for knots-test, the same for `knots-prod`. The kit was built for a home network only (`docs/homelab.md`: "Never put this stack on the internet"). Two things become real risks on public names: (1) the realm's one-time code seeds are published in the repository, so the generated password is the only secret of a demo login; (2) Caddy does not trust the proxy for forwarding headers, so the API and Keycloak see the proxy's address for every visitor: the per-address rate limits on sign-in are shared by everyone (anyone can lock the demo out), and the audit trail records the proxy as the source of every action.
- **Owns:** `infra/homelab/`, `scripts/homelab/`, the `homelab-*` targets of the `Makefile`, `e2e/operators/session.ts` (only where the operators read the one-time code seeds), `docs/homelab.md` (every section but 5, which GP-003 owns), `docs/threat-model.md` (the homelab residual risks)
- **Tasks**
  - [ ] **Fresh seeds per installation:** `homelab-init` generates one TOTP seed per demo user (like the passwords: once, mode 0600, git-ignored, kept on re-init), `homelab-up` applies them in Keycloak (replacing the published seeds of the realm export), and the operators of `homelab-reset` and `homelab-smoke` read them from that file. The developer realm and its published seeds stay as they are
  - [ ] **An upstream proxy:** a new setting (for example `KNOTS_UPSTREAM_PROXY`, empty by default) with the proxy's address. When set: Caddy trusts it for `X-Forwarded-For` (`trusted_proxies`), and the API (`VIBESOAR_TRUSTED_PROXIES`) and Keycloak (`KC_PROXY_TRUSTED_ADDRESSES`) resolve the real client address through both hops. Unset: exactly today's behaviour. A forged `X-Forwarded-For` from any other address is never believed
  - [ ] **Public names work:** `KNOTS_HOSTNAME` and `KNOTS_AUTH_HOSTNAME` outside `home.arpa` (for example `<KNOTS_SITE_TEST_HOSTNAME>`): init, up, status, reset, smoke and backup run; the demo password-only switch stays refused for them (unchanged); the host-side reset reaches the names through `127.0.0.1` (`docs/homelab.md` section 2)
  - [ ] **Docs:** a section "Behind your own reverse proxy" in `docs/homelab.md`: the proxy terminates TLS, forwards both names to `https://<host>:443` with the `Host` header and SNI, the upstream proxy setting, an access list or geo restriction, codes on; and what stays demo-only. The threat model names the remaining risks of a public demo
- **Acceptance criteria**
  - [ ] On a fresh homelab project, no TOTP seed of `infra/keycloak/` works for sign-in, and the generated ones do (test)
  - [ ] With a proxy in front (a proxy container at a fixed address standing in for the reverse proxy, on an isolated homelab project with its own ports and project name), the API's audit record of a sign-in carries the client's address, not the proxy's; a request with a forged `X-Forwarded-For` straight to Caddy does not change the recorded address (test)
  - [ ] `make homelab-test` covers the new settings; `make homelab-smoke` passes through the stand-in proxy
  - [ ] Unset `KNOTS_UPSTREAM_PROXY`: the existing homelab tests pass unchanged

### GP-009 SOC reads every firewall ticket, read only (added 2026-11-01, user decision)
- **Why:** today analysts read a firewall request only through the provenance trail: an `internal` request ticket behind a rule that a ticket in their own `work` scope references (`packages/policy/README.md`, "Scopes" and "Provenance trail"). The user: "we don't try to do security by obscurity". SOC investigates "why is this allowed?" every day, so it reads the firewall change records like a bank SOC reads the change management. Decided by the user: **firewall tickets only**; identity requests (`ACC-*`: joiner, mover, leaver, access request, access review) keep the need-to-know trail because they hold personal and HR data.
- **Owns:** `packages/policy/` (the read scope of firewall ticket types for SOC roles), `apps/api/src/vibesoar_api/tickets/` and `apps/api/src/vibesoar_api/queues/` (only where the read decision and the list scope are applied), `apps/api/src/vibesoar_api/firewall/` (rule and provenance reads, if they gate on the same rule), `docs/threat-model.md` (one row), `e2e/tests/` (one new spec file)
- **Tasks**
  - [ ] `analyst_l1`, `analyst_l2`, `incident_responder` and `soc_lead` read every `firewall_request`, `firewall_change` and `rule_recertification` ticket, their rules and provenance (approvals, request link), with the scope `global` for `ticket.read` and `ticket.watch` on these types only
  - [ ] Read only: commenting, transitions, assignment, approvals and actions stay as they are (involved people and Network Security; four-eyes unchanged)
  - [ ] Unchanged: the classification cap (a `confidential` firewall ticket needs the clearance; `cid` masked as everywhere), canary items (GP-006), the audit of sensitive reads, `platform_admin` without business data, `auditor` as before; every other ticket type keeps its scope (identity requests keep the provenance trail)
  - [ ] Lists: firewall tickets show up in the SOC's searches and "all" views (not in their work queues, which stay their teams')
  - [ ] Docs: `packages/policy/README.md` (scopes and the decision, superseding "the narrower of the two options" for firewall types), API READMEs, one threat-model row
- **Acceptance criteria**
  - [ ] Policy unit tests for every role × every ticket type touched: SOC roles read firewall tickets, never write them; identity requests unchanged
  - [ ] API tests: `avogel` (L1) and `rkeller` (L2) list and open FW-REQ-31402 and an unrelated FW-CHG without any incident trail, see the provenance with approvals, and get 403 on comment, transition and approve; an `ACC-*` ticket outside their trail stays 404
  - [ ] An e2e spec on the isolated stack: SOC L2 searches "FW-REQ", opens an unrelated request read only
  - [ ] The existing e2e and policy tests keep passing; none is weakened (a test that asserted the old narrower rule for firewall types is changed to the new rule and says so in the commit)

### GP-010 Demo snapshot: a known good state in minutes (added 2026-11-01, user)
- **Why:** a live reset takes 15 to 20 minutes. Before each customer demo the user needs the same good state quickly, with the same passwords and one-time code seeds (they already persist, proven on knots-test).
- **Owns:** `scripts/homelab/`, the `homelab-*` targets of the `Makefile`, `docs/homelab.md` (a new section "Before a demo"; section 5 belongs to GP-003 and is merged), `docs/customer-demos.md` (a short pointer)
- **Tasks**
  - [ ] `make homelab-snapshot` (after a good reset: `homelab-backup` into a fixed, named place, for example `var/homelab/snapshots/demo-ready`, replacing the previous one only after the new one verified) and `make homelab-demo-ready` (restore that snapshot, start, `homelab-status`, `homelab-smoke`, print "ready" with the time it took). Built on the existing backup and restore, not a second implementation
  - [ ] The mock world is in memory: after a restore, plant it again (`ONLY=live` or what the restore needs) so every incident has its context; say what is replanted and how long it takes
  - [ ] The secrets files are never replaced by a restore of the same installation; a restore onto another installation keeps the target's secrets unless asked (document which)
  - [ ] "Before a demo" checklist in `docs/homelab.md`: the day before (reset, check, snapshot), 15 minutes before (`homelab-demo-ready`, the reverse proxy's access list, sign in each demo window once), after (nothing to clean: the next `demo-ready` restores)
- **Acceptance criteria**
  - [ ] On a homelab project on this PC (its own project name and ports, like GP-008's): reset, snapshot, change things (resolve SEC-INC-48213), `homelab-demo-ready`: SEC-INC-48213 is back at its stage, the context sections are filled, `vs-audit verify` OK, smoke passes; the wall time is printed
  - [ ] `make homelab-test` covers the new targets
  - [ ] The orchestrator repeats the proof on knots-test

### GP-011 Admin → Topology: the live star, with scale and proof (added 2026-11-01, user)
- **Why:** the user struggles to show the scale of the product and that it is real. The original pitch (a mock-up kept outside the repository, its "Topology" view) shows the idea: today a mesh of point-to-point integrations, with KNOTS one core and one connector per product (a star). This page is the live version of that star, from the running system.
- **Owns:** `apps/web/src/admin/` (a new page and route under Admin), `apps/api/src/vibesoar_api/topology/` (new module), `packages/contracts/` and `packages/contracts-ts/` **for the new route and models only** (no other contract change; regenerate with the existing tooling), `apps/api/tests/test_contract_routes.py` (the route ids), `docs/customer-demos.md` (one step where the page fits)
- **Content**
  - [ ] A star graph (SVG, no new dependency, theme tokens): KNOTS in the centre, one node per configured connector or source (Defender XDR, Sentinel, FortiGate, FortiAnalyzer, FortiNAC, AD, Entra ID, Tenable, ANY.RUN, CMDB, CyberArk, mail, ...), grouped by capability, each edge showing direction (reads, acts, both) and live state (ok, degraded, unavailable, circuit open)
  - [ ] Per node, on click: what KNOTS reads and does through it (the connector's action catalog), calls in the last 24 h, last contact, signals ingested, actions run, errors, which flows use it and their PROD version, canary health
  - [ ] Totals that show the scale: entities in the graph by kind, edges, signals ingested (24 h, 7 d), work items by type, flow runs, automation runs, audit records with the chain head, "Verify the audit chain" (the existing `GET /audit/verify`, auditor and admin), and the pitch's comparison: products × (products − 1) / 2 point-to-point integrations versus connectors
  - [ ] "It is real": a live strip of the last connector calls and flow runs (ids, kinds, times, durations, outcome; never record values or names), refreshing every few seconds
- **Rules:** read only; visible to `platform_admin`, `soc_lead` and `auditor`; counts and ids only, no business data (NFR-04, NFR-07); every number comes from the database or the connector runner's metrics, nothing hard-coded; the demo's mock world shows as what it is ("simulated", from the connector configuration), never disguised as a real product
- **Acceptance criteria**
  - [ ] API tests for the new route (every role; counts only; no record values), Vitest for the page (graph, node panel, totals, refresh), strings in the catalog
  - [ ] On an isolated stack after a live reset: the page shows every connector with its live state, the counts match the database, stopping the mock world turns the nodes degraded within a minute, and the live strip moves while the worker runs
  - [ ] Screenshots of the page (light and dark) in the report

### GP-012 Design: configuration as versioned content, RBAC first (added 2026-11-01, user; design only)
- **Why:** the user wants the RBAC rules configurable by the admin, and the main configuration of the app versioned. Today the policy is code (`packages/policy`, pure functions with tests), and flows already have a full content life cycle (git-backed versions, scenario tests, shadow runs, four-eyes promotion, canaries, rollback; ADR 0015).
- **Owns:** `docs/adr/` (one new ADR, status "proposed"), a new `CONFIG_BACKLOG.md` in the repository root. **No code.**
- **Content of the ADR and backlog**
  - [ ] Inventory: what is configuration today (env settings, realm, policy tables, SLA policies, reporting regimes, tag catalog, connectors, automations, flows) and where each lives; which of it should be versioned content, which stays deployment settings (secrets never)
  - [ ] The model: configuration domains as versioned documents in the content repository, through the same life cycle as flows (author, TEST, checks, four-eyes promotion, PROD, rollback, audit), with a diff and a "what changes for whom" preview
  - [ ] RBAC as the first domain: what the admin may configure (role → action scopes per ticket type, team membership rules, attribute rules) and the **guardrails that stay in code** and no configuration can switch off: deny by default, classification caps and CID masking, four-eyes and SoD, an admin never approves their own change, platform admin without business data unless explicitly granted, canary items read only, the audit of every read of sensitive data. A simulation: "what would this person see and do under the candidate version", and a regression suite of access cases that a candidate must pass
  - [ ] Migration from today's code tables to the first configuration version without a behaviour change (proved by the existing policy tests running against the configuration)
  - [ ] Threats (an admin escalating themselves, a malicious candidate, rollback to a dangerous version) and how the design answers them
  - [ ] The backlog: issues in waves with Owns and acceptance criteria, in the style of `GAPS_BACKLOG.md`
- **Acceptance criteria:** the ADR and backlog exist, cite the files they build on, and name every open decision for the user

### GP-013 Admin → Topology: open a flow from a source's panel (added 2026-11-02, user)
- **Why:** the user likes the topology page; on clicking a source, the panel lists the flows that use it, but there is no way to get to a flow from there.
- **Owns:** `apps/web/src/admin/` only (TopologyPage, its messages and tests)
- **Content**
  - [ ] Each flow in the node panel gets a button-styled link "Open flow" to `/admin/flows/$flowId` (`flowRoutePaths.flow`), using the router's `Link` with typed params, labelled with the flow id for screen readers
  - [ ] Shown only to roles that have a flows view (`flowAccess(roles) !== "none"` from `apps/web/src/flows/permissions.ts`: platform admin, SOC lead); auditors keep the read-only list without the button, as the flows page has no view for them
  - [ ] The flow id comes from the API response and is checked with `FLOW_ID_RE` before it becomes a link; anything else renders as text
- **Acceptance criteria**
  - [ ] Vitest: admin and SOC lead see the button with the right href, the auditor does not, an invalid flow id is not linked, the button is reachable by keyboard; the a11y test still passes; strings in the catalog
  - [ ] `make check` passes

### GP-014 Design: connectors and actions as versioned content (added 2026-11-02, user; design only)
- **Why:** the user considers the code that fetches a product's data (for example `fetch_events` of Defender XDR) and the action scripts user content, like flows, and wants them in the UI with the same life cycle. Today they are product code: the connector SDK (`packages/connector-sdk/`), the remote clients and wire profiles (`packages/connectors-mock/src/vibesoar_connectors_mock/remote/`), the action runner (`apps/worker/src/vibesoar_worker/actions/`), playbooks (`apps/worker/src/vibesoar_worker/playbooks/`, YAML in `library/`) and automations (`flows/automations/`, already content). Flows are safe as content because they have no network, no secrets and no actions (ADR 0011, 0015); connectors and actions need all three. Decided by the user: design first, no code in this issue.
- **Owns:** `docs/adr/` (one new ADR, `0018-…`, status "proposed"), a new `CONNECTORS_BACKLOG.md` in the repository root. **No code.**
- **Content of the ADR and backlog**
  - [ ] Inventory: what a connector and an action consist of today (transport, auth, paging, envelope, decoding, health, inventory, queries, execute, dry run, idempotency, breaker), where each lives, and which part could become content and which must stay product code
  - [ ] The model: connector definitions and action scripts as versioned content in the content repository (the flows repository, ADR 0015), shown and authored in the UI next to flows, through the same life cycle (author, TEST against the mock world, checks, scenario tests, shadow runs where it applies, four-eyes promotion, PROD, canaries, rollback, audit), with a diff. Compare at least: a declarative definition (HTTP profile and mapping, like the wire profiles) versus sandboxed code, and say which part takes which
  - [ ] The **guardrails that stay in code** and no content can switch off: secrets only through the secrets provider and injected by a broker at the transport, never visible to content (NFR-08); egress only to the connector instance's configured base URL, TLS (NFR-02, NFR-09); per-source timeouts, breakers, batch and size limits, schema validation of every item (NFR-11, NFR-12); for actions: risk class, dry-run preview, confirmation, blast-radius limits, four-eyes by risk class, idempotency keys, the canary namespace and `testing` items only ever dry run (NFR-05, NFR-16); every run audited; read-only content for auditors
  - [ ] Who authors and who promotes (segregation of duties, ADR 0011 and 0017); how this relates to ADR 0017's `connectors` domain (CF-053) and `response` domain; what the UI shows (connector page with its definition, versions, tests, live health from the topology; action page with its script, risk class and recent runs; the GP-013 links from Admin → Topology)
  - [ ] Migration from today's code to the first content version without a behaviour change (the existing connector and action tests run against the content)
  - [ ] Threats (exfiltration through a crafted connector, credential theft, an action script widening its blast radius, a malicious candidate, rollback to a dangerous version, SSRF through the base URL) and how the design answers them; entries for `docs/threat-model.md` proposed in the ADR, not written there
  - [ ] The backlog: issues in waves with Owns and acceptance criteria, in the style of `GAPS_BACKLOG.md`, and every open decision for the user with a recommendation
- **Acceptance criteria:** the ADR and backlog exist, cite the files they build on, and name every open decision for the user

### GP-015 Design: Bronze, Silver, Gold layers and an optional lakehouse backend (added 2026-11-02, user; design only)
- **Why:** the user wants the flows structured as a medallion architecture (Bronze: what connectors fetch, Silver: normalised, Gold: curated and alerts) and considers Databricks (possibly Azure Databricks) as a backend for all flows. Agreed with the user on 2026-11-02: adopt the layers in KNOTS; KNOTS keeps the operational Gold layer (work items, actions, approvals, audit) in PostgreSQL; Bronze and Silver get a pluggable backend, built in by default, Databricks optional for customers who already run a lakehouse; Databricks is otherwise integrated like any product (a connector as source or sink), never required (NFR-01, NFR-02, FINMA outsourcing).
- **Owns:** `docs/adr/` (one new ADR, `0019-…`, status "proposed"), a new `LAYERS_BACKLOG.md` in the repository root. **No code.**
- **Content of the ADR and backlog**
  - [ ] The mapping of today's flow stages (`FlowStage`, `DATA_STAGES`, `DECISION_STAGES` in `packages/contracts/src/vibesoar_contracts/flows.py`) and stores (signal store ADR 0013, entity graph, inventory, UEBA baselines, decisions) onto Bronze, Silver and Gold; what changes in names, the UI (flows grouped by layer) and the contracts
  - [ ] A Bronze store: what it keeps (raw `ConnectorEvent`s as fetched), retention (short by default, configurable), classification caps and CID handling (NFR-07), size and partitioning, and what it enables (replay of Silver flows over real history, shadow runs on recorded batches, lineage); how it amends ADR 0013 ("the SIEM stays the system of record for raw events")
  - [ ] Lineage: every Gold record links to its Silver records and Bronze events, visible in the UI (ticket, flow, topology) without exposing values to those without need to know
  - [ ] The backend interface: what a layer backend must provide (storage, flow execution, the guarantees of ADR 0011 and 0015: no network or secrets for flows, coverage gate, four-eyes promotion, shadow, canaries, audit), the built-in PostgreSQL backend as the reference, and a Databricks backend (Unity Catalog, Delta, Repos, jobs, cluster policies, Switzerland North) with how each guarantee would be met or why not; which layers may move (Bronze and Silver, Gold never); latency of the 5 s operational path
  - [ ] The bank's view: NFR-01 (air-gap stays possible with the built-in backend), NFR-02 data residency, FINMA outsourcing (Circular 2018/3) and DORA third-party risk, the BACS reporting path, exit strategy and lock-in
  - [ ] Databricks as an integrated product: a connector (ADR 0018) to read from or write to an existing lakehouse (hunting over months, UEBA baselines, long retention)
  - [ ] Relation to ADR 0017 (configuration domains) and ADR 0018 (connectors as content: Bronze ingestion)
  - [ ] Threats and how the design answers them; entries for `docs/threat-model.md` proposed in the ADR, not written there
  - [ ] The backlog: issues in waves with Owns and acceptance criteria, in the style of `GAPS_BACKLOG.md`, and every open decision for the user with a recommendation (prefix L)
- **Acceptance criteria:** the ADR and backlog exist, cite the files they build on, and name every open decision for the user

## 3. After the issues

1. **E2E on an isolated stack**: full reset (operators and play), the e2e suite (was 60 of 68; target 68 of 68), demo-play once more with 0 failed.
2. **`make demo-showcase`** with time for the shadow run (about 25 minutes).
3. **knots-test**: push `main` and a candidate tag to the bare repository on knots-test, deploy with the homelab kit (`homelab-init`, `homelab-build`, `homelab-up`, `homelab-reset CONFIRM=yes`, `homelab-smoke`), report.
4. **knots-prod**: propose the tag; deploy only after the user says so.
5. `GAPS_SUMMARY.md`.

## 4. Waves

| Wave | Issues | Why |
|---|---|---|
| A | GP-001, GP-002, GP-003, GP-005 | GP-001 first (demo A step 3); the others are small or need analysis. 4 agents |
| B | GP-004, GP-006, GP-007, GP-008 | Start as wave A agents finish; GP-008 before anything goes to knots-prod |

No two issues own the same path, so the order of merges does not matter. GP-001, GP-004, GP-006 and GP-007 need a live reset on an isolated stack for their proof, so they need a kernel with Landlock ABI 6 (see `GAPS_PROGRESS.md`, "Environment").
