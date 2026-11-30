# KNOTS redesign backlog: the Workstation style and navigation by topic

Eighth backlog, after `VIBESOAR_BACKLOG.md`, `KNOTS_BACKLOG.md`, `LIVE_BACKLOG.md`, `SIMPLE_BACKLOG.md`, `GAPS_BACKLOG.md`, `CONFIG_BACKLOG.md`, `CONNECTORS_BACKLOG.md` and `LAYERS_BACKLOG.md`. `CLAUDE.md`, the NFRs and the earlier decisions still apply. Where this file disagrees with them, this file wins. The design is [ADR 0020](../../adr/0020-workstation-style-and-topic-navigation.md) (accepted 2026-11-05). Run state: `REDESIGN_PROGRESS.md`.

**The visual reference** is `docs/design/workstation/mockups.html`. Open it in a browser; without network it falls back to system fonts. The renders are in `docs/design/workstation/shots/`. Match the behaviour, structure and tokens, not every pixel. Where the mockup and this file disagree, this file wins (the mockup still has the dropped pinline switch).

Why, from the user (2026-11-04): "it's generally hard to find things. I like the Incident page but the navigation is somehow not clear", and a look that is "retro minimal modern" and "should stand out a bit". Then, on 2026-11-05: style C for its green; 90s desktop window chrome; "go back to the very original design and group by topic"; only the real topics; the topic as a contract field; KNOTS; solid green.

## 0. How the run works

The run follows `scripts/orchestration/README.md` and `AGENT_BRIEF.md`, as in the BUILD run:

- one worktree and one agent per issue (`.worktrees/<branch>`), at most 4 agents at a time;
- merges one at a time with `scripts/orchestration/mergeseq.sh`, nothing heavy in parallel with a merge;
- at most 3 attempts per issue;
- push only `main` and tags to `origin` and to the bare repository on knots-test, never a force push; knots-prod only with the user's OK;
- never weaken a test, an acceptance criterion or a security rule; no real names, customers or credentials;
- agents never touch a stack they did not start.

**Frozen paths.** Contracts (`packages/contracts*`), migrations, the API kernel and the policy are frozen unless an issue owns them. A needed change goes into the agent's report under "Contract change needed". The orchestrator applies it as a `[CONTRACT]` commit.

**The shared web files.** Several issues touch the web app, so these rules keep them disjoint:

- Strings go into the issue's own `src/<feature>/messages.ts`. Only RD-003 edits the core catalog `src/i18n/catalog/en.ts` (the shell is a reserved folder).
- `src/styles/` belongs to RD-002 only. Later issues use its tokens and classes and never add global CSS.
- `src/ui/` belongs to RD-004 only. A later issue that needs a variant writes it under "Contract change needed".

**Keep what the tests and operators read.**

- The e2e specs and the operators (`e2e/operators/`) find things by role and accessible name inside `main`.
- A page restyle (wave R2) keeps every heading, button, link, tab and landmark name that `grep -rn` finds in `e2e/`.
- If a name must change, the agent writes it under "e2e change needed", and RD-030 picks it up.

**Look at it.** Every issue that changes what the web shows renders its pages and checks them against the mockup before it reports:

- Vite dev with the MSW mocks;
- 1440 × 900 and 390 × 844, light and dark;
- saved to `var/screens/<issue>/` (git-ignored), with the paths in the report.

On this PC, Playwright's Chromium needs `LD_LIBRARY_PATH` pointing at the system libraries the agents extracted into the session scratchpad, and Node 22 comes from `pnpm exec node` inside `e2e/` (the system node is 18). Use a port of your own for Vite (`--port 95xx`, with xx your issue number) and stop it afterwards.

**Isolated stacks.** Only two issues need a running stack. Slot k uses:

- compose project `knots-rd-k`;
- `E2E_IMAGE_TAG=rd-k`;
- the env file `var/isolated-rd-k.env`;
- the e2e ports shifted by (40 + k) × 100 (`e2e/stack/README.md`, "The isolated stack").

| Slot | Issue |
|---|---|
| 1 | RD-003 |
| 2 | RD-030 |

## 1. Decisions

The decisions are U1 to U6 in ADR 0020: the style and solid green bar (U1), the window controls (U2), the topic sidebar (U3), the topic as data (U4), access does not widen (U5), and the KNOTS name (U6). The user made all of them on 2026-11-05. Nothing is open.

## 2. What the person sees, per demo user

The sidebar after RD-003, top to bottom. Folded by default in brackets. It is built from what each person already has today; nobody gains a page (U5).

| Person | Groups | Entries |
|---|---|---|
| `avogel` (analyst_l1) | My work (Assigned to me, Involving me, Requested by me, Watching, Shift handovers) · Compliance (NIS2 measures, Reporting deadlines) · Detection and response (SOC L1) | 8 |
| `rkeller` (analyst_l2 + employee) | My work (Assigned to me, Approvals, Involving me, Requested by me, Watching, Shift handovers) · Compliance (2) · Detection and response (SOC L2, Malware Analysis) · [Portal (Start, Report a security issue, Request access, Request a firewall rule, My requests)] | 15 |
| `pfrei` (SOC lead active) | My work (6) · Compliance (2) · Detection and response (SOC L2, SOC Leads, Insider Risk) · [Platform (Pipeline, Topology, Access configuration, Tag catalog; Bronze: Sources, Connectors; Silver: Flows; Gold: Capabilities, Automation rules)] | 20, 9 folded |
| `msteiner` (approver) | My work (Assigned to me, Approvals, Involving me, Requested by me, Watching) · Compliance (NIS2 measures, Reporting deadlines; Owner review: Access configuration) · Network and firewall (Network Security) | 9 |
| `auditor1` | My work (Assigned to me, Involving me, Requested by me, Shift handovers) · Compliance (Audit trail, NIS2 measures, Reporting deadlines; Owner review: Access configuration) · [Detection and response, 5 teams] · [Network and firewall] · [Identity, 2 teams] · [Exposure] · [Platform, read only: Pipeline, Topology; Bronze: Connectors; Gold: Capabilities] | 21, 13 folded |
| `admin1` | Platform (Pipeline, Topology, Access configuration; Bronze: Sources, Connectors; Silver: Flows; Gold: Capabilities, Automation rules) | 8 |
| `jmeier` (employee) | Portal (Start, Report a security issue, Request access, Request a firewall rule, My requests) · My work (Approvals, Involving me, Requested by me, Watching) | 9 |

The teams and their topics (seeded by RD-001):

| Team id | Name | Capability | Topic |
|---|---|---|---|
| `soc-l1` | SOC L1 | detection | `detection_response` |
| `soc-l2` | SOC L2 | detection | `detection_response` |
| `soc-leads` | SOC Leads | orchestration | `detection_response` |
| `insider-risk` | Insider Risk | ueba | `detection_response` |
| `malware-analysis` | Malware Analysis | sandbox | `detection_response` |
| `network-security` | Network Security | firewall_policy | `network_firewall` |
| `iam` | Identity & Access Management | identity | `identity` |
| `service-desk` | IT Service Desk | ticketing | `identity` |
| `vulnerability-management` | Vulnerability Management | ticketing | `exposure` |

Labels that change: "Admin" → "Platform"; "Layers" → "Pipeline"; "Control frameworks" → "NIS2 measures" while one framework exists, derived from `listControlFrameworks`, and "Control frameworks" again with two or more. Words that disappear: the sections "Create", "Teams", "Involved" and "Automations", and the unused catalog keys `shell.nav.queues` and `shell.nav.decisions`.

## 3. Tokens

### 3.1 Palette (WCAG AA in both modes, checked by `tokens.test.ts`)

| Token | Light | Dark |
|---|---|---|
| Chassis (page) | `#d3d7dd` | `#1b1e23` |
| Window face | `#e1e4e8` | `#3a4049` |
| Content well | `#f6f7f9` | `#272b32` |
| Text | `#14181d` | `#e8ebee` |
| Muted | `#48505a` | `#adb5bf` |
| Active title bar (KNOTS green), ink | `#0f6b57`, `#ffffff` | `#5fd3b0`, `#0c1a16` |
| Inactive title bar, ink | `#c5cad1`, `#2b3139` | `#3a4049`, `#d3d9e0` |
| Bevel light / dark / darker | `#ffffff` / `#9aa2ad` / `#5b636e` | `#4a515b` / `#15181c` / `#08090b` |
| Critical, high, medium, low | `#b42318`, `#9a4100`, `#6b5900`, `#2d5b77` | `#ff8f85`, `#ffab6b`, `#e6d27a`, `#93c1dc` |
| Bronze, Silver, Gold | `#86501f`, `#535c66`, `#765d00` | `#d9a06b`, `#c0c8d1`, `#e8c860` |

### 3.2 Type and metrics

- Titles: Chivo 700/800. Text: Atkinson Hyperlegible Next 400/700. Ids, IPs, clocks: Chivo Mono 400/600. Base size 14 px, line height 1.45.
- Title bar 22 px; window controls 18 × 16 px with centres 24 px apart; table rows about 32 px; sidebar 248 px; radius 0 (bevels, not rounding).
- The existing token names stay where they exist, so pages that only use tokens restyle without code changes. New tokens are added next to them.

## 4. Issues

### Wave R0

RD-001 and RD-002 run in parallel (disjoint). RD-003 and RD-004 start when both are merged, and run in parallel.

#### RD-001 Team topics as data

- **Owns:**
  - `packages/contracts/src/vibesoar_contracts/enums.py` (new `Topic`), `org.py` (`AssignmentGroup.topic`), `platform.py` (`Queue.topic`), `fixtures.py`, `openapi.json`, and `packages/contracts-ts` (regenerated, never by hand);
  - `packages/db`: `models.py` (`assignment_groups.topic`), one new migration `0025_team_topics.py` (`down_revision` the head when it starts), `seed/demo/org.py`, and the seed tests;
  - `apps/api/src/vibesoar_api/queues/` (team queues carry the topic) and `apps/api/src/vibesoar_api/tickets/reference.py` (`listAssignmentGroups`), with their tests;
  - `docs/glossary.md` (one entry).
- **Tasks:**
  - `Topic` enum with exactly `detection_response`, `network_firewall`, `identity`, `exposure` (U4).
  - `AssignmentGroup.topic: Topic`, required. `Queue.topic: Topic | None`: set on team queues, `null` on personal queues.
  - The migration adds the column, backfills by capability (`detection`, `orchestration`, `ueba`, `sandbox` → `detection_response`; `firewall_policy` → `network_firewall`; `identity` → `identity`; `ticketing` → `identity`) and sets `vulnerability-management` to `exposure` explicitly. Then it makes the column `NOT NULL` with a check constraint on the four values. It downgrades cleanly.
  - The seed gives every team its topic as in section 2. A seed test asserts the table of section 2.
  - Find every other place that builds an `AssignmentGroup` or team `Queue` (fixtures, scenarios, live plan, worker, MSW fixtures generated from contracts) and give it the topic.
- **Acceptance criteria:**
  - [ ] `GET /queues` returns `topic` on every team queue and `null` on personal queues; `GET /assignment-groups` returns it on every group (API tests)
  - [ ] the generated TS client and zod schemas carry `topic`, and `pnpm run generate` in `packages/contracts-ts` shows no drift
  - [ ] migration up and down on a scratch database, with existing rows backfilled as above
  - [ ] a seed test asserts the topic of every seeded team as in section 2
  - [ ] `make check` passes

#### RD-002 Workstation tokens and fonts

- **Owns:** `apps/web/src/styles/`, `apps/web/package.json` (font packages only), `pnpm-lock.yaml`, `licenses-allowlist.toml` (OFL-1.1 only), `apps/web/src/main.tsx` (font imports only).
- **Tasks:**
  - The palette and metrics of section 3 as CSS custom properties in `tokens.css`, light and dark. Keep the theme switch mechanism that `src/shell/theme.ts` uses (system, light, dark).
  - Bevel helpers as classes in `base.css` and `classes.ts`: raised, sunken, pressed, and the title bar active/inactive.
  - Fonts from `@fontsource` (exact versions): Chivo, Atkinson Hyperlegible Next, Chivo Mono. Drop Inter only if nothing else uses it. No runtime network access (NFR-01). Prove that `dist/` contains the woff2 files and no font URL outside the bundle (extend `dist.test.ts` only if it lives in `styles`, otherwise report it).
  - Licence: find out why OFL-1.1 of `@fontsource-variable/inter` passes the licence check today. Then add OFL-1.1 to `licenses-allowlist.toml` with a reason Legal can review (fonts only, bundled, unmodified).
  - Contrast: extend `tokens.test.ts` with every text pair of section 3.1, the title bar inks, and the status and layer colours on the well and the face, in both modes.
- **Acceptance criteria:**
  - [ ] every pair of section 3.1 meets WCAG AA (4.5:1 for text, 3:1 for the bevel edges against the face) in light and dark, in `tokens.test.ts`
  - [ ] the three font families load from the bundle with no network (shown by the built `dist/` and the CSP unchanged)
  - [ ] the licence check passes with OFL-1.1 allowed and its reason written
  - [ ] the existing pages still render (the web test suite passes unchanged)
  - [ ] screenshots of Home and the incident with only the new tokens, light and dark
  - [ ] `make check` passes

#### RD-003 Topic sidebar and top bar

- **Owns:**
  - `apps/web/src/shell/` (Sidebar, TopBar, Layout, groupQueues, UserMenu, GlobalSearch, shortcuts) and its tests;
  - `apps/web/src/home/menu.ts`, `menu.test.ts`, `menuLayers.test.tsx`, `policy.ts`, `policy.test.ts` (read only unless a role check needs a helper);
  - `apps/web/src/i18n/catalog/en.ts`;
  - in `e2e/`: the sidebar parts of `tests/01-demo.spec.ts`, `04-portal.spec.ts`, `06-admin.spec.ts`, `07-menu-inventory.spec.ts`, `10-roles.spec.ts`, and a new helper `e2e/src/nav.ts`.
- **Tasks:**
  - `groupSidebar(menu, queues)` over the unchanged `buildMenu` result: the group order and rules of ADR 0020 U3. Team queues are grouped by `Queue.topic` (RD-001); a team queue without a topic is a contract violation and fails loudly in dev, and lands at the end of "My work" in production so it never disappears.
  - Group headings are disclosure buttons (`aria-expanded`, `aria-controls`) with the folded count. The defaults are those of section 2. The group with the current page is always open. Remembered state holds group ids only, in try/catch.
  - `aria-current="page"` on the current entry, including the team queue of an open work item.
  - Portal › Start (`/portal`) for `portal.create`. "NIS2 measures" or "Control frameworks" from the framework list. Platform with the Bronze, Silver and Gold sub-headings that BD-007 introduced; read only marks for auditors.
  - The top bar: the green title plate (knot plus "KNOTS"), the environment badge, the sunken search field that opens the palette slot, **New ▾** from the unchanged `creatableTypes(roles)` (plus "All work item types…" to `/create`), Working as, and the user menu (theme, shortcuts, sign out). At 390 px everything stays on screen (the sidebar becomes a drawer with a menu button).
  - A palette slot: the top bar and `Ctrl K`/`⌘K` open whatever component registers itself in the slot (RD-010). Until then, `Ctrl K` focuses the search as today.
  - Keep the landmark name "Main navigation" and the link names the e2e specs click (the list in section 0 and `grep -rn "Main navigation" e2e`).
  - Tests:
    - the property test of U5 for every role and role combination of the realm;
    - one sidebar layout per demo user of section 2;
    - the `TEAMS` fixture aligned with the nine seeded teams and their topics;
    - the current-page rule.
  - e2e: update the region names in `07-menu-inventory.spec.ts`; add `openGroup(page, name)` in `e2e/src/nav.ts` and use it where a spec clicks a link in a folded group. Run those five specs on slot 1 against a stack with RD-001 merged.
- **Acceptance criteria:**
  - [ ] the property test proves the sidebar's page set equals `buildMenu`'s for every role combination, with only the two allowed additions
  - [ ] each demo user's sidebar matches section 2 (Vitest)
  - [ ] the group holding the current page is open even when the person folded it
  - [ ] New ▾ offers exactly `creatableTypes(roles)`; nothing in the sidebar says "Create"
  - [ ] at 390 px the role switcher, the user menu and the sidebar drawer are reachable (Vitest at the layout level, plus a screenshot)
  - [ ] the five e2e specs pass on slot 1
  - [ ] screenshots of the sidebar of every demo user, and of the top bar at 1440 and 390, light and dark
  - [ ] `make check` passes

#### RD-004 Windows and the UI kit

- **Owns:** a new folder `apps/web/src/ui/` (components, `messages.ts`, tests, README).
- **Tasks:**
  - `Window`: `id`, `title`, `icon` (one of the kinds the mockup shows: queue, clock, handover, summary, context, activity, steps, reporting, key, layers, list, chart, rule), optional `note`, `controls` (`collapse` and `open` by default, `hide` only when a prop allows it), and `actions` (buttons in the title bar or a toolbar row). It renders a `section` labelled by its title.
    - Active state: the window that holds focus or was clicked last is active. One active window per page, through a small context.
    - Collapse (`aria-expanded`), open over the main area (`aria-pressed`; focus moves to Restore, Escape restores and returns focus), hide (`onHide`, only if allowed).
    - State per window id in browser storage, in try/catch; `collapse` and `hide` default to off.
  - `PageHeader` with `Breadcrumbs` (items from the caller), title, chips, actions, and `Browse` (Previous/Next with "3 of 7", taking the list context the ticket page uses today in `src/shell/browse.ts`).
  - Badges: `Chip`, `Severity` (dot plus word), `Classification` (named pill), `Layer` (square plus Bronze/Silver/Gold), `SlaClock` (mono, with the at-risk and breached states), `Warning` (▲ plus words).
  - `Tabs` (classic raised tabs that scroll inside their window instead of cutting off), `DataTable` styles that never cut the last column, and `Button` (raised, pressed on click, primary in green).
  - A README with one example per component.
- **Acceptance criteria:**
  - [ ] keyboard: Tab reaches every control; Enter and Space work; Escape restores an opened window and returns focus (Vitest with Testing Library)
  - [ ] axe has no violations for each component in light and dark (the existing a11y test pattern)
  - [ ] the hide control is not rendered unless the caller allows it
  - [ ] remembered state survives a reload and the components work when storage throws
  - [ ] a render of every component, light and dark, against the mockup
  - [ ] `make check` passes

### Wave R1, in parallel after R0

#### RD-010 Command palette

- **Owns:** a new folder `apps/web/src/palette/`.
- **Tasks:** a modal dialog with a combobox, registered in RD-003's slot:
  - pages and forms come from the person's own sidebar (`groupSidebar` output);
  - work items, entities and rules come from `GET /search`;
  - scopes `#` (rules), `@` (people), `>` (pages);
  - Enter opens; Shift+Enter opens in the side peek once RD-011 is merged (until then, Enter);
  - recent items are kept as ids only, in memory;
  - it never approves, runs or changes anything.
- **Acceptance criteria:**
  - [ ] the palette's page set equals the sidebar's for every demo user (Vitest)
  - [ ] it shows nothing that `GET /search` did not return, and masked fields stay masked
  - [ ] keyboard only: open, type, move, open, Escape; axe clean
  - [ ] `make check` passes

#### RD-011 Side peek

- **Owns:** `apps/web/src/entities/` (the drawer host and its state).
- **Tasks:** extend the entity drawer to work items. A linked work item (a request in a firewall rule's provenance, a parent, a child, an Approvals card) opens in the peek with its header, summary strip and the first context section. "Open the page" leaves; Escape returns, keeping the scroll and the list position. Expose a hook `useOpenPeek()` for other features. The URL carries the peek (`?peek=FW-REQ-31402`) so Back closes it.
- **Acceptance criteria:**
  - [ ] the peek reads through the same API calls and checks as the page: a work item the person cannot read shows the same refusal as the page
  - [ ] Escape and Back return to the case with its tab and scroll position
  - [ ] keyboard and axe clean; `make check` passes

#### RD-012 Home per role

- **Owns:** `apps/web/src/home/` except `menu*` and `policy*`.
- **Tasks:** Home as windows: "Needs you now", My queue (with the SLA tiles), and the side windows Reporting clocks, Latest handover and Recently opened (the only hide-able windows, with "Show hidden windows"). The employee's home is the portal start. Each role sees only the windows its data allows, as today.
- **Acceptance criteria:**
  - [ ] each demo user's home shows the windows the mockup shows for them, and no data they could not see before (Vitest per user)
  - [ ] hide and "Show hidden windows" work, and are remembered
  - [ ] screenshots per demo user; `make check` passes

#### RD-013 Keycloak theme

- **Owns:** `infra/keycloak/themes/`.
- **Tasks:** the login, OTP and step-up pages in the Workstation style: the fonts bundled in the theme (no network), the bevelled window around the form, the green title bar, KNOTS.
- **Acceptance criteria:**
  - [ ] the theme loads no external resource (a test or a grep in the theme's check)
  - [ ] sign-in and step-up work on an isolated stack (`e2e/tests/11-sign-out.spec.ts`, `10-roles.spec.ts`) — or, without a slot, a render of the templates with the theme's own test
  - [ ] `make check` passes

### Wave R2, page by page, in parallel after R1

Each issue owns its feature folders, uses `src/ui/` and the tokens, and changes no behaviour. Each keeps the e2e names (section 0), adds or updates its Vitest tests, renders its pages light and dark at 1440 and 390, and passes `make check`.

| Issue | Owns | What changes |
|---|---|---|
| RD-020 | `src/queues/` | page header with breadcrumb; quick views as raised buttons; the table never cuts its last column; Previous/Next context set when an item is opened |
| RD-021 | `src/ticket/`, `src/activity/` | the incident page as windows (header, summary strip, Context with the tabs inside, right rail, activity); breadcrumb from the team's topic; the current team marked in the sidebar; the auditor's "Audit trail" header action; no hide control |
| RD-022 | `src/actions/` | the Approvals inbox as a window list; a card opens its work item in the side peek |
| RD-023 | `src/compliance/`, `src/audit/` | page headers; NIS2 measures and Reporting deadlines as windows; the audit trail table |
| ~~RD-024~~ | dropped 2026-11-05: replaced by the capability pages of [ADR 0021](../../adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md) section 8 (`NOTEBOOKS_BACKLOG.md`); was `src/admin/`, `src/layers/`, `src/flows/` | the Pipeline page (funnel plus the Bronze, Silver and Gold windows); Sources, Flows, Capabilities and Automation rules as windows |
| RD-025 | `src/config/` only (2026-11-05: `src/connectors/` is replaced by ADR 0021's capability pages) | page headers replace the back links; versions and evidence as windows |
| RD-026 | `src/portal/` | the start page and the forms as windows; Start reachable |
| RD-027 | `src/roles/`, `src/shifts/`, `src/tags/`, `src/create/` | page headers and windows; the create chooser behind New ▾ |
| RD-028 | the panel features inside the work item (`access`, `advisories`, `decisions`, `exceptions`, `findings`, `firewall`, `identity`, `inventory`, `phishing`, `reports`, `ueba`, `vulnerability`) | their local cards, chips and tables use `src/ui/` badges and the table styles; no layout change of the panel itself |

### Wave R3

#### RD-030 End to end

- **Owns:** `e2e/`.
- **Tasks:**
  - every "e2e change needed" reported by earlier issues;
  - a spec of the sidebar per demo user (the groups and folded state of section 2);
  - a palette spec: pages, items, rules, and that nothing in it approves, runs or changes;
  - a window controls spec: collapse, open over the page and Escape, hide only on Home;
  - on slot 2: `make demo-reset`, the full e2e suite, `make demo-play` and `make demo-showcase`;
  - screenshots of the demo script's steps for the user.
- **Acceptance criteria:**
  - [ ] full e2e passes, `demo-play` 0 failed, `demo-showcase` passes on slot 2
  - [ ] `make check` passes

#### RD-031 Docs

- **Owns:** `docs/demo-script.md`, `docs/customer-demos.md`, `apps/web/README.md`, `apps/web/src/*/README.md` where they name a menu place, `docs/glossary.md` (the topic entries are RD-001's).
- **Tasks:** every "Admin → …" becomes "Platform → …", the menu description becomes the topic sidebar, and the keyboard shortcuts include the palette.
- **Acceptance criteria:**
  - [ ] `grep -rn "Admin →\|Admin ›" docs apps/web` finds nothing outside the ADRs and the history
  - [ ] `make lint` passes

## 5. Order

| Step | Issues | Mode |
|---|---|---|
| R0a | RD-001, RD-002 | parallel |
| R0b | RD-003, RD-004 | parallel, after R0a is merged |
| R1 | RD-010, RD-011, RD-012, RD-013 | parallel, after R0b is merged |
| R2 | RD-020 … RD-028 without RD-024 | at most 4 at a time, after R1 is merged (RD-022 after RD-011) |
| R3 | RD-030, then RD-031 | RD-031 may run alongside RD-030 |

Milestones:

- after R0b: push `main`, deploy knots-test (backup, pull, init, build, up, smoke; RD-001 adds a migration, so check that `homelab-up` ran it, as `docs/homelab.md` describes);
- after R3: deploy knots-test with a reset, then propose a knots-prod tag. knots-prod is shut down; ask the user to start it.
