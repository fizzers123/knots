# ADR 0020: The Workstation style and navigation by topic

- Status: accepted (2026-11-05, the user chose the style, the window chrome, the solid green title bar and the answers U3, U4 and U11 below)
- Date: 2026-11-05
- To be implemented in: `docs/history/redesign/REDESIGN_BACKLOG.md` (RD-001 to RD-032)
- Builds on: ADR 0010 (the KNOTS name), ADR 0012 (the staff portal), ADR 0017 (RBAC first; the menu follows the policy)
- Reference: `docs/design/workstation/mockups.html` (open it in a browser; it falls back to system fonts) and the renders in `docs/design/workstation/shots/`

## Context

On 2026-11-04 the user asked for a new UI: "it's generally hard to find things. I like the Incident page but the navigation is somehow not clear", and a look that is "retro minimal modern" and "should stand out a bit".

The audit of the current UI (backlog section 2) found:

- the menu lists places, verbs and filters in one column, from 8 to 25 entries (P. Frei as SOC lead: 1340 px);
- the same page sits under "Admin" for some roles and "Compliance" for others, and the demo script names neither;
- teams are grouped by capability, so an auditor reads "UEBA" and "Ticketing" as headings;
- `/portal` and `/create` are reachable only by URL;
- there are no breadcrumbs, and opening a linked item loses the case.

Three directions were mocked. The user chose direction C, "Workstation", for its green. They asked that every card look like a 90s desktop window (icon, bold title, `_ □ ×`, bevelled frame). They also asked that navigation go "back to the very original design and group by topic".

## Decision

### U1 The Workstation style, solid green

- Every card is a **window**: a bevelled frame, a 22 px title bar with an icon for its kind, a bold title, an optional short note and the window controls, and the content in a sunken well.
- The window the person last clicked or focused has a **solid KNOTS green title bar** (`#0f6b57` with white ink in light mode, `#5fd3b0` with dark ink in dark mode). Every other window has a grey title bar. The pinline variant of the mockup is dropped (user, 2026-11-05).
- The palette, type and contrast pairs are in backlog section 3. Every text pair meets WCAG AA in light and dark mode, and `tokens.test.ts` proves it.
- **Fonts:** Chivo for titles, Atkinson Hyperlegible Next for text, Chivo Mono for ids, IPs and clocks. They are bundled through `@fontsource` (NFR-01), under SIL OFL 1.1, which joins the licence allowlist with a reason Legal can review (NFR-10).
- **Status never depends on the bevel or on colour alone:**
  - severity is a dot plus the word;
  - classification is a named pill;
  - a layer is a square plus "Bronze", "Silver" or "Gold";
  - a warning carries ▲ plus words.
- **Motion:** only the 80 ms button press and the group chevron, both off with `prefers-reduced-motion`.

### U2 Window controls

| Control | Effect | Where |
|---|---|---|
| `_` | collapses the window to its title bar (`aria-expanded`) | every window |
| `□` | opens the window over the main area; Escape restores (`aria-pressed`) | every window |
| `×` | hides the window; "Show hidden windows" brings it back | **only** the side windows of Home (Reporting clocks, Latest handover, Recently opened) |

- Nothing is ever hidden on a work item, an admin page, "Needs you now" or a queue: hiding evidence or work is not an option.
- Collapsed and hidden state is remembered in browser storage, keyed by window id only, inside try/catch. The defaults work without it (NFR-07: nothing classified in browser storage).

### U3 One sidebar, grouped by topic

The spaces rail and the "Work" space of the first mockup are dropped. There is one sidebar, in the same order for everyone:

1. **Portal**, first for staff without a business role;
2. **My work**, with Approvals and its count as the second line;
3. **Compliance**: Audit trail (auditor), NIS2 measures, Reporting deadlines, and Owner review › Access configuration for the people who approve or audit it;
4. the topic groups **Detection and response**, **Network and firewall**, **Identity** and **Exposure**, each holding the person's team queues with their counts;
5. **Portal**, last and folded, for staff who also have a business role;
6. **Platform** (today's Admin) with Pipeline, Topology, Access configuration and Tag catalog, then Bronze (Sources, Connectors), Silver (Flows) and Gold (Capabilities, Automation rules).

- A group appears only when the person has at least one entry in it.
- Groups fold. A folded group shows its count. The group holding the current page is always open, and the person's choice is remembered (group ids only).
- **Only real topics (user, 2026-11-05).** The topics of the user's original sidebar that have no team in the demo world (Endpoint, Email, FW Change Board, NAC, AD Admins, Server Patching, Citrix) are not added. A bank that has such a team adds a topic through a contract change.
- "Create" leaves the sidebar for a **New ▾** button in the top bar. "Involved" merges into My work. "Automations" merges into Platform › Gold.
- **Ctrl K / ⌘K** opens a command palette. Its pages are the person's own sidebar, and its items come from `GET /search`, which the API already filters and masks. It never approves, runs or changes anything.
- Every page has a **page header**: a breadcrumb that follows the sidebar ("Detection and response › SOC L2 › SEC-INC-48213"), the title and chips, the primary actions, and Previous/Next whenever there is a list context.
- Linked work items and entities open in a **side peek**, which extends the entity drawer; Escape returns to the case or the inbox.

### U4 A team's topic is data (user: "the clean solution")

- `Topic` is a new contract enum: `detection_response`, `network_firewall`, `identity`, `exposure`.
- `AssignmentGroup.topic` is required. `Queue.topic` is set on team queues and `null` on personal queues.
- The topic is seeded per team in `packages/db`. A migration backfills existing rows and makes the column `NOT NULL`.
- The topic cannot be derived from the capability: the IT Service Desk and Vulnerability Management both carry `ticketing`, but belong to Identity and Exposure.
- The web shows the topic through catalog keys (`shell.topic.<value>`), so the headings stay translatable (NFR-14). It never maps team ids itself.

### U5 Access does not widen

- `buildMenu` stays the only source of what a person may open. The sidebar (`groupSidebar`) only regroups and reorders its output.
- A property test proves it: for every role and role combination of the realm, the set of pages in the sidebar equals the set in `buildMenu`. There are exactly two allowed additions, both pages the role can already open:
  - Portal › Start (`/portal`) for `portal.create`;
  - the create chooser behind New ▾ for `ticket.create`.
- Queue entries still come only from `GET /queues`. The palette's page list is the same set.
- **URLs do not change.** `/admin/...` stays, so bookmarks, the e2e `goto`s and the operators keep working.

### U6 The name stays KNOTS (user, 2026-11-05)

The title plate reads "KNOTS" with the knot, as ADR 0010 decided. "VibeSOAR" stays the code name, and `brand.test.ts` keeps forbidding it in visible UI.

## Consequences

- Every page changes appearance. The behaviour and the data on each page do not change, except for the navigation items listed in U3.
- The e2e specs that name sidebar regions change with the sidebar issue: "Admin" becomes "Platform"; "Create", "Teams", "Involved" and "Automations" disappear; "Control frameworks" becomes "NIS2 measures"; "Layers" becomes "Pipeline". The accessible names the operators and the other specs use inside `main` are kept.
- The window chrome adds 26 px per card. If analysts miss rows, a compact setting can drop the icon and note later (not in this run).
- The demo script and the customer demo guide name the new places ("Platform → Flows").
- The Keycloak login theme gets the fonts and bevels, so sign-in matches the app.

## Alternatives considered

- **A spaces rail with a "Work" space (first mockup).** Rejected by the user: it hides the topics behind a second level, and "Work" says nothing.
- **Green pinline title bars.** Rejected by the user: the solid bar reads at a glance, works in dark mode and has no moiré on low-DPI screens.
- **A web-side map from team id to topic.** Rejected by the user in favour of the contract field: the map would drift from the routing data, and an unknown team would land in "Other".
- **Adding the original groups as empty teams.** Rejected by the user: the demo shows only teams that receive work.
