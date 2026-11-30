# Ticket view (`src/ticket/`, VS-032)

`/tickets/$ticketId`: header, context tabs and right rail of one ticket. Registered in
`routes.tsx`, strings in `messages.ts` (keys `ticket.*`).

## The page as windows (RD-021, ADR 0020 U1 to U3)

The page keeps the structure and density of the incident page and wears the Workstation
window chrome of `src/ui/` (mockup: `docs/design/workstation/shots/incident-*.png`):

| Part                  | What it is                                                                                                                         | Window id                                                                                        |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Breadcrumb and browse | `BrowseNav`: the kit's `Breadcrumbs` ("Detection and response › SOC L2 › SEC-INC-48213") and `Browse` (Previous/Next with `[` `]`) | none                                                                                             |
| Header                | a raised panel around the kit's `PageHeader`: id, type, classification, reporting chip; title; tags; facts; workflow controls      | none                                                                                             |
| Summary (cases)       | `SummaryStrip asWindow`: the facts as cells, three per row                                                                         | `ticket.summary`                                                                                 |
| Context               | `ContextTabs`: the kit's `Tabs` inside the window, note "1 to n switch tabs"; "Details" for a work item without tabs               | `ticket.context`, `ticket.details`                                                               |
| Lakehouse hunts       | `HuntSection`                                                                                                                      | `ticket.hunts`                                                                                   |
| Activity              | `ActivityFeed` (src/activity) with the filter in the toolbar, note "c to comment"                                                  | `ticket.activity`                                                                                |
| Lineage               | `lineage/LineagePanel` (mounted by src/layers)                                                                                     | `ticket.lineage`                                                                                 |
| Rail                  | Next steps, Assignment, Just-in-time access, Child tasks, Reporting clocks                                                         | `ticket.next-steps`, `ticket.assignment`, `ticket.access`, `ticket.children`, `ticket.reporting` |

- **Breadcrumb.** The first item is the team's topic as the sidebar names it
  (`shell.topic.<AssignmentGroup.topic>`, RD-001 and RD-003); `topicLabel` leaves it out
  when the catalog has no heading for the topic, so no raw key shows. The team links to
  its queue only when the person's own `GET /queues` lists it (the shell's cache), so the
  breadcrumb never offers a page the sidebar does not (U5). The sidebar marks the team
  from the `ticketQueryOptions(id)` cache (RD-003).
- **Audit trail.** Internal audit (`readsAuditTrail`, the menu's rule: `auditor`) gets an
  "Audit trail" button at the right of the title. It opens the existing `/audit` page
  filtered to this work item (`?resource=ticket:<id>`). Nobody else sees it.
- **Windows.** Every window can be collapsed (`_`, remembered per window id) and opened
  over the page (`□`, Escape restores). Nothing on a work item can be hidden (U2): no
  window here passes `hideable`. The Context window starts active (green).
- **Names kept for the e2e specs and operators.** The regions "Summary", "Context",
  "Activity", "Lakehouse hunts" and "Lineage" are now the windows themselves (one region
  each). The access feature's card keeps its own "Privileged access" region and the
  compliance card its "Reporting duty" region (only while shown), so their windows are
  titled "Just-in-time access" and "Reporting clocks"; each card's anchor
  (`#ticket-rail-reporting`, `#ticket-rail-access`, …) wraps its window.
- **Badges and buttons.** `Badge` renders the kit's `Chip`; the severity is the kit's
  `Severity` (dot plus word) and the classification its `Classification` pill, with the
  page's own words. Buttons are the kit's `Button`.
- **Side peek (RD-011).** `TicketLink` wraps `WorkItemLink`: the parent in the overview,
  child tasks and the provenance request open in the peek. The peek reuses `SummaryStrip`
  (plain section, its heading id from `useId`), the panels, `SectionFrame`, `SlaChip` and
  `ticketSource`/`affectedUser`.

```
routes.tsx            route, `?tab=<tab>` search param (overview is the default, no param)
TicketPage.tsx        page layout and the page's keys; only the ticket request is required
BrowseNav.tsx         breadcrumb (topic › team › id) and Previous/Next from the list context
TicketHeader.tsx      test item banner (tag `testing`); ID, type, classification, reporting chip; the
                      tags with "Add tag" (src/tags/); one row: state, severity, next SLA, team,
                      assignee with "Assign to me", source, affected user (cases)
SlaChip.tsx           the next SLA deadline as one chip, every clock on demand
AssignToMe.tsx        "Assign to me" for the button and the `a` key (same confirmation rules)
WorkflowControls.tsx  one button per allowed transition, "Resolve…", severity (allowed only)
Dialog.tsx            modal confirmation with focus trap (downgrade, close, resolve, take over)
SummaryStrip.tsx      the case's facts above the tabs (device, user, C2 and rule, mail, sandbox,
                      exploitable), each linked to its tab or the entity drawer
ContextTabs.tsx       WAI-ARIA tabs with count badges: overview plus the sections of this type
tabs.ts               which tabs a type shows (`visibleTabs`) and the count per section
Description.tsx       the description as sanitized markdown (descriptionHtml or markdown preview)
SectionFrame.tsx      source, freshness, pending / degraded / unavailable / CID-masked state
panels/               overview (description, details, request progress) and one panel per section
HuntSection.tsx       lakehouse hunts (LY-032): the form (template, entity, window) and the hunts
hunts.ts              hunt queries, the run mutation, the request builder, refusal messages
RightRail.tsx         next steps, assignment, reporting (compact), privileged access, child tasks
slots.tsx             extension points for other features (see "Slots")
suggestions.ts        suggested actions derived from the context, filtered by the action catalog
workflow.ts           pure workflow helpers (visible transitions, resolve path, downgrade, types)
people.ts             display names for logins (own session and the team's member list)
readable.ts           readable labels for raw product values (`atRisk`, `leakedCredentials`)
queries.ts            query options; per-ticket keys start with ["ticket", id]
mutations.ts          transition (with note), resolve (step by step), severity, assignment
json.ts               defensive readers for the free-form `ContextSection.data`
test/fixtures.ts      full SEC-INC-48213 story for the tests (all seven sections, four workflows)
```

## Data

| Part             | Operation                                                                                                                                                                                        |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Header, overview | `getTicket`, `listAssignmentGroups`, `listUsers?groupId=` (display names), reporting obligations and regimes (query options from `../compliance`, shared cache), `previewMarkdown` (description) |
| Summary strip    | `getTicketContext`, `getTicketServices` (inventory query options, shared with "Affected hosts")                                                                                                  |
| Context tabs     | `getTicketContext` (polled every 3 s while a section is `pending`), `listConnectors`                                                                                                             |
| State, severity  | `listWorkflows`, `transitionTicket`, `updateTicket` (`priority`)                                                                                                                                 |
| Rail             | `getMe`, `assignTicket`, `listChildTickets`, `listActions`; the mounted feature cards load their own data                                                                                        |
| Hunt section     | `listLakehouseHuntTemplates`, `listLakehouseHunts`, `runLakehouseHunt` (incidents and threat hunts, `incident_responder` and `analyst_l2` only)                                                  |

Every response goes through `callApi` with the generated zod schema. Section `data` is free
JSON in the contract; its shape is documented in
`apps/worker/src/vibesoar_worker/enrichment/README.md` and read with the type-checking
helpers in `json.ts`, so an unexpected field shows as empty instead of breaking the page.

## Behaviour

- **Workflow.** One button per state one transition away in the ticket type's workflow
  (`listWorkflows`), labelled "Move to <state>". Not offered: the decision outcomes from the
  decision state (`approved`, `rejected` while waiting for approval, or while an exception is
  assessing; only a leaver, which needs no approval, may be moved to approved) and targets
  with their own form (a security report's Converted and Closed, in the triage panel). The API
  refuses them anyway. A step into a closed state asks first, with an optional note. For cases
  and tasks, **"Resolve…"** appears when more than one step remains: it lists the remaining
  steps and runs them in order, each as its own `transitionTicket` call (own audit record and
  system note); the note goes with the last step. It stops at the first refusal and says which
  step was refused and which were saved. Requests never get "Resolve…": their steps record
  approvals and real work. Severity can change until the workflow reaches a final state (no
  outgoing transition); then both are locked. The severity control starts on the current
  severity, so nothing changes until another one is chosen. A **downgrade** (for example High
  to Low) opens a confirmation that requires a reason; the reason is saved as an internal
  comment right after the update (`updateTicket` has no note field), so the change and its
  reason are both audited. Upgrades need no confirmation. Without the workflow the controls
  are read only. A `409 invalid_transition` shows a message and reloads the ticket. The
  controls appear only for callers who may change the ticket (`mayWorkTicket`, from `getMe`):
  `analyst_l1`, `analyst_l2`, `incident_responder` or `soc_lead` in the ticket's team or as
  its assignee, like `ticket.transition`/`ticket.update` in `vibesoar_policy`. Auditors,
  approvers and platform admins never see them.
- **Header.** One row of facts: state, severity, the next SLA deadline as one chip (the earliest
  clock not met; breached first, "All n clocks" opens the list), team, assignee with
  **"Assign to me"** for team members, source and, for cases, the affected user. Taking an
  unassigned work item is one click; taking it over from another person asks first. People
  are shown by display name where known (the caller's session, the team's member list);
  otherwise the login stays. The reporting chip shows only when a regime applies.
- **Tags (LV-021).** Under the title: the work item's tags (system tags with a lock and no
  remove button), "Remove tag" on team tags and "Add tag" with a picker of active team tags
  from the catalog, for callers who may change the ticket (`mayWorkTicket`). A work item
  tagged `testing` gets the striped "Test item: not a real incident" banner at the top of
  the header. See `src/tags/README.md`.
- **Summary strip (cases).** Above the tabs: device (isolated, environment, service, owner,
  tier), user (identity risk), C2 (the address and the firewall rule that allowed it, flagged
  when a rule has no request), mail (campaign size, mails still in mailboxes), sandbox verdict
  and exploitable vulnerabilities. Each term opens its tab; entity values open the drawer.
  A pending, unavailable, degraded or CID-masked section changes only its own fact; an
  inventory outage only drops the inventory details of the device.
- **Network tab.** Zone diagram, "Observed connections" (the device's paths), "Connections
  to the work item's indicators" and the rule cards. Every rule of the section links to the
  rule's entity drawer (its display name, "Rule #61 Srv-Payments-Test-to-Internet", or
  "Rule #61"). The section's rules and zones are in the entity graph (the worker resolves
  them, BD-006), so these links open the rule. An indicator connection through a rule that is not one of the
  section's rules (the proxy's #40 to the C2) keeps its label as text, because that rule
  may not be in the graph: no link that leads nowhere.
- **Tabs per type.** Cases (incident, threat hunt, problem) show the overview and all seven
  context tabs, each with a count badge and a status mark. Every other type shows only the
  sections its context holds; without any, there is no tab list but a "Details" section:
  description, details and, for requests and reviews, their approval progress and what
  provenance means for them.
- **Description.** Rendered as markdown: `Ticket.descriptionHtml` when the contract carries it,
  else the server's `POST /markdown/preview` for this ticket; `MarkdownHtml` sanitizes it again
  with DOMPurify. A CID-masked description is never sent or rendered (placeholder first).
- **Right rail.** Next steps (the `rail.suggestedActions` slot with the suggested actions and
  `ActionPanel`), assignment (team, assignee, requester), reporting duty (compact: one row
  per regime with its next deadline, details on demand), privileged access, child tasks, then
  the `rail.recentRuns` and `rail.end` slots. A card the caller may not read (403) is left
  out, and so is an empty one that does not apply: reporting without a regime, access without
  a target or session, child tasks of a work item that is not a case. From 75rem the rail is
  sticky and scrolls on its own.
- **Keys.** On the ticket page, outside fields and dialogs: `1`–`8` open the visible tabs in
  order (`aria-keyshortcuts` on each tab), `c` focuses the comment box, `a` assigns the work
  item to the caller with the same confirmation as the button. Approve, run and state changes
  are never bound to a key. The global help overlay comes from the shell (WP3).
- **Degraded sections (NFR-12).** A section with status `degraded`, or one whose connector is
  `down`, `degraded` or `circuit_open` in `listConnectors` right now, shows a "Partly
  unavailable" note naming the product and keeps the data the other parts delivered. The tab
  carries a marker. If the whole context request fails, only the tabs show an error; header
  and rail stay. Each panel and slot contribution runs in an error boundary.
- **CID (NFR-07).** The API replaces client data with a marker (and empties section data
  on `cid` tickets without need-to-know) and names every replaced field in the object's
  `maskedFields` (AN-079). The UI decides from that list only (`isMasked` in `masked.ts`:
  the ticket's `title` and `descriptionMd`, a section's `message`), never from the value, so a
  real text that reads like the marker is shown as text. A masked field renders the labelled
  placeholder "Client data masked" with an explanation for screen readers. No module of the
  app holds the marker: `markerScan.test.ts` scans every non-test source file for it.
  AN-083 takes the same path into every list: queue rows (`queues/TicketRow.tsx`: the
  title and each column whose field is named), My queue and My requests on the home page,
  the palette and the top bar search (`SearchResult`), the approvals inbox
  (`ApprovalInboxItem`: the title, the person it is for, the summary, the SoD conflicts;
  the decision tile names the id instead), My requests and a request's page (`MyRequest`:
  title, outcome), the UEBA work items (`RiskTicket`) and the activity feed
  (`ActivityEntry.textMd`). A page that copies a ticket field into a new object
  (advisory children, the report's conversion, the sighting candidates) leaves a named
  field empty instead of copying the marker.
  **A masked field that is not text (AN-085)** arrives withheld (`null`, or `[]` for a
  list) and is named in `maskedFields`, so the ticket still passes the zod schema. The page
  shows the placeholder, never "Unassigned", "None" or "No SLA" (`MaskedOr.tsx`): the
  header's severity, SLA, team, assignee, source and tags, the rail's team, assignee and
  requester, the overview's requester, creator, parent, updated and due dates, and a
  "Legal holds:" line where the hold panel would be (`MaskedLegalHolds`). A control that
  reads or changes a masked field is not offered: no severity change for a masked priority,
  no "Assign to me" (header, `a` key, queue row) while the team or the assignee is masked,
  no tag editing for masked tags. The API refuses those changes anyway (403
  `masked_field`). Tests: `maskedNonText.test.tsx` (every `TicketMaskedField` against
  `GetTicketResponse`), `queues/TicketRow.test.tsx`.
- **Source and affected user** are derived from the context: the endpoint section's product
  when it holds alerts; the alert's user, else the riskiest IdP user, else the logged-on user.
- **Provenance.** Firewall rules and group grants link to the request ticket that created them;
  rules and grants without one are flagged as orphaned.
- **Accessibility.** Tabs follow the WAI-ARIA pattern (arrow keys, Home, End, selection follows
  focus, Tab moves into the panel). The zone diagram has a sentence per edge for screen readers
  (the drawing is `aria-hidden`). Tables scroll inside a focusable region on narrow screens.
  The rail sits beside the main column from 75rem and stacks below; at 400px the zone diagram
  stacks vertically.

- **Lakehouse hunts (LY-032).** Below the tabs, before the activity feed, on incidents and
  threat hunts for incident responders and L2 analysts (`getMe`; the API decides anyway): the
  templates the lakehouse connector's active version offers (by name, never the statement),
  an entity of the template's kind (suggestions from the context, checked before sending), a
  window of 30, 90, 180 or 365 days, and "Run hunt". The body is the template id and its typed
  parameters only; there is no field for SQL. Each hunt shows its template, entity, window,
  person and time, a note when the lakehouse had more than 200 rows, and its rows: entity ids
  (each opens the drawer), first seen and count. Refusals are explained by their reason
  (`entity_kind_mismatch`, `connector_unavailable`, the rate limit). A hunt refreshes the
  activity feed (its system note).

## Lineage and the raw view (LY-021, `lineage/`)

- **Lineage panel** (`lineage/LineagePanel.tsx`, mounted by `src/layers/ticketSlots.tsx` in `main.afterContext`, order 20) shows ADR 0019 section 4:
  - the signals: source, Bronze state with "until" or "kept since", connector version and request, Silver flow version or "Built in", received and observed times, and "Late" for reprocessed signals;
  - the alerts and their Bronze state;
  - the decisions: point, status, version or fallback, and input refs. Work items link to their page and known entity kinds open the drawer; anything else stays text;
  - the context sections: product, connector version and fetch time.

  It shows ids and versions only. It loads on demand ("Show lineage"), because reading a `cid` work item's lineage is an audited read. Only roles with business data get the panel. A 403 or 404 says "not available to you".

  Where the work item masks its `updatedAt` or `closedAt` for the reader, the API withholds every time of the lineage and names it in `maskedFields` (AN-107); the panel shows the CID placeholder for each such time (`LineageTime`), decided from that list only, and no raw button (`rawViewable` is false).

- **The "Raw item" button** appears only when all of these hold:
  - the API's `rawViewable` is true;
  - the item is recorded;
  - the signal id is well-formed;
  - the caller holds `analyst_l2` or `incident_responder` and neither `auditor` nor `platform_admin` (`mayOpenRaw`).

  Analyst L1, auditors and platform admins never see it.

- **The raw view** (`lineage/RawItemDialog.tsx`, `lineage/raw.ts`) is a modal with a focus trap; Escape closes it and focus returns to the button.
  - The payload is shown as preformatted JSON lines, built as React text and never as HTML.
  - Masked paths (`maskedFields`) and `[masked]` values are highlighted and marked "(masked)".
  - Control, bidirectional and invisible characters in keys, values, the product's id, entity ids and paths are shown as `\uXXXX` escapes, with a note. The block is isolated left to right.
  - A dropped payload (budget) and a failed integrity check (`bronze_integrity`) are explained.
  - The query keeps nothing (`gcTime: 0`, no retry): every open is one audited read.

## Other features on the page

Mounted directly through their public `index.ts`:

| Feature              | Export                                                            | Where                                                                                                                                                |
| -------------------- | ----------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| VS-033 `entities/`   | `EntityLink`, `EntityDrawerHost`                                  | every entity mention (`format.tsx`); the drawer is mounted once by the shell layout and opens over the ticket (`?entity=`, kept when switching tabs) |
| VS-035 `actions/`    | `ActionPanel`                                                     | "Suggested actions" card, prefilled by `presetParams()` (device, IP and mail ids)                                                                    |
| VS-036 `access/`     | `AccessCard`, `invalidateAccessSessions`                          | the privileged access card, Connect for the context's devices (`accessTargets()`); refreshed after a transition                                      |
| VS-037 `compliance/` | `ReportingCard`, `obligationsQueryOptions`, `regimesQueryOptions` | the reporting card (`#ticket-rail-reporting`, target of the header chip)                                                                             |
| VS-034 `activity/`   | `activityQueryKey`                                                | state, severity and assignment changes refetch the feed                                                                                              |

**Watch** (KN-011, AN-063, `WatchButton.tsx`): "Watch" beside "Audit trail" in the header
only where the API says the caller may start watching (`Ticket.mayWatch`: `ticket.watch`,
and not a read only as a breach's parent incident, which answers 403
`breach_parent_read_only`); "Stop watching" for every watcher (it needs no rule). Each
change goes through `watchTicket` or `unwatchTicket` and reloads the ticket, its feed and
the queues. Tests: `watch.test.tsx`.

**Activity feed:** mounted by `src/activity/ticketSlots.tsx` in the `main.afterContext` slot
(below the tabs; no composer for `auditor` and `platform_admin`).

## Slots

Features can also plug into the page without editing this folder. Add
`src/<feature>/ticketSlots.tsx` (discovered with `import.meta.glob("../*/ticketSlots.tsx")`):

```tsx
// src/activity/ticketSlots.tsx
import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { ActivityFeed } from "./ActivityFeed";

function Feed({ ticket }: TicketSlotProps) {
  return <ActivityFeed ticketId={ticket.id} headingLevel={2} />;
}

export const ticketSlots: TicketSlot[] = [
  { slot: "main.afterContext", id: "activity.feed", component: Feed },
];
```

| Slot                    | Where (built-in content)                   | Use                        |
| ----------------------- | ------------------------------------------ | -------------------------- |
| `header.actions`        | next to the state and severity controls    | extra header buttons       |
| `main.afterContext`     | below the context tabs                     | VS-034 activity feed       |
| `rail.reporting`        | reporting card (`ReportingCard`)           | additions or a replacement |
| `rail.access`           | privileged access card (`AccessCard`)      | additions or a replacement |
| `rail.suggestedActions` | "Next steps" card (list and `ActionPanel`) | additions or a replacement |
| `rail.recentRuns`       | after child tasks (no built-in content)    | recent action runs         |
| `rail.end`              | after the rail cards                       | anything else              |

- A contribution receives `{ ticket, sections }` (`TicketSlotProps`); `sections` is undefined
  while the context loads. Use the query keys from `queries.ts` (prefix `["ticket", id]`) to
  share the cache; the page's mutations invalidate that prefix.
- `order` sorts contributions (default 0, ties keep folder order). `replacesDefault: true`
  hides the built-in content of the slot.
- The rail cards already have a heading (`h2`); contributions start at `h3` (`rail.end`
  contributions bring their own `h2` card).
- `suggestActions(sections)`, `withCatalog()` and `presetParams()` (`suggestions.ts`) can be
  reused by a replacement of the suggested actions card.
- Malformed modules, unknown slot names or duplicate ids throw `TicketSlotRegistryError` at
  start-up. Import only types from `../ticket/slots` in a `ticketSlots.tsx` (the registry
  imports those files eagerly). Strings of a contribution live in its own feature's
  `messages.ts`.

## Tests

`windows.test.tsx` (RD-021: breadcrumb, windows, one region per name, the auditor's Audit trail,
no duplicate ids under the peek), `TicketPage.test.tsx` (header, all tabs of SEC-INC-48213, keyboard tabs, entity drawer, degraded
and failed context, CID placeholders, rail order, assignment, i18n marking), `workspace.test.tsx`
(summary strip, tabs per type, cards per role and 403, description markdown, the page's keys),
`workflow.test.tsx` (visible transitions, resolve path and run, downgrade confirmation, 409,
final state, missing workflow),
`slots.test.tsx` (registry validation, replacement, error boundary), `a11y.test.tsx` (names,
labels, ids, headings, lists for an incident, a request and the open resolve dialog, in the light
and the dark theme; focus trap; keyboard-scrollable regions, layout rules, suggestions).
`lineage.test.tsx` (LY-021: on-demand load, every part of the lineage, the raw button per role, the
raw view with masked fields, no cache, dropped payloads, integrity failures) and
`lineageXss.test.tsx` (markup and bidirectional characters stay inert text in the raw view).

The contract's shared MSW fixtures carry only one context section and one workflow, so the
tests serve `test/fixtures.ts`. In `vite dev` the page therefore shows only the endpoint
section and read-only workflow controls. Rendering SEC-INC-48213 from the real API is
verified in the end-to-end tests.
