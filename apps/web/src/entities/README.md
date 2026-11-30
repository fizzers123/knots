# entities/ (VS-033, RD-011): entity drawer, side peek and graph navigation

Shows any entity of the graph (users, devices, IPs, domains, files, processes, mails,
firewall rules, zones, vulnerabilities, shares, groups, applications) inside the app frame:
type, title, id, sources, fields, provenance (rules, groups, shares), the catalog actions
that target it, and its related entities. Walking from entity to entity builds a back
stack.

API calls: `getEntity`, `getEntityNeighbourhood` (depth 1), `getEntityProvenance`, plus
`listActions`, `listAssignmentGroups` and `listConnectors` for names. Every response is
validated with the generated zod schemas through `callApi`. A failing section (for
example the neighbourhood) shows its own error with "Try again"; the rest of the drawer
stays usable (NFR-12).

## Public API: use only `import { … } from "../entities"`

| Export                                                                                      | Use                                                                                                                                                                          |
| ------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `<EntityLink entityId="user:msteiner" />`                                                   | Every entity mention. A real link (Enter, middle click, copy link work). Without children it loads and shows the display name; pass children when you already have the name. |
| `useOpenEntity()`                                                                           | `openEntity("device:laptop-zh-0412")` from code, for example a table row or a graph node.                                                                                    |
| `<EntityDrawerHost />`                                                                      | The overlay drawer. Mounted **once**, by the shell layout next to `<main>`.                                                                                                  |
| `ENTITY_SEARCH_PARAM`, `TRAIL_SEARCH_PARAM`, `withDrawer(search, id, trail?)`, `isEntityId` | For building links by hand: `<Link to="." search={(s) => withDrawer(s, id)}>`.                                                                                               |
| `<WorkItemLink ticketId="FW-REQ-31402" />`                                                 | Every linked work item (a request in a provenance, a parent, a child, an Approvals card). A real link that opens the side peek; children replace the id as the label.        |
| `useOpenPeek()`                                                                             | `openPeek("FW-REQ-31402")` from code, for example an Approvals card or the palette's Shift+Enter.                                                                            |
| `PEEK_SEARCH_PARAM`, `withPeek(search, id, trail?)`, `isWorkItemId`                         | For building peek links by hand: `<Link to="." search={(s) => withPeek(s, id)} resetScroll={false}>`.                                                                        |

### The drawer state is in the URL

- `?entity=<id>` opens the overlay drawer on top of the current page; other search
  params and the page underneath stay. `?entityTrail=["<id>", …]` is the back stack,
  oldest first, at most 20 entries. Both are validated against the contract's entity id
  pattern; invalid values are ignored.
- `/entities/$entityId` (linked from global search) shows the same panel as a page, with
  the back stack in `?entityTrail=`.

Where an `EntityLink` leads:

| Rendered                    | Leads to                                                            |
| --------------------------- | ------------------------------------------------------------------- |
| inside the overlay drawer   | same page, `?entity=<target>`, current entity pushed onto the trail |
| inside the entity page      | `/entities/<target>`, current entity pushed onto the trail          |
| anywhere else, host mounted | same page, `?entity=<target>`, empty trail                          |
| anywhere else, no host      | `/entities/<target>`                                                |

So mentions work today (they fall back to the entity page) and switch to the overlay
as soon as the shell mounts `<EntityDrawerHost />`.

## Side peek (RD-011, ADR 0020 U3)

A linked work item opens next to the case instead of leaving it: `?peek=<work item id>`
(for example `?peek=FW-REQ-31402`). The drawer host shows one thing at a time: opening an
entity closes the peek and opening a peek closes the entity (`withDrawer` and `withPeek`
both drop the other key). An entity wins if a hand-made URL carries both; a value that is
not a contract work item id is ignored and nothing is requested.

Where a `WorkItemLink` (and `useOpenPeek`) leads:

| Rendered                    | Leads to                                                                       |
| --------------------------- | ------------------------------------------------------------------------------ |
| inside the overlay drawer   | same page, `?peek=<id>`, current entity pushed onto the trail                  |
| inside the entity page      | `/tickets/<id>`, current entity pushed onto the trail ("Back to …" there)      |
| anywhere else, host mounted | same page, `?peek=<id>`, empty trail                                           |
| anywhere else, no host      | `/tickets/<id>` (also for an id that is not a work item id: the page refuses) |

What the peek shows, read only:

- **Header**: id, type, classification, the title (an `h2`, which names the peek), and the
  facts of the page's header (state, severity, SLA, team, assignee, source, affected user
  of a case). No workflow controls, no "Assign to me", no tag editing.
- **Summary strip** of a case (`SummaryStrip` of `src/ticket`). A term opens the page at
  that tab.
- **The first context section**: for a case its first context tab ("Endpoint"), framed
  by `SectionFrame` as on the page; for every other type its details (`OverviewPanel`:
  description, facts, request progress).
- **Toolbar**: "Back to <entity>" when it was opened from the drawer, "Open the page"
  (`/tickets/<id>` with the trail, so the page offers "Back to Rule #88 …" too), and the
  close control in the green title bar.

The same calls and checks as the page: `getTicket` first, `getTicketContext` only once
the ticket answered, with the ticket view's query options (so the caches are shared). A
403 or 404 shows the page's refusal word for word ("Work item not found", "… does not
exist or you have no access to it.") and no "Open the page". Masked client data stays
masked: the title, the description and the facts go through the ticket view's
placeholders, and the marker is never sent to the markdown preview.

Back closes the peek (opening it was a navigation). Escape or the close control close it
and return focus to what opened the overlay; the page underneath is never re-rendered
from scratch, so its tab, its scroll position and its list position stay (`resetScroll`
is off for every drawer and peek navigation). A plain key typed in the peek stays in the
peek: the ticket page's `a` (assign) and `1`–`9` (tabs) do not act on the case beneath.

```tsx
import { useOpenPeek, WorkItemLink } from "../entities";

<WorkItemLink ticketId={approval.subjectId} />;                // a link
const openPeek = useOpenPeek();
<Button onClick={() => openPeek(approval.subjectId)}>…</Button>; // from code
```

## Keyboard and accessibility

- Opening the drawer or stepping to another entity moves focus to its title.
- The overlay is a labelled `complementary` landmark (`<aside>`); it is not modal, so the
  page stays usable. Escape or the close button closes it and returns focus to the link
  that opened it (or the main area).
- The back link ("Back to Rule #88 …") comes first in the drawer's tab order.
- An approver link is described by the approval comment (`aria-describedby`), so
  "M. Steiner" is announced together with "Finance staff only, until FSSO is live."
- The drawer heading is an `h2` in the overlay and the `h1` on the entity page; section
  headings follow without skipping levels.
- Layout: docked right below the top bar, `min(32rem, 100%)` wide at 1280px; full width
  below `64rem` (400px). Long ids wrap.
- Dates are formatted in `Europe/Zurich`, so every reader sees the same day.

## Fields

`FieldValue.tsx` renders the entity's `attributes` readably:

- **Labels** from the catalog (`entities.field.<key>`, for example `hits90d` -> "Hits (90
  days)"), else the key humanised (`osVersion` -> "OS version"; `humanize` of
  `src/actions/params.ts`).
- **Values**: ISO times in `Europe/Zurich` ("Oct 27, 2026, 8:31 AM", with a `<time>`),
  dates, numbers in the reader's locale, Yes/No, lists as "a, b". Entity ids
  (`zone:office-clients`) become `EntityLink`s with the display name; user ids under keys
  such as `dataOwnerId`, `userId`, `loggedOnUser` become links to `user:<id>` and show the
  person's name instead of the login; work item IDs link to the work item (keeping the
  trail). Objects are nested lists (two levels, then compact JSON); `{ name, network }`
  reads "Office-Clients-Net (192.0.2.0/24)". Everything is text, never HTML.
- **Masked attributes** (AN-109): an attribute path the entity's `maskedFields` names
  (`attributes.push.pushedAt` is `push.pushedAt`) shows the CID placeholder, nested ones
  too, decided from that list only: a withheld time is `null` and never reads as empty, and
  a text equal to the marker is text. Per-kind views get the list as `maskedFields`.

## Views per kind

`views.tsx` mounts the per-kind views of other features (`src/<feature>/entityViews.tsx`,
see "Convention: entity views per kind" in `apps/web/README.md`) between "Sources" and
"Fields", each in its own error boundary (`ViewBoundary.tsx`). Today: services and service
instances (KN-022, `src/inventory/`).

## Provenance

For `firewall_rule`, `group` and `share`: request ticket (a `WorkItemLink`: in the
overlay it opens the side peek with the entity trail `?entityTrail=[…, <this entity>]`;
on the entity page it leads to `/tickets/$ticketId` with that trail. The peek's "Open the
page" keeps the trail too, and the ticket page then shows a "Back to Rule #88 …" link,
rendered by `EntityDrawerHost` while no drawer is open, which reopens the rule's drawer
with the rest of the trail),
reason, business owner (as an entity link to `user:<id>`), technical owner group, next
review and the approvals with step, decision, approver and comment. No request ticket
shows "needs recertification"; a 404 shows "No provenance is recorded". A reason or next
review the provenance's `maskedFields` names shows the CID placeholder (AN-109).

## Actions

Catalog actions whose `paramsSchema` has a `<kind>`, `<kind>Id` or `<kind>Ids` property
(`deviceIds` for devices; `rule…` also for firewall rules) are listed with risk class,
connector and dry-run support. They run from a ticket (VS-035), which records why.

## Tests

- `keyboard.test.tsx`: acceptance, keyboard only: rule #88, FW-REQ-31402, M. Steiner's
  comment, on the entity page (from global search) and in the overlay (Escape returns
  focus); links without a host; `useOpenEntity`; the request through the peek to its page
  with the trail.
- `peek.test.tsx` (RD-011): incident → rule #88 → FW-REQ-31402 in the peek, keyboard only;
  Escape and Back return with tab, scroll and focus; keys stay in the peek; a case's
  summary strip and first section; the page's refusal for 403 and 404 with the same
  calls; masked fields; `useOpenPeek` and `WorkItemLink` with and without a host; the
  offline accessibility checks in light and dark; catalog strings.
- `drawer.test.tsx`: panel content, provenance variants, degraded sections, invalid and
  unknown ids, schema rejection, path encoding, back stack, layout CSS.
- `units.test.ts`, `i18n.test.tsx`: URL state, grouping, action matching, formatting,
  catalog-only strings.
- `fields.test.tsx`: field labels and readable values (times, numbers, links with display
  names, nested objects).
- `views.test.tsx`: per-kind views (placement, props, kind filter, error boundary,
  registry validation and discovery).
- `maskedRecord.test.tsx` (AN-109): a masked change record's fields (nested ones too) and
  its provenance's reason and next review show the placeholder from `maskedFields`; a
  cleared reader's values, and a text equal to the marker, show as they are.
- `test/graph.ts` serves a small demo graph, because the contract fixtures answer every
  entity id with the same entity; `test/workItems.ts` serves FW-REQ-31402 next to the
  incident story of `src/ticket`.
