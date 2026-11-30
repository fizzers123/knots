# Work item lists (`src/queues/`, VS-031, KN-020, RD-020)

Registers `/queues/$queueId` (linked from the sidebar) and shows the work items of one
queue as a sortable, filterable table: "Assigned to me", "My approvals", the personal
queues "Involving me", "Requested by me" and "Watching", and every team queue from
`GET /queues`. Each queue is read from its own endpoint, `GET /queues/{id}/tickets`,
with the filters and sort of `TicketQuery`.

| File                       | Contents                                                                                            |
| -------------------------- | --------------------------------------------------------------------------------------------------- |
| `routes.tsx`               | The route with `validateSearch`, discovered by the shell                                            |
| `QueuePage.tsx`            | Page header (breadcrumb, title, count), the "Work items" window: filters, View menu, table, paging  |
| `search.ts`                | The list view in the URL: parse, validate (generated zod schemas), write, API query                 |
| `FilterBar.tsx`            | Open / Closed / All, type, SLA status, state, priority, team, classification, assignee, text search |
| `QuickViews.tsx`           | Quick views as raised toggle buttons ("High+ incidents by SLA", "SLA breached", "SLA at risk")      |
| `AssignDialog.tsx`         | "Take over …?": asked before "Assign to me" moves a colleague's work item                           |
| `ViewMenu.tsx`             | Sort select, optional columns, density                                                              |
| `Disclosure.tsx`           | Button plus panel (WAI-ARIA disclosure) used by every menu; `floating` for the row menus            |
| `WorkItemTable.tsx`        | The kit's `DataTable`: header with sort buttons and `aria-sort`, rows, arrow keys, list context     |
| `listLocation.ts`          | The list's own location, kept while the router navigates away (back to the list, GP-002)            |
| `TicketRow.tsx`            | One row: the visible columns (kit `Chip`, `Severity`, `Classification`), SLA badge, the row menu    |
| `columns.ts`               | Column ids, defaults per screen width, which columns the API can sort by (all but classification)   |
| `viewPrefs.ts`             | Columns and density per viewer in `localStorage` (`vibesoar.queues.view`)                           |
| `DecisionDialog.tsx`       | Modal confirmation for approve and reject (`POST /tickets/{id}/decision`)                           |
| `SlaBadge.tsx`, `sla.ts`   | One badge per work item from its SLA clocks: breached, due within 60 min, due at, met, none         |
| `permissions.ts`           | Which actions the UI offers (see below)                                                             |
| `queries.ts`               | Query options (`["me"]`, `["queues", id, "tickets", params]`, teams, workflows), mutations          |
| `labels.ts`, `messages.ts` | Catalog labels for types, priorities, states and classifications; all strings                       |

## The page (RD-020, ADR 0020 U1 to U3)

- **Page header** (the kit's `PageHeader`): the breadcrumb follows the sidebar. A team queue
  sits under its topic heading (`Queue.topic`, `t("shell.topic.<topic>")`), a personal queue
  under "My work" (`shell.nav.myWork`); the queue is the current page (`aria-current`). The
  title is the queue's name (the page's only `h1`, also the focus target after a dialog);
  the count ("7 work items", "1 of 7 work items") is the line under it.
- **One window**, "Work items" (`queues.list`, icon `queue`, the sort as its note): the
  filter bar, the View menu, the quick views, the table, "Showing n of total" and "Load
  more work items". It can be collapsed (`_`) or opened over the page (`□`); it is never
  hideable (U2: work is never hidden).
- **Quick views** are the kit's raised `Button`s with `pressed`, in a group named "Quick
  views" with its visible label.
- **The table** is the kit's `DataTable` with `stack`: a named region ("Work items in
  SOC L2", the caption) that a keyboard can reach and that scrolls sideways, so the last
  column is never cut off; one card per row on phones. The row actions ("⋯") stay pinned at
  the right edge on a raised rail while the table scrolls, and their menu floats over the
  page (`Disclosure floating`), so the scroll box never cuts it off. Dates wrap between day
  and time so Updated and Due fit beside the title.
- **CID (AN-083).** A row's title, and each column whose field the row's `maskedFields`
  names (priority, team, assignee, updated, due, SLA, tags), show the placeholder "Client
  data masked" (`isMasked`), never the value sent; the tooltip says so too. The assign and
  decide dialogs do the same. A real title that reads like the marker is text
  (`masked.test.tsx`).
- **Status never by colour alone**: state is a `Chip`, priority a `Severity` (dot plus the
  word), classification a named `Classification` pill. The words are the list's own
  catalog labels, so the cells read as before ("Critical", "Contained", "Breached").

## The view lives in the URL

Filters and sort are search params, so a view can be shared, bookmarked and reloaded:

```
/queues/soc-l2?status=all&type=incident,vulnerability&priority=high,critical&sort=dueAt&order=asc
```

| Param                                         | API parameter                    | Notes                                                                         |
| --------------------------------------------- | -------------------------------- | ----------------------------------------------------------------------------- |
| `status`                                      | `status`                         | `open` (default, left out), `closed`, `all`                                   |
| `type`, `state`, `priority`, `classification` | same, multi-value                | comma separated in the URL                                                    |
| `sla`                                         | `slaStatus`, multi-value         | `breached`, `at_risk` (`ok` by link only)                                     |
| `team`                                        | `assignmentGroupId`, multi-value | glossary term "team"                                                          |
| `assignee`                                    | `assigneeId`                     | not offered on "Assigned to me"                                               |
| `q`                                           | `q`                              | ID and title, 2 to 200 characters, sent 300 ms after typing stops or on Enter |
| `sort`, `order`                               | same                             | default `createdAt` / `desc`, left out                                        |
| `tag`, `excludeTag`                           | same, multi-value                | "Tags: any of" and "Tags: none of" (LV-021); a tag is never in both           |
| `testing=show`                                | `includeTesting=true`            | "Show test items", off by default; `testing` only as `tag` while it is on     |

- Every value is checked against the generated zod schema of `listQueueTickets`
  (`schemas.ListQueueTicketsQueryParams`); an unknown type, a bad state slug, a sort
  the API does not know or a too short search is dropped and never sent.
- Defaults are left out, so `/queues/mine` stays exactly that.
- Other params pass through: the entity drawer's `?entity=` stays open while filtering.
- The filters and sort are part of the query key: each view pages with its own cursor
  ("Load more work items", 50 per page). While a new view loads, the previous rows
  stay visible (`aria-busy` on the table) so focus and scroll do not jump.
- "Closed" means closed by the workflow (`closedAt` set, the workflow's `closedStates`),
  which the API decides; the UI only passes `status`.

## Tags and test items (LV-021, LIVE L12)

- **Tag column** (`tags`, on by default, not sortable): the chips of `src/tags/` with the
  catalog's labels (`listTags`, only for roles with `tag.read`; without it the IDs or the
  built-in names of system tags show).
- **Filters** "Tags: any of" (the team tags, `migrated-history`, and `testing` while test
  items are shown) and "Tags: none of" (team tags and `migrated-history`). Choosing a tag in
  one list removes it from the other; the API refuses the same tag in both and `tag=testing`
  without `includeTesting` (422), so `parseListSearch` drops those too.
- **"Show test items"** (a switch, off by default) writes `testing=show` and sends
  `includeTesting=true`. Work items tagged `testing` (canaries, scenario runs, rehearsals)
  then show with a striped edge and their "Test item" chip; the heading counts the view's
  total, since the queue's count leaves test items out. "Clear filters" and the quick
  views keep the switch: it is a view setting, not a filter.

## Columns, sort and density

- Columns: ID and title always; type, state, priority, team, assignee and SLA by default,
  plus Updated and Due from 1440 px (below that they would squeeze the title); created and
  classification on request. The View menu offers every column at any width. A sort the
  viewer chose always shows its column (`?sort=dueAt` shows Due on a laptop too).
- The title column keeps at least 18rem, wraps at word boundaries (never mid-word) and is
  clamped to two lines; the full title stays in the DOM (screen readers, the ID link's
  description) and in the tooltip.
- Sortable are the columns the API can sort by (`TicketSort`): every column except
  classification. SLA sorts by the next open SLA deadline (`slaDueAt`, nulls last). The
  header is a button; the sorted column carries `aria-sort`. A first click sorts dates
  newest first, due and SLA soonest first, priority most urgent first, text ascending; a
  second click reverses.
- The View menu also has a "Sort by" and "Order" select, which is the way to sort on
  narrow screens, where the header row is hidden.
- Columns and density (comfortable, compact) are kept per viewer in this browser's
  `localStorage` once changed (until then the defaults follow the screen width). Every access is wrapped in `try`/`catch`; blocked or malformed
  storage gives the defaults. Only column ids and the density are stored.

## Behaviour

- **Opening a work item.** The ID in every row is a link to `/tickets/$ticketId`, so Tab
  and Enter open it; a click anywhere else on the row does the same. Clicks on buttons
  in the row never navigate.
- **Back to the list, Previous and Next.** When a work item is opened from the table (a
  click or Enter on its ID link, a click elsewhere on the row, a middle click), the table
  remembers the list it shows (`rememberList` in `shell/browse.ts`): its caption, its exact
  URL with filters, sort, tags, "Show test items" and text search, and the IDs in their
  order. A list that is only looked at, sorted or filtered never replaces the list the
  person is browsing (RD-020); clicks on the row's buttons do not count. The work item page
  offers "← <list>", "n of total", Previous and Next (`[` `]`) from it
  (`ticket/BrowseNav.tsx`). The list's URL is its own location (`listLocation.ts`), not
  the router's: the router moves to the work item's URL as soon as the link is clicked,
  while the list stays rendered until the work item page is ready, so reading the router
  would remember the work item as "the list" and refetch the list with its empty search
  (GP-002, `browse.test.tsx`).
- **Keyboard.** In the table, Arrow Up and Down move focus to the ID link of the previous
  or next row, Home and End to the first and last; Enter opens. `j` and `k` do the same
  from anywhere on the page (the shell's shortcut registry, listed under `?`, ignored in
  fields and dialogs). The table is described by a hidden hint that says so.
- **Quick views.** Raised toggle buttons above the list set the URL's filters and sort in one click:
  "High+ incidents by SLA" (`type=incident&priority=high,critical&sort=slaDueAt&order=asc`),
  "SLA breached" and "SLA at risk". A pressed quick view clears its view again. Not shown on
  "Requested by me" (requester view without SLA) and "Waiting for my approval". An
  "Unassigned" chip needs an API filter for work items without an assignee, which
  `TicketQuery` does not have yet.
- **Screen readers.** A polite live region announces each new result once it arrived:
  "3 work items found. Sorted by Due, Ascending."
- **Counts.** The heading shows the queue's count from `GET /queues`, and "6 of 12 work
  items" while filters narrow the open list (the view's total under Closed or All); the
  footer shows "Showing n of total" for the loaded rows.
- **Empty, loading and error states.** Loading says so in a status; an empty view says
  why (no matches for the filters, with "Clear filters", or the queue's own message,
  for example "You have no open requests."); a `403`, `404`, `422` (a view the server
  rejects) or other error is an alert with "Try again". A response that fails the zod
  schema is an error, never data.
- **Team names and states** come from `GET /assignment-groups` and `GET /workflows`.
  Without them the list still works: the team column shows the id and the state filter
  offers only states from the URL.
- **Row actions** sit in a compact menu ("⋯", named "Actions: <ID>") at the end of the
  row. In "Waiting for my approval" Approve and Reject stay visible in the row: deciding
  is what that list is for.
- **Assign to me** (`POST /tickets/{id}/assignment` with `assigneeId` from `GET /me`):
  offered to `analyst_l1`, `analyst_l2` and `incident_responder` for work items of their
  own teams that are not closed and not already theirs. An unassigned work item is taken
  at once; a colleague's only after "Take over …? It is assigned to <name>." (Cancel has
  the focus, Escape keeps the assignment).
- **Approve and reject** (`decideTicket`): offered only for requests (all `FW-*`,
  `ACC-*` and `SVC-REQ`) in `waiting_for_approval`, to users with the `approver` role,
  and **never on the user's own request** (NFR-05): not when `requesterId` or
  `createdBy` is the user from `GET /me`, and not when the requester is unknown, as in
  `vibesoar_policy.four_eyes.is_party`. A rejection needs a reason; a `409` explains
  that the request is no longer waiting. In "Waiting for my approval" the same buttons are
  also offered to an `employee`: the line manager or service owner of a routed request
  (staff portal), whose step the API lists there only when it is theirs to decide.
- **Deny by default** (NFR-04): while `GET /me` is loading or failed, no action is
  offered. The API remains the authority; these rules only keep the UI honest.
- After a mutation, `["queues"]` is invalidated, which refreshes counts and every list.
- API text is rendered as text only.

## Layout and accessibility

From 48rem the list is a table with a hidden caption and column headers that scrolls
sideways inside its window; below that (for example at 400px) each row becomes a card with
labelled fields and the filter bar stacks. Focus is always visible (`:focus-visible` from `base.css`). Menus are
disclosures (`aria-expanded`, `aria-controls`), close with Escape and return focus to
their button. The status choice is a group of radios. The dialog is modal
(`aria-modal`), keeps focus inside, closes with Escape and returns focus to the button
that opened it, or to the heading after a decision. Status notices use `role="status"`.

## Tests

- `units.test.ts`: SLA summary, permissions incl. self-approval, queue ids, URL parsing
  and writing, API query, columns and sort order, stored view settings, message
  coverage, narrow layout CSS.
- `QueuePage.test.tsx`: rendering, every row opens its work item by click and keyboard,
  assign, approve, reject, own-request negatives, errors, i18n.
- `list.test.tsx`: SLA sort and filter, quick views, `j` and `k`; Open / Closed / All (closed items only under Closed and All), sort
  by header and View menu, filters, search, sort and filters surviving a reload,
  invalid params, paging per view, column and density settings (also with blocked
  storage), arrow keys, announcements, personal queues.
- `a11y.test.tsx`: names, labels, ids, headings, tabindex, caption, `aria-sort`,
  menus, the window's only `aria-expanded` control (its `_`) and the live region, in the
  light and the dark theme.
- `browse.test.tsx`: back to the list with its exact URL, Previous and Next, and the list
  context set only when a work item is opened (RD-020).
- `QueuePage.test.tsx` (RD-020): the breadcrumb per queue kind, the window, the
  `DataTable` region and the raised quick views.

## Kit workarounds (RD-020)

The kit's `PageHeader` renders the `h1` by id only and `DataTable` renders the `<table>`
itself. Until they take the props (reported as a contract change), `QueuePage.tsx` makes
the title focusable (`tabindex="-1"`) and `WorkItemTable.tsx` sets `aria-describedby`
(the keys hint), `aria-busy` and `data-density` on the table in a layout effect.

Shared test data lives in `test/fixtures.ts`; `serveQueue` applies the filters and sort
of the request like the API does.
