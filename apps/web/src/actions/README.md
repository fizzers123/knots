# Actions and approvals UI (`src/actions/`, VS-035, UX-WP2)

Next steps on the ticket page (suggested actions, the whole catalog), the action runner
with dry run and confirmation (NFR-16), four-eyes approval requests and the Approvals
inbox (NFR-05). The API enforces every rule again; the UI only refuses to offer what the
server would reject.

| File                                    | Contents                                                                                  |
| --------------------------------------- | ----------------------------------------------------------------------------------------- |
| `index.ts`                              | Public API: `ActionPanel`, `ApprovalsPage`, `approvalsPath`, `useApprovalInboxCount`, ... |
| `ticketSlots.tsx`                       | Ticket page slots: decision panel and next steps, recent runs                             |
| `ActionPanel.tsx`                       | Suggested actions as buttons, "All actions…", one runner at a time in a side sheet        |
| `ActionCatalog.tsx`                     | The whole catalog: searchable, grouped by capability, keyboard friendly                   |
| `Sheet.tsx`                             | Modal side sheet (focus in, Tab wraps, Escape closes, focus returns)                      |
| `ActionRunner.tsx`                      | Params form, dry-run preview with target names, confirmation, run or approval request     |
| `params.ts`, `labels.ts`                | `paramsSchema` (flat JSON Schema) to form fields and back; labels, help, enum values      |
| `ApprovalsPage.tsx`, `ApprovalCard.tsx` | `/approvals` inbox, one card per request with inline Approve / Reject                     |
| `OwnRequestItem.tsx`                    | The caller's own pending steps, read only                                                 |
| `policy.ts`                             | Pure rules: confirmation, four-eyes, blast radius, who may decide, notes, idempotency     |
| `queries.ts`                            | Query options and calls, all validated with the generated zod schemas                     |
| `messages.ts`                           | `actions.*` strings                                                                       |

## On the ticket page (`ticketSlots.tsx`)

- `rail.suggestedActions` ("Next steps" card, first in the rail; replaces the default):
  1. **Your decision is needed** (`actions.decision`, order -10): the approvals inbox item
     for this work item, if `listApprovalInbox` lists one for the caller, as the same card
     as on the Approvals page (Approve / Reject inline). Nothing for anyone else.
  2. **Actions** (`actions.nextSteps`): the suggestions derived from the context
     (`suggestActions` of `src/ticket/suggestions.ts`) as buttons with title, risk class,
     four-eyes badge, reason and target count, then "All actions…". While the context
     loads or after it failed, only "All actions…" is shown. A 403 on the catalog says
     "Not available for your role."
- `rail.recentRuns` (`actions.recentRuns`): the "Recent runs" card, left out while the work
  item has no runs or the caller may not read them.

## Using the action panel elsewhere

```tsx
import { ActionPanel } from "../actions";

<ActionPanel
  ticketId={ticket.id}
  // optional: suggestions shown first, each opens the runner prefilled
  suggestions={[{ actionId: "endpoint.isolate", reason: t("..."), targetCount: 1, preset }]}
  // optional: prefill params per action id (also for actions picked from the catalog)
  presetParams={{ "endpoint.isolate": { deviceIds: ["device:laptop-zh-0412"] } }}
  capabilities={["orchestration", "identity"]} // optional, all by default
  headingLevel={2} // optional, the panel's heading level
  showHeading // optional, default true; without it the region is still named "Actions"
  showRuns // optional, default true: "Recent runs" below the buttons
/>;
```

The panel needs the app's `QueryClientProvider` and `I18nProvider` and no router context.
It loads `GET /actions`, `GET /connectors` (product names) and
`GET /tickets/{ticketId}/action-runs`, posts to `POST /tickets/{ticketId}/action-runs` and,
after a run, invalidates the runs and every approvals query (`["approvals", …]`).

## Rules

- **Nothing runs from a button.** A suggestion or catalog entry opens the runner in a side
  sheet, prefilled; the analyst reviews the parameters first.
- **Parameters**: string enums are selects preselecting their `default` (a required enum
  without default starts at "Choose…"); `anyOf: [X, null]` is an optional X; other nested
  schemas make the action unstartable here. Labels: `actions.param.<actionId>.<name>`, then
  `actions.paramName.<name>`, then the schema's own title (not Pydantic's generated one),
  then the name humanised (`messageIds` -> "Message IDs"). Help:
  `actions.param.<actionId>.<name>.help`, then `actions.paramHelp.<name>`, then the schema's
  `description`. Enum values: `actions.paramValue.<name>.<value>`.
- **Connector names**: "Runs through Microsoft Defender for Office 365", from `listConnectors`.
- **Dry-run targets** show `targetDetails`: the entity's name, the mailbox owner of a mail
  ("Mailbox of Jana Meier") or the owner of a device, and always the entity id.
- **High and critical risk** (`needsConfirmation`): the final button stays disabled until
  a dry run (`dryRun: true`) of exactly the current params succeeded at the connector and
  the user ticks "I reviewed the N targets". Changing any param (a select too) invalidates
  the preview and the tick. Without `supportsDryRun`, or a dry run with no targets, the
  action cannot be started at all. The hint next to the disabled button says why.
- **Four-eyes** (`needsApproval`): medium and above, or more targets than
  `blastRadiusLimit`. The button reads "Request approval".
- **Idempotency keys**: every dry run gets a fresh key; the real run reuses its key when the
  same params are retried after an error, so a retry never runs twice (NFR-12).

## Approvals inbox (`/approvals`)

`approvalsPath` is registered in `routes.tsx`. The shell's "Approvals" menu entry shows
`useApprovalInboxCount(enabled)`: the number of requests waiting for the caller (`total`,
else the items listed), or undefined while loading, on error or when not enabled. The
sidebar enables it only for those the entry is shown to (`showsApprovals`), so a platform
admin's shell never asks for the inbox. The menu, the home page tile
(`approvalInboxQueryOptions`, re-exported by `src/shell/queries.ts`), this page and the
ticket page's decision panel share one query (`["approvals", "inbox"]`, limit
`INBOX_LIMIT`), which every decision invalidates.

- **Workstation layout (RD-022, ADR 0020).** The page header reads "My work › Approvals"
  (the breadcrumb follows the sidebar group), then the window "Waiting for a decision"
  (`approvals.inbox`, region of the same name) with the count and one small window per
  request, then the window "Your requests" (`approvals.mine`). Both windows collapse and
  open over the page; neither can be hidden (U2). Each card is an `article` with a grey
  title bar naming the work item type and "Step x of y", and the details in the well.
- **The side peek (RD-011).** A card's work item id is a `WorkItemLink`
  (`<ApprovalCard link="peek" />`): it opens the work item read only in the side peek
  over the inbox (`/approvals?peek=<id>`). The inbox stays mounted underneath, so its
  scroll position, a half-typed note and the focus survive Escape and Back. The caller's
  own requests link their work items the same way. The ticket page's decision panel keeps
  `link="page"` (the default): it already shows that work item.
- One card per `ApprovalInboxItem` (`listApprovalInbox`, the server decides what the
  caller may decide now): work item type, risk class, "Step x of y", ID and title
  (CID-masked by the server: the placeholder where the item's `maskedFields` names it, as
  for the person it is for, the request and the SoD conflicts it withholds, AN-083),
  requested by and for whom (display names), when, the
  entitlement, firewall rule (source, destination, service, environment, validity), action
  (title and target count) or access (role and target), the four-eyes rule in words, SoD
  conflicts, and every step with who decided it and when (the placeholder for when where
  the item's `maskedFields` names `steps.decidedAt`, AN-105, `maskedTimes.test.tsx`).
- **Approve and Reject inline**, one click. A rejection always needs a note; approving
  high or critical risk needs one too (`noteRequired`). Request tickets are decided with
  `decideTicket`, action runs and access sessions with `decideApproval` and the inbox's
  `approvalId`. A `401 step_up_required` offers "Verify with MFA" back to this page.
- **Never one's own request** (`decisionBlock`, defence in depth): no buttons when the
  caller requested it, the access is for them, they decided an earlier step, or `GET /me`
  failed (deny by default). The caller's own pending steps (`listApprovals`) are listed
  under "Your requests", read only.
- After a decision: every approvals query, the work item, its runs and its activity feed
  are refetched; the outcome is announced in a `role="status"` region.

## Accessibility and layout

- The runner and the catalog open in a modal side sheet (`role="dialog"`, `aria-modal`):
  focus moves to the runner's heading or the catalog's search, Tab stays inside, Escape or
  the close button closes it and focus returns to the button that opened it. The runner
  keeps its `region` "Run: <action>" inside the dialog.
- Catalog: Enter in the search opens the first match, arrow keys move between actions.
- Results, dry-run progress and decisions use `role="status"`; errors use `role="alert"`.
- Window chrome (RD-022): the sheet is a window with the solid green title bar of the
  active window (icon, the action or "Actions", and the close control "Close"); it sits
  below the top bar, like the entity drawer. The ticket page's "Recent runs" is the
  window `ticket.recent-runs` (`RunList bare` inside, so the region has one heading).
  Risk classes are the kit's `Severity` (dot plus "High risk"), four-eyes and run states
  are `Chip`s, a dry run is a dashed box chip.
- Below 40rem details stack, buttons span the width and the sheet is full width. Buttons
  are at least 44px high.

## Tests

`policy.test.ts`, `params.test.ts` (enums, defaults, optional fields, labels),
`ActionPanel.test.tsx` (suggestions, catalog search and keys, one-click guard, stale
preview, target names, no dry-run support, blast radius, idempotent retry, keyboard and
focus trap, i18n), `ApprovalsPage.test.tsx` (cards, both decision endpoints, notes,
step-up, own requests, deny by default, i18n, both themes; RD-022: page header, windows,
the peek with the list mounted underneath through Escape and Back), `ticketSlots.test.tsx` (decision
panel, next steps, recent runs card, sheet a11y in both themes) and `layout.test.ts`. Run
them with `pnpm --filter @vibesoar/web exec vitest run src/actions`.
