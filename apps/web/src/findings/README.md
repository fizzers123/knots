# Findings (`src/findings/`, KN-026)

The finding panel on a finding (`SEC-FND`), mounted on the ticket page through
`ticketSlots.tsx` (slot `main.afterContext`, order -10). Nothing for other types.

| Part | Operation |
|---|---|
| Details | `getFindingDetails` (`404`: not recorded yet) |
| Edit | `updateFindingDetails` |

## Behaviour

- Shows source (internal audit, external audit, penetration test, regulator), authority
  (regulator only), reference, remediation owner (entity link), the remediation **due date
  with a due clock** (amber within 14 days, red when overdue, stopped once verified or closed;
  a note in `risk_accepted`) and the evidence links (work items and entities are links, event
  IDs stay text).
- **Edit finding** (`mayWork`, not verified or closed): reference, remediation owner, due date
  and evidence rows. Only changed fields are sent; source and authority are fixed. Errors:
  `409 finding_closed`, `409 details_missing`, `422` (owner not an active user).

## Shared with the other KN-026 views

| File | Content |
|---|---|
| `sharedApi.ts` | `callApiDetailed` / `DetailedApiError` (vetted `allowedNextStates` and `fields` from error details, never response text), `mayWork` (mirrors `ticket.update`/`ticket.transition`, including `soc_lead`), id patterns, types |
| `shared.tsx` | `Heading`, `DateTime`, `DueClock` (whole minutes, cut off), `useNow`, `TicketRef`, `UserRef`, `RefLink`, `Loading`, `LoadError`, datetime-local helpers |
| `shared.module.css` | `workPanel` (the work item panels), facts list, sunken fields; `panel`, `badgeWarning`, `badgeNeutral`, `button` and `primary` only for the shift handover page (tokens only) |
| `test/helpers.ts` | `serveMe`, `serveTicket`, `capture`, `apiError`, fixed clock |
| `a11y.test.tsx` | names, labels, ids, heading order of all five views with their forms open |

The queries of the panels live under the ticket page's prefix `["ticket", id]`, so the page's
own mutations (state changes) refresh them; writes also refresh the activity feed.

Strings: `messages.ts` (`findings.*`, shared ones `findings.shared.*`). Tests: `findings.test.tsx`.

## Needed outside this folder

- `ticket/format.tsx` and `ticket/messages.ts` (VS-032) have no labels for the new types and
  states (`security_report`, `triage`, `converted`, `assessing`, `applicable`, …), so the
  ticket header shows the raw values; the panels label their own states.

## Look (RD-028, Workstation)

The panel is a raised Workstation panel (`workPanel` plus `bevelRaised`); the due clock is the UI
kit's `Chip` (overdue danger, within the warning window warning, otherwise success, a stopped
clock neutral) inside the `due-clock` wrapper; the buttons are the kit's `Button`; fields are
sunken (the bevel tokens of `bevelSunken`).
