# Privileged access UI (`src/access/`, VS-036)

Just-in-time privileged access from inside a ticket: **Connect** activates a time-limited
role through PAM, the ticket is the justification and step-up MFA still applies (NFR-03).
The folder registers no route; the ticket page (VS-032), the device drawer (VS-033) and the
ticket rail import the components below from `src/access` (`index.ts`).

## Components

All of them need the shell's providers (`QueryClientProvider`, `I18nProvider`) and share one
`listAccessSessions` query per ticket, so a session started in the rail shows on the card too.

```tsx
import { AccessCard, ConnectControl, RailAccess } from "../access";

const target = { entityId: "device:fs-zh01", label: "FS-ZH01" }; // role is optional

// Ticket page: the access card, Connect per target and every session with its recording
<AccessCard ticketId="SEC-INC-48213" targets={[target]} headingLevel={2} />

// Device drawer: Connect for this device, then steps, countdown, extend and end
<ConnectControl ticketId="SEC-INC-48213" target={target} />

// Ticket rail: compact controls (no detail list) per target
<RailAccess ticketId="SEC-INC-48213" targets={[target]} />
```

| Export                                                                                | Use                                                                                                                                                                                                              |
| ------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AccessCard`                                                                          | Ticket card: intro, Connect per target (`showSession={false}`), session list newest first with status, account, role, method, PAM, times, end reason and recording reference (`recordingRef`, or "No recording") |
| `ConnectControl`                                                                      | One target. Props: `ticketId`, `target` (`AccessTarget`), `compact`, `showSession` (default true)                                                                                                                |
| `RailAccess`                                                                          | `ConnectControl compact` for each target under an "Access" heading                                                                                                                                               |
| `useAccessSessions(ticketId)`, `accessSessionsQueryOptions`, `accessSessionsQueryKey` | The shared query, validated with `schemas.ListAccessSessionsResponse`                                                                                                                                            |
| `invalidateAccessSessions(queryClient, ticketId)`                                     | Call after a ticket transition so the card updates at once instead of at the next poll                                                                                                                           |
| `AccessPollingProvider`                                                               | Overrides the poll intervals (tests use 40 ms)                                                                                                                                                                   |

## Flow

1. **Justification**: the ticket (always done).
2. **Step-up MFA**: Connect calls `createAccessSession`. If the API answers
   `401 step_up_required`, the prompt "Confirm with MFA" appears, focus moves to its
   "Verify with MFA" link and **nothing else happens**: no retry, no role activation. The
   link goes to `details.stepUpUrl` (only a same-origin `/api/v1/auth/<name>` path is
   accepted, otherwise `/api/v1/auth/step-up`) with `returnTo` set to the current page; back
   from the IdP the user presses Connect again. Extend works the same way.
3. **Approval**, if the risk class requires it (`waiting_for_approval`; `rejected` fails it).
4. **Role activation** in the PAM provider (`activating`).
5. **Session open and recorded** (`active`): countdown to `expiresAt` (`role="timer"`, red in
   the last 5 minutes, refetch on expiry), extend by 15, 30, 60 or 120 minutes within the
   4 hour maximum from `startedAt` (`MAX_SESSION_MINUTES`), and End session.

The step list is an `<ol>` whose current step carries `aria-current="step"` and a visually
hidden state ("done", "in progress", "action needed", "failed", "not started"). The status
badge is a polite live region, so status changes are announced.

## Live updates

`listAccessSessions` polls every 2 s while a session waits for approval or activates, every
10 s while one is active, and not at all otherwise. Resolving the ticket ends its sessions on
the server (`endReason: ticket_resolved`); the next poll turns the card to "Ended, Ticket
resolved" without a reload, and Connect is hidden because the ticket no longer justifies a
session. Mutations write the returned session into the cache, then refetch.

## Errors and security

- Every response is validated with the generated zod schemas (`callApi`). Error messages
  come from the catalog by status (409 conflict, 403 forbidden, otherwise generic), never
  from the response. Sessions the caller may not list (403, 404) show "Not available for
  your role." instead of an error; the ticket rail leaves the card out then.
- API text (account, role, recording reference) is rendered as text only.

## Look (RD-028, Workstation)

The card has no frame of its own: the work item page puts it in its rail window (RD-021).
Each session is a raised card (`bevelRaised`), the active one with the success edge on the
left; the status is the UI kit's `Chip` inside the polite live region; Connect, Extend, End
session and Cancel are the kit's `Button` (End session in the danger ink); the step-up link
uses `buttonClassName("primary")`; the step-up prompt is a note in the well with the high
edge. Names, roles and texts are unchanged.

## Tests

`access.test.tsx` (MSW: step-up prompt before activation, live progress, ticket resolution
turning the card to ended, extend, end, extend step-up, 4 hour cap, rail, catalog-only text,
named controls), `sessions.test.ts` (steps, polling, countdown, extension limits, step-up
URL vetting) and `layout.test.ts` (wrapping rules for 400px). Helpers in `test/`.
