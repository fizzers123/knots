# Exceptions (`src/exceptions/`, KN-026)

The exception panel on a security exception (`SEC-EXC`), mounted on the ticket page through
`ticketSlots.tsx` (slot `main.afterContext`, order -10). Nothing for other types.

| Part | Operation |
|---|---|
| Details | `getExceptionDetails` (`404`: not recorded yet) |
| Edit, record | `updateExceptionDetails` |

## Behaviour

- Shows the risk owner (entity link), risk statement, compensating controls (with framework
  control IDs), requested and approved times, the **expiry clock** (amber within 30 days, red
  when overdue, stopped as Expired, Revoked or Rejected) and the **reminder** time (30 days
  before expiry, computed by the server) with "Expires within 30 days" once it is due, and the
  covered work items.
- **Record the accepted risk** (first update, `requested`/`assessing` without details) sends
  risk owner, statement, controls, expiry and covered items together (`409 details_missing`
  otherwise).
- **Edit**: only changed fields are sent. The expiry must lie in the future and at most 12
  months after approval (or after the request while not approved); checked before sending.
- **Locked fields** (states `approved`, `active`): risk statement and controls are disabled,
  the expiry may only move earlier, covered items may only be removed (no add field). A
  `409 approved_exception_locked` names the fields from `details.fields`.
- Final states (`rejected`, `expired`, `revoked`): no edit (`409 exception_closed` explained).
- Only `mayWork` callers can edit.

Strings: `messages.ts` (`exceptions.*`). Tests: `exceptions.test.tsx`.

## Look (RD-028, Workstation)

The panel is a raised Workstation panel (`workPanel` plus `bevelRaised`). The expiry clock and
"Reminder due" are the UI kit's `Chip`; control ids and covered work items are box chips; the
buttons are the kit's `Button` (Remove in the small size).
