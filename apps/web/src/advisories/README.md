# Advisories (`src/advisories/`, KN-026)

The applicability view on an advisory (`SEC-ADV`), mounted on the ticket page through
`ticketSlots.tsx` (slot `main.afterContext`, order -10). Nothing for other types.

| Part | Operation |
|---|---|
| Result | `getAdvisoryApplicability` (`404`: not checked yet) |
| Run check | `checkAdvisoryApplicability` |
| Create hunts and vulnerabilities | `createAdvisoryChildren` |

## Behaviour

- The result shows the status (applicable, not applicable, unknown), when it was checked, the
  criteria, the matched services (AA IDs) and hosts (entity drawer links) and the message.
  `unknown` explains that nothing could be concluded (no inventory data, NFR-12).
- **Run check** stores a new result; it does not move the advisory. The analyst sets
  Applicable or Not applicable with the ticket's state control. Errors: `409 no_criteria`,
  `409 advisory_closed`, `503` (inventory unavailable).
- **Create hunts and vulnerabilities** is offered only in state `applicable`. The form starts
  with one threat hunt and one vulnerability (title from the advisory, its priority and team,
  all matched services; a field the advisory's `maskedFields` names starts empty or at its
  default, never the marker, AN-083, `masked.test.tsx`); rows can be added, edited and removed. `409 advisory_not_applicable`
  and `422` are explained; the created work items are linked. The children also appear in
  the rail's child list (the page's `["ticket", id]` queries are refetched).
- Only `mayWork` callers see the buttons.

Strings: `messages.ts` (`advisories.*`). Tests: `advisories.test.tsx`.

## Look (RD-028, Workstation)

The panel is a raised Workstation panel (`workPanel` plus `bevelRaised`). The result is the UI
kit's `Chip` (applicable danger, not applicable success, otherwise warning); criteria and
matched services are mono box chips; the buttons are the kit's `Button`.
