# Shift handovers (`vibesoar_api.shifts`, KN-016)

The SOC's notes at the end of a shift: open cases, watch items and decisions. The next shift acknowledges the handover, which is audited.

## Routes (under `/api/v1`)

| Operation | Route | Notes |
|---|---|---|
| `listShiftHandovers` | `GET /shift-handovers?team=&cursor=&limit=` | Newest shift end first, keyset cursor. Only teams the caller may read; another team answers an empty page. `403` without any handover rule (employees, platform admins) |
| `createShiftHandover` | `POST /shift-handovers` | `notesMd` (rendered and sanitized into `html`) plus manual items. The shift has started and lasts at most 24 hours; manual items must be readable (`422`). Open cases are added automatically |
| `acknowledgeShiftHandover` | `POST /shift-handovers/{handoverId}/acknowledgement` | By someone of the team (or a SOC lead), never the author (`403 own_handover`), only once (`409 already_acknowledged`) |

## Open cases picked automatically

The team's work items the author can read that are not in a closed state of their workflow and are `high` or `critical`, or have an SLA clock that is breached or due within 4 hours after the end of the shift. Each becomes an `open_case` item with a note of priority, state and the clocks at risk, never ticket content.

## Authorization

`shift_handover.read|create|acknowledge` (`vibesoar_policy`): analysts for their own teams, SOC leads for every team, auditors read only. The table has no row level security, so every read is checked per team, and items whose work item the reader cannot read (row level security and `ticket.read`) are left out of the answer. The database also refuses an acknowledgement by the author.

## Events

`shift_handover.created` (`team`, `shiftStart`, `shiftEnd`, `openItemCount`, `autoPickedCount`, `ticketIds`) and `shift_handover.acknowledged` (`team`, `author`, `acknowledgedAt`), aggregate `shift_handover`: one audit record each. They belong to no work item, so there is no activity entry.

## Tests

`apps/api/tests/shifts/`.
