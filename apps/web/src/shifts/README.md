# Shift handovers (`src/shifts/`, KN-026)

`/shift-handovers?team=<team>` (`paths.ts`, registered in `routes.tsx`). KN-021 links it
from the menu; the shell has no constant for it yet, so `shiftRoutePaths.handovers` is the
source.

| Part          | Operation                                                    |
| ------------- | ------------------------------------------------------------ |
| List per team | `listShiftHandovers` (keyset cursor, "Load older handovers") |
| Write         | `createShiftHandover`, preview with `previewMarkdown`        |
| Acknowledge   | `acknowledgeShiftHandover`                                   |

## Behaviour

- **Teams**: analysts see their own teams, `soc_lead` and `auditor` every team; employees and
  platform admins are told they have no access. Without `?team=` the page opens on the
  caller's own team (a SOC lead in SOC L2 lands on SOC L2), else on the first readable one.
- **Handover card**: shift times, author, written time, the notes as server-sanitized `html`
  rendered with `MarkdownHtml` from `../activity` (DOMPurify again on the client; `notesMd` as
  text when `html` is empty), open items grouped as open cases (picked automatically), watch
  items and decisions with work item links, and the acknowledgement.
- **Acknowledge** shows for team members and SOC leads, never for the author ("You wrote this
  handover"), and only while not acknowledged. `403 own_handover` and
  `409 already_acknowledged` are explained and the list reloads.
- **Write handover** (analysts of the team, SOC leads): shift start and end (default the last
  8 hours; must have started, end after start, at most 24 hours), notes in `NotesEditor`
  (Write and Preview tabs; the preview is the server's rendering, sanitized again), manual
  watch items and decisions. After publishing, the open cases KNOTS picked automatically are
  listed. Bodies are checked with `schemas.CreateShiftHandoverBody`; `422` is explained.

## The Workstation look (RD-027)

- Page header "My work › Shift handovers"; its actions hold the team select and **Write
  handover** (primary, shown while the form is closed; focus returns to it when the form
  closes).
- Window "New handover" (`shifts.write`, note: the team) holds the form and, after
  publishing, the result. Its title is not "Write handover" on purpose: the window
  controls carry the title ("Collapse …"), and Playwright matches button names by
  substring, so the operators' `getByRole("button", { name: "Write handover" })` would find
  three buttons.
- Window "Past handovers" (`shifts.past`): one raised `article` card per handover, the
  "Not acknowledged yet" `Chip`, **Acknowledge handover** as the kit's primary `Button`.
- Nothing comes from `src/findings/shared.module.css` any more; `Shifts.module.css` has
  the page's own classes. The helpers `DateTime`, `TicketRef`, `UserRef`,
  `formatDateTime` and the datetime-local converters still come from `findings/shared.tsx`.

Strings: `messages.ts` (`shifts.*`). Tests: `shifts.test.tsx`.
