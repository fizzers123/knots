# compliance (VS-037)

Compliance views and the reporting card. **Decision support, not legal advice**: the
label is shown on every page and on the card. KNOTS suggests, a person decides, and
KNOTS never submits a report itself.

## Routes

| Path                                  | Page                                                                                                          | API                                              |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| `/compliance/frameworks` (sidebar)    | Frameworks with version, control count and coverage                                                           | `listControlFrameworks`                          |
| `/compliance/frameworks/$frameworkId` | Coverage, controls in scope (capabilities, evidence queries, covered or gap), controls outside scope          | `getControlFramework`                            |
| `/compliance/reporting` (sidebar)     | Reporting deadlines across tickets, earliest first, with countdown or met time; links to `/tickets/$ticketId` | `listReportingDeadlines`, `listReportingRegimes` |

### Page headers and windows (RD-023, ADR 0020 U1 and U3)

Every page has a `PageHeader` from `src/ui` whose breadcrumb follows the sidebar:

| Page                | Breadcrumb and title                                                     | Windows (`Window` id)                                                                                                                                        |
| ------------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Frameworks          | Compliance › **NIS2 measures**                                           | Frameworks (`compliance.frameworks`): per framework the link "Open {name}", version, control count and coverage                                              |
| One framework       | Compliance › NIS2 measures (link) › {framework name}; a "Version …" chip | Coverage (`compliance.coverage`), Controls in scope (`compliance.controls`, a `DataTable`, note "n of m covered"), Outside scope (`compliance.out-of-scope`) |
| Reporting deadlines | Compliance › Reporting deadlines                                         | Reporting clocks (`compliance.reporting-clocks`, a `DataTable`)                                                                                              |

- "NIS2 measures" is `frameworksPageLabel()` (`labels.ts`), the same rule as RD-003's
  sidebar: the first word of the name plus "measures" while exactly one framework exists,
  "Control frameworks" with none, two or more, or while the list loads. The page of one
  framework reads the list from the query cache it shares with the sidebar.
- The disclaimer sits in the page header. Windows fold and open over the page; none hides.
- The tables are kit `DataTable`s: a named, focusable region that scrolls sideways (the last
  column is never cut off), one card per row below 40 rem.
- **Reporting clocks** (`Countdown`, `MetAt` in `parts.tsx`, also used by the reporting
  card) have the kit's mono `SlaClock` look and its states in `data-clock`: `running`,
  `at_risk` (under 4 h, `SOON_MINUTES`, with ▲ and "(due soon)" for screen readers),
  `breached` ("Overdue by …") and `met` ("Met {time}"). They keep the minute words
  ("2 h 42 min left") because reporting deadlines are checked to the minute.
- **A clock that needs no notice** (AN-059, `notRequired.tsx`): a breach's data-subject
  clock with `notRequired` shows `NotRequired` in place of the countdown, on the Reporting
  deadlines page (after the open clocks), in Home's Reporting clocks, in the reporting card
  and on the breach page: `data-clock="not_required"`, "Not required", the decision ("No
  notice to the persons concerned is needed") or its ground, and the DPO who signed the
  revision off with the time. It is never a countdown, never overdue and never hidden;
  `reportingSummary` and the card's next deadline skip it. A clock met after its due time
  (a notice sent late) adds `MetLate` ("after the due time", `data-clock="met_late"`).
  Where the answer's `maskedFields` names the sign-off time (`deadlines.notRequired.decidedAt`
  on an obligation, `notRequired.decidedAt` on an overview item: the breach masks its dates
  for the reader, AN-110), `timeMasked` shows the CID placeholder (`CidPlaceholder`, "Client
  data masked") in place of the time; the decision, its ground, the DPO and the revision stay.
  Every caller passes `timeMasked` from `maskedFields`, never from a `null` time.

Coverage counts the in-scope controls that have at least one capability and one evidence
query (`coverage()` in `queries.ts`).

## Reporting card (for the ticket view)

```tsx
import { ReportingCard } from "../compliance";

<ReportingCard ticketId={ticket.id} headingLevel={2} />;
```

- `ticketId`: the ticket. `headingLevel` (2, 3 or 4, default 2): level of the card's
  heading; the regime and section headings follow below it.
- `compact` (default false, the ticket rail sets it): one row per regime with its status and
  the next open deadline (countdown); "Show details" (`aria-expanded`) opens the blocks below.
- A 403 or 404 on the obligations says "Not available for your role." instead of an error;
  other failures show the error with "Try again".
- Decisions and submissions made by the caller show the caller's display name (`getMe`);
  other people stay as their login (the obligation carries logins only).
- Renders one block per `ReportingObligation` (`listReportingObligations`), named from
  `listReportingRegimes`:
  - **Assessment**: status, the suggestion with its criteria and evidence links (ticket
    ids open `/tickets/…`, entity ids `/entities/…`), the human decision (who, when,
    rationale). "Record decision" / "Change decision" opens a form (applies, criteria,
    rationale required) for `decideReportingAssessment`.
  - **Deadlines**: every computed deadline with its due time, a countdown that ticks
    every 15 s, or the met time. A deadline without a known anchor says so. Each carries
    its kind (ADR 0028 PD5, AN-014): "Legal deadline" (`statutory`, the default the API
    leaves out of the JSON) or "Bank target" (`target`), in different words and tones
    (`DeadlineKindLabel`, `data-deadline-kind`); the compact row and the reporting
    deadlines page label them too.
  - **Mark as submitted** asks for the **reasons for the delay**, and requires them, when
    the chosen rule's legal deadline has passed at the submission time, for every regime
    (AN-051; `lateness.ts`, the server's rule: after the due time, on time at the due
    instant, not when an earlier submission met it). It decides from the time entered and
    the due time the server computed, never from the browser's clock; after a `422
    delay_reason_required` the field shows and stays for that rule (`useDelayReason`), and
    the obligation is fetched again. A reason of whitespace only is refused; a passed bank
    target asks for none.
  - Only when the assessment is `applies`: **Report draft** (`createReportDraft` for the
    chosen rule, editable textarea, CID notice, Copy) and **Submissions** with
    **Mark as submitted** (rule, time, authority reference) for `createReportSubmission`.
- Mutations put the returned obligation into the query cache and refetch the
  cross-ticket deadline list. The query options are exported from `index.ts` for reuse.
- A host that opens the card by itself while `reportingSummary().urgent` is true must keep
  it open once it is open: recording the submission that meets the urgent deadline ends the
  urgency, and a host that unmounts the card then hides the new submission (GP-005; the
  ticket rail's `ReportingDisclosure` latches it).
- Draft edits live in the component only; the contract has no endpoint to store a draft.

## Times (acceptance: "deadlines match the API to the minute")

The browser never computes a deadline. It formats the API timestamp with
`formatDateTime()` (date, 24-hour time to the minute, zone name, in the browser's time
zone; seconds are cut off, never rounded) and keeps the exact API value in
`<time dateTime>`. Countdowns are whole minutes (`remaining()`, cut off, so they never
show more time than is left). Tests run with a fixed clock (`vi.setSystemTime`) and pass
in any `TZ`.

## Copy

`copyText()` uses `navigator.clipboard.writeText`. If the API is missing (no secure
context) or refuses, it focuses and selects the draft text and the card says
"press Ctrl+C". Both paths are tested.

## Layout and accessibility

Wide tables are kit `DataTable`s (a focusable, labelled region that scrolls sideways;
one card per row below `40rem`); the card's deadline rows and forms stack below `40rem`. All controls are native elements with labels; status
messages use `role="status"`, errors `role="alert"`. Strings are in `messages.ts`.

## Known gap

Evidence queries are shown by id: the contract exposes neither their definition nor
their results, so they cannot link to live evidence yet (see the PR's "Contract change
needed").
