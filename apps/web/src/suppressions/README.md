# Suppressions (`src/suppressions/`, FT-030 step 2c, ADR 0025)

The SOC's suppressions in the web app: "Suppress similar" on a signal and in a work item,
the suppression page, the list with the SOC lead's kill switch, and the signal view. The
API decides every rule again (`vibesoar_api.suppressions`); the UI only refuses to offer
what the floors in code always refuse, and shows every refusal in the bank's words
(`suppressions.refusal.<code>`, one string per `SuppressionRefusalReason`).

| Path                           | Page                                                                                                                                                           |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/signals`                     | The signals, newest first, filtered by disposition, source and `?suppressionId=` (`GET /signals?suppressionId=`)                                               |
| `/signals/$signalId`           | One signal: its facts, "Suppressed by SUP-n until …" and "Suppress similar"                                                                                    |
| `/suppressions`                | The suppressions the caller reads, by state; "Suspend all suppressions" for SOC leads                                                                          |
| `/suppressions/$suppressionId` | One suppression: details, revisions with their decisions, matches per day, the newest matches with "Flag as relevant", and withdraw, end, renew and the review |

**The sidebar** (FT-092, `menu.ts`, called by `src/home/menu.ts`): My work lists **Signals** for `signal.read` (analysts, incident responders, SOC leads, approvers and internal audit: the latter two read the signals of the work items they read) and **Suppressions** for `suppression.read` (analysts, incident responders, SOC leads, internal audit), after Shift handovers. Employees and platform admins get neither. The mirror of the policy is `src/home/policy.ts`, checked against the golden snapshot by `policy.test.ts`.

On the ticket page (`ticketSlots.tsx`, slot `main.afterContext`):

- **Suppressions** (incidents, threat hunts, problems; for the roles that read
  suppressions): the work item's signals (`listSignals?ticketId=`), each with "Suppress
  similar" and this work item offered as the home, and the suppressions set from it
  (`listSuppressions?ticketId=`);
- **Suppressed signals on these entities** (incidents, only when there are some):
  `getSuppressionContext`, one line per suppression and entity, "24 signals on
  ip:198.51.100.110 were suppressed by SUP-1". A 404 renders nothing (FT-092): the API
  answers it to a reader of a `cid` incident who sees it only masked (NFR-07); any other
  failure says "Suppressed signals could not be loaded." (NFR-12).

The approvals inbox (`src/actions/`) shows a suppression step with its scope in counts,
the preview's count and a link to the page, and decides it with `decideSuppression`,
bound to the revision, scope hash and preview hash it showed.

## "Suppress similar" (`SuppressDialog.tsx`, `scope.ts`)

- **Disabled** for a `high` or `critical` signal (`severity_not_suppressible`), a reported
  mail or portal report, a staff report or DLP hit, and a `cid` signal; the reason is
  next to the button.
- **Prefilled** from the signal: source, kind and severity; the title's signature as a
  prefix (`tcp_port_scan`) or else the exact title; the signal's entities with the first
  one ticked. Entities can be ticked, unticked and added by id.
- **The home**: this work item (if it is an incident, threat hunt or problem), an existing
  work item by id, or a new problem ticket in the caller's first detection or UEBA team
  (created on request; FT-092: the first team alone could be Malware Analysis, which the
  API refuses as a home).
- **Preview** (`previewSuppression` with the expiry): the matches of the last 30 days per
  day and disposition, the upper-bound note when the stored signals lack a key
  (`uncheckedKeys`), truncation, skipped canaries, the approval steps and the refusals.
- **Request** only after a preview of exactly the current inputs without refusals and with a
  valid reason (20 to 500 characters, sent as one line). It hides nothing until approved.

## The kill switch (NFR-16)

A SOC lead types the reason and clicks "Suspend all…": a dry run
(`suspendAllSuppressions` with `dryRun: true`, which writes nothing) names every active
suppression; the confirmation says how many and which, and only "Suspend them" suspends.

## Tests

`scope.test.ts` (the floors, the prefill, the text rules, who may do what) and
`suppressions.test.tsx` (the dialog with its preview, steps and refusals, the disabled
button, the review with its note, the flag, the suspend-all confirmation, the inbox row and
the incident's context lines, nothing on its 404 and "unavailable" on another error),
against MSW. The e2e spec `e2e/tests/21-suppressions.spec.ts` covers S9 on a live stack,
and since FT-092 the SOC lead step of a 30-day request (K. Zimmermann), renew, withdraw,
the downgrade outcome, the flag and suspend-all with its dry run.
