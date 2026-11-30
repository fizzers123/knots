# Security report triage (`src/reports/`, KN-026)

The triage view on a security report (`SEC-RPT`), mounted on the ticket page through
`ticketSlots.tsx` (slot `main.afterContext`, order -20: the first panel after the context,
before the affected hosts and the activity feed). It renders nothing for other work item
types.

| Part                | Operation                                                          |
| ------------------- | ------------------------------------------------------------------ |
| Convert to incident | `convertSecurityReport` (`POST /security-reports/{id}/conversion`) |
| Close with reason   | `closeSecurityReport` (`POST /security-reports/{id}/closure`)      |

## Behaviour

- **Convert** prefills the incident from the report; a title, priority or team the
  report's `maskedFields` names starts empty or at its default, never the marker (AN-083,
  `masked.test.tsx`).
- Workflow `new -> triage -> converted | closed`, `new -> closed`. **Convert** and **Close
  with reason** are both offered in `new` and `triage`. A converted report links its case
  (`parentId`); a closed one says the requester was told the outcome. The generic state
  control never offers `converted` or `closed` for a report (`src/ticket/workflow.ts`).
- **From `new` in one form** (`prepareReport`): on submit the panel first assigns the
  report to the caller when nobody has it (`assignTicket`), then, to convert, moves it to
  `triage` (`transitionTicket`), then converts or closes. Each step is its own audited
  call; the first refusal stops the rest and the message names the step ("could not be
  moved to Triage, so it was not converted"), followed by the server's reason. A report
  someone else has is never reassigned. The page is refreshed after a partly done
  sequence. The form says what will happen and announces each step (`role="status"`).
- **Convert to incident**: open a new incident (title, priority, classification at least the
  report's, team from `listAssignmentGroups`) or join an open incident by ID
  (`SEC-INC-…`, checked before sending). An internal note (markdown, never shown to the
  requester) and the plain-language reply to the requester (required, 1 to 500 characters,
  prefilled with a standard text). The answer names the new or joined incident and the
  number of signals moved.
- **Close with reason**: one of the fixed reasons `no_threat`, `duplicate`,
  `already_handled`, `marketing_or_spam`, `other`; optional reply (empty: the server's
  standard text for the reason) and internal note.
- Request bodies are checked with the generated zod body schemas before sending; responses
  are validated through `callApiDetailed` (`../findings/sharedApi.ts`).
- Errors: `409 invalid_transition` names the allowed next states (`details.allowedNextStates`,
  vetted), `409 incident_closed`, `422` (unknown incident or team), `403`. After any answer the
  ticket page (`["ticket", id]`) and the activity feed are refetched.
- The actions appear only for callers who may work the report (`mayWork`: `analyst_l1`,
  `analyst_l2`, `incident_responder`, `soc_lead` in the report's team or as assignee).

## Phishing triage verdict (SM-014)

`ReportTriagePanel` takes an optional `verdict` (`../phishing/verdict.ts`, `PhishingTriage`):
the KNOTS Simple Phishing Triage verdict on the reported mail. `PhishingVerdict` shows
"Assessment pending" until it is decided, then the verdict, who decided it ("by KNOTS
Simple Phishing Triage, flow simple-phishing-triage v1", or the KNOTS default when it
failed closed), its findings as catalog text (`phishing.finding.<kind>`; anything else as
a generic text, never the key or a value from the flow) and the suggestion. The verdict
**pre-fills** the triage: `malicious` and `suspicious` keep "Convert to incident" first;
`clean` puts "Close with reason" first with the reason "No threat found" preselected;
`unknown` suggests nothing. The analyst always submits the form; a verdict never closes or
converts a report.

The API does not serve the verdict yet: the route `getSecurityReportTriage` is a pending
contract change (SM-014 report), so the slot passes no verdict and the panel looks as
before. Until then the verdict reaches the work item as a system note in the activity
feed (`vibesoar_worker.signals.phishing_triage`).

Strings: `messages.ts` (`reports.*`), `../phishing/messages.ts` (`phishing.*`). Tests:
`reports.test.tsx`, `../phishing/phishing.test.tsx`.

## Look (RD-028, Workstation)

The triage panel is a raised Workstation panel (`workPanel` from `src/findings/shared.module.css`
plus `bevelRaised`). Its state is the UI kit's `Chip`; Convert, Close and the form buttons are the
kit's `Button`. The phishing verdict (`src/phishing/`) is a `Chip` in the verdict's tone
(malicious danger, suspicious warning, clean success, unknown neutral). Names and texts are
unchanged.
