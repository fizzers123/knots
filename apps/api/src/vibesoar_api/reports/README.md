# Security report triage (`vibesoar_api.reports`, KN-016)

Triage of the security reports employees raise in the staff portal (`SEC-RPT`, KN-015): convert a report into a case, or close it with a reason the requester reads in plain language.

## Routes (under `/api/v1`, paths and models from `vibesoar_contracts.routes`)

| Operation | Route | Notes |
|---|---|---|
| `convertSecurityReport` | `POST /security-reports/{ticketId}/conversion` | `triage -> converted`. Without `incidentId` it creates an incident (`title`, `priority`, `classification` at least the report's, team: `assignmentGroupId` or the report's team, requester: the analyst). With `incidentId` the report joins that open incident (`422` unknown, `409 incident_closed` if resolved). The report becomes the incident's child, its signals move to the incident, `outcome` is stored for the requester. `201` with `SecurityReportConversion` |
| `closeSecurityReport` | `POST /security-reports/{ticketId}/closure` | `new` or `triage` to `closed` with a `reason` (`no_threat`, `duplicate`, `already_handled`, `marketing_or_spam`, `other`). Without `outcome` the standard text of the reason is stored (`STANDARD_OUTCOMES`) |

Both answer `409 invalid_transition` (with `allowedNextStates`) outside the workflow, for example converting a report still in `new`.

## Data for the requester

`tickets.report_outcome` holds the reason (`converted_to_case` after a conversion), so the UI can translate it; `tickets.outcome_text` holds the plain-language reply. The requester view (KN-011/KN-015) shows these and the state change. The internal `noteMd` never reaches the requester: it travels in the event payload (hashed on `cid` reports) and the audit writer drops it.

## Authorization

The report must be readable with the full view (`ticket_view(...) is FULL`; the employee who raised it has the requester view and gets `404`). Converting and closing need `ticket.transition` on the report; a new incident needs `ticket.create`, joining needs `ticket.update` on the incident. Signals move under the caller's row level security.

## Events

| Ticket | Event | Payload |
|---|---|---|
| report | `ticket.transitioned` | `fromState`, `toState`, `slaMet`, `reportOutcome`, and on conversion `incidentId`, `incidentCreated`, `signalCount` |
| new incident | `ticket.created` | as `createTicket` |
| joined incident | `security_report.joined` | `reportId`, `signalCount` |

Each ticket that changes gets exactly one activity entry and one audit record.

## Tests

`apps/api/tests/reports/` (PostgreSQL, rolled back per test).
