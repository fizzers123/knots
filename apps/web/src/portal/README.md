# Staff portal (KN-024)

Where every employee (role `employee`, ADR 0012) reports a security issue, requests access
or a firewall rule, and follows their own requests. It talks only to the portal API
(KN-015, `vibesoar_api.portal`) plus the requester view of the activity feed. Terms follow
`docs/glossary.md`.

| Path                         | Page                                                             |
| ---------------------------- | ---------------------------------------------------------------- |
| `/portal`                    | Start page: "Report a phishing mail", the three forms, My requests |
| `/portal/report`             | Report a security issue (`createSecurityReport`, SEC-RPT); `?category=<category>` presets step 1 |
| `/portal/access`             | Request access (`createAccessRequest`, ACC-REQ)                  |
| `/portal/firewall`           | Request a firewall rule (`createFirewallRequest`, FW-REQ)        |
| `/portal/requests`           | My requests (`listMyRequests`): plain-language state and outcome |
| `/portal/requests/$ticketId` | One request (`getMyRequest`), its replies and a reply box        |

The first five come from `src/shell/paths.ts` (KN-021); the detail path is the portal's own
(`paths.ts`). Home (RD-012) shows the start entries as its "Staff portal" window and imports
`PORTAL_PATHS`, `PHISHING_PRESET` and the `portal.home.*` wording from here: keep them stable.

## Windows (RD-026)

A request's title and outcome that its `maskedFields` names show the placeholder "Client
data masked" in My requests and on the request's page (`RequestTitle`, `Outcome`, AN-083);
a real title that reads like the marker is text (`masked.test.tsx`).
The request's page does the same for its dates (`RequestDate`: "Last update" and "Closed"
show the placeholder where `maskedFields` names `updatedAt` or `closedAt`, which the API then
withholds) and for its segregation of duties conflicts (`sodConflicts`: the warning stays, its
details are the placeholder), AN-093. A decided approval step shows the placeholder for when
it was decided where `maskedFields` names `approvalSteps.decidedAt` (AN-105,
`maskedTimes.test.tsx`). The page decides from `maskedFields` only, never from a
`null` or an empty list, and the strings are the catalog's (`ticket.cid.*`).

Every page uses the UI kit (`src/ui`, ADR 0020 U1 to U3): a `PageHeader` whose breadcrumb
starts with "Portal" (`portal.crumb`, the sidebar group; `crumbs.ts`), linked to the start
page everywhere but on the start page itself, then windows. Window ids start with `portal.`.

| Page | Breadcrumb | Windows |
| --- | --- | --- |
| Start | Portal › Staff portal | Report (the phishing tile first, then the report form, and the "attack in progress" note), Request (access, firewall rule), Follow up (My requests) |
| A form | Portal › form title | The progress strip with the step heading (`h2`, the page's only one), then the step's window "Your security report" / "Your access request" / "Your firewall request" (`h3`) with the fields and Back / Continue / Cancel |
| A confirmation | Portal › form title | Confirmation: the new work item ID, the SoD follow-up, Go to My requests |
| My requests | Portal › My requests | Your requests, with the status filter in its toolbar; each card an `h3` |
| One request | Portal › My requests › ID | Details (type, state, dates, outcome, SoD), Approval, Replies and updates, Reply |

- **A window title never names a field.** The e2e specs and operators fill fields with
  Playwright's `getByLabel`, which also matches the window's section and its control names
  ("Collapse …") by substring. "Step 3 of 4: Description" as a window title would make
  `getByLabel("Description")` ambiguous, so the step heading stays a plain `h2` above the
  window and the window is named after what is being written (`windows.test.tsx`).
- The windows fold and open over the page; nothing here can be hidden (U2).
- The confirmation's `h1` takes focus as before; the kit's `PageHeader` has no focus hook, so
  `Confirmation` makes the heading focusable by its `titleId`.

## Forms

Every form is a step-by-step wizard (`Wizard.tsx`): a progress list (`aria-current="step"`),
one step at a time with an `h2` "Step n of m" and the step's fields in a window, Back /
Continue, a review step that lists
every value with a "Change" button back to its step, and a confirmation with the new work
item ID (linked to its detail page). Nothing is sent before the review step.

- **Fixed fields only.** Every field is chosen from a catalog; the report description and
  the justification are the only free text (plain text, basic markdown, at most 2000
  characters and 60 lines, with a live character counter).
- **Report a security issue:** category (fixed list with help text), date and optional time
  (not in the future, at most 365 days back), what was affected (checkboxes, "Nothing that I
  know of" alone), description.
- **Report a phishing mail (preset):** the first tile of the start page links
  `/portal/report?category=phishing_mail`. The form starts at step 2 ("What was affected")
  with the category chosen and today's date, says so in one line, and step 1 shows as done;
  Back and the review's "Change" still reach step 1. An unknown `category` is ignored
  (`validateReportSearch`), other search params pass through.
- **Request access:** for whom (myself, or a person I manage, chosen from `getMe`'s
  `directReports`; **when nobody reports to the caller the step is skipped**: the request is
  for them, the entitlement step says so, and the review lists "For whom" without "Change";
  the server still answers `not_requestable_for` for anybody else, see below), the entitlement from `listEntitlements`
  (search with `q` from two characters, kind and risk shown), start (today to 180 days
  ahead) and end (optional, at most 730 days; required and at most 365 days for `high` and
  `critical` entitlements), justification.
- **Request a firewall rule:** environment and service (`PortService`, shown with port and
  protocol), source and destination as a service instance, zone or host, permanent or
  temporary (until the end of a day at most 365 days ahead), justification. Staff who may
  read the inventory pick a service and one of its instances in the chosen environment
  (`listServices`, `getService`); employees get `403` there and pick the instance from the
  portal's own catalog (`listFirewallObjects`: internal services of the chosen environment
  only). Zones are picked from that catalog by everyone; a host is entered by name. The form
  builds `service_instance:at-1302`, `zone:<name>` or `device:<host>`; the server checks it
  against the inventory and the environment.
- **SoD warning.** Before submitting, the chosen entitlement's `sodConflictsWith` is shown by
  name (from the catalog). After submitting, `sodConflicts` of the request: each conflict with
  "held since" or "also requested", or, when a conflict has no `conflictsWith` (asked for
  someone else), only "an SoD conflict exists" without details. Since SM-012 these are the
  catalog check at submission plus whatever the request's assessment by KNOTS Simple
  Identity Governance adds (decided in the worker within seconds): the confirmation
  (`SodFollowUp`) and the request page ask again every 3 s during the first minute
  (`sodPollInterval`); without a conflict they say who checks the request
  (`portal.sod.checkedBy`). The texts of the capability's finding keys
  (`identity.sod.*`, `identity.jml.*`) are in `src/identity/messages.ts`.

Values are checked per step in the browser (`report.ts`, `access.ts`, `firewall.ts`) and the
body is checked with the contract's zod schema (`schemas.Create…Body`) before it leaves
(`api.ts`); every answer is parsed with the generated zod schema.

## Accessibility

Every control has a `<label>` (groups a `<fieldset>`/`<legend>`), hints and errors are
linked with `aria-describedby`, invalid fields carry `aria-invalid`. Continue with errors
shows an error summary (`role="alert"`) that takes focus; each entry is a button that moves
focus to its field. A step change moves focus to the new step's heading; the confirmation
moves focus to its `h1`. `pages.test.tsx` checks one `h1`, ordered headings, labels, unique
ids and valid `aria-describedby` on every page.

## Server errors

`errors.ts` maps a failed call to catalog messages and **never shows the server's message**.
`PortalError` (in `api.ts`) keeps only the status, the code and the well-formed parts of
`details` (`reason`, `field`/`fields`, `retryAfterSeconds`).

| Answer                                                                           | Shown                                                            |
| -------------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| 422 `not_in_catalog`, `already_requested`, `no_line_manager`, `no_service_owner` | On the entitlement step                                          |
| 422 `not_requestable_for`                                                        | On the "for whom" step (user ID field)                           |
| 422 `not_in_inventory` with `details.fields`                                     | On each named object (source, destination)                       |
| 422 `possible_client_data`, `empty`, `too_many_lines`, `too_long`                | On the free-text field ("remove account, card or AHV numbers")   |
| 422 `in_future`, `too_old`, `in_past`, `too_far_ahead`, `end_required`           | On the date field (`field.reason` picks the wording)             |
| 422 without a known reason, 400                                                  | "The request was not accepted"                                   |
| 413                                                                              | "The request is too large"                                       |
| 429 (`retryAfterSeconds`)                                                        | "Please try again in n seconds"                                  |
| 403 `step_up_required` / `mfa_required`, 403, 404, 401, other                    | Step-up, not permitted, not found or not yours, session, generic |

A field error takes the requester back to that field's step with the summary focused.

## Approval progress

`ApprovalProgress.tsx` shows `MyRequest.approvalSteps` on the request ("Approval" section)
and its one-line summary on each card of My requests: "Step 1 of 2 done, waiting for the
service owner.", "No step done yet. Waiting for the line manager (step 1 of 2).", "Rejected
at step 1 of 2 by the line manager.", "Approved: all 2 steps done.". Each step lists its role
(`portal.approval.role.<label>`), its status (waiting, approved, rejected, not needed) and
when it was decided. **Role labels only, never a person**: the contract carries no
identities, and an unknown label reads "an approver". Items without steps show nothing.

## Requester view

`MyRequestPage.tsx` shows `getMyRequest` (a `MyRequest`: no team, assignee, priority or
classification; extra fields in an answer are stripped by zod and never rendered), the
outcome (`reportOutcome` in plain language plus the outcome text) and the activity
(`listActivity`) as replies and updates. An entry without `actorId` is from the "Security
team"; the caller's own replies read "You". Defence in depth: a comment is shown only with
`visibility = requester`, and a system note only to a portal-only reader (whose feed the API
limits to the state changes of their own item); staff with a business role see only the
`requester` entries here. The reply box always sends `visibility: "requester"`. A malformed
ticket ID is never sent to the API, and the page never calls `getTicket`, the context,
services, children, entities, inventory or search (`requesterView.test.tsx` records every
request).

## Tests

All against MSW (`test/helpers.ts`): `report.test.tsx` (jmeier reports a phishing mail and
sees the triage outcome in My requests; validation, focus, error mapping), `access.test.tsx`
(SoD before and after, undisclosed, the assessment arriving after sending, people picker,
every refusal reason), `sod.test.ts` (when to ask again), `firewall.test.tsx`
(employee catalog pickers, staff inventory pickers, `not_in_inventory` fields), `requesterView.test.tsx`
(no internal note, field or route), `pages.test.tsx` (a11y and catalog-only text),
`rules.test.ts` (error parsing and form rules), `ux.test.tsx` (phishing preset, approval
progress on the request and in the list, role labels only), `windows.test.tsx` (RD-026: the
breadcrumb on every page, the start page's windows, each form step in its window, no window
title that repeats an e2e field label).

## Open points

- Hosts are still entered by name: the catalog leaves hosts out on purpose (an employee needs
  no list of the bank's machines); the server checks the name against the inventory.
