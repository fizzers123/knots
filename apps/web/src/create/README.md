# Manual creation forms (`src/create/`, KN-021)

Registers `/create` (choose a type) and `/create/$ticketType` (the form). Since RD-003 the
chooser is reached from **New ▾ › All work item types…** in the top bar, and New ▾ lists
the same types directly.

| File                    | Contents                                                                                |
| ----------------------- | --------------------------------------------------------------------------------------- |
| `creatable.ts`          | Which types each role opens by hand, the glossary group of each type, due-date types   |
| `form.ts`               | Form values, validation (then the contract's `CreateTicketBody` zod schema), error keys |
| `CreateTicketForm.tsx`  | Title, description, priority, classification, team, due date or expiry, services       |
| `DescriptionField.tsx`  | Markdown with Write and Preview tabs; the preview is `POST /markdown/preview`, sanitized again |
| `CreatePage.tsx`        | The type chooser and the guard of the form route                                        |
| `crumbs.ts`             | `useCreateCrumbs`: "New › Create a work item" (› the form's title)                      |
| `queries.ts`            | Teams (`listAssignmentGroups`), services (`listServices`), `createTicket`               |

## Who creates what

`ticket.create` is granted to `analyst_l1`, `analyst_l2`, `incident_responder`,
`soc_lead` and `approver` (`RULES` in vibesoar_policy/engine.py). The form offers them:

| Role                                    | Types                                                                 |
| --------------------------------------- | --------------------------------------------------------------------- |
| `analyst_l1`                            | incident, threat hunt, problem                                        |
| `analyst_l2`, `incident_responder`      | the cases and vulnerability                                           |
| `soc_lead`                              | the cases, vulnerability, advisory and exception                      |
| `approver`                              | firewall request, firewall change, access request, service request, finding |
| `employee`                              | nothing here: security reports and requests go through the portal    |
| `auditor`, `platform_admin`             | nothing                                                               |

`src/home/policy.test.ts` fails if a role without `ticket.create` gets a type here, or a
role with it gets none. A type outside the caller's list shows a refusal instead of the
form; the server decides again on every request.

## Behaviour

- The caller's own team is preselected; every field is validated on submit, then the
  body is checked with the generated zod schema. Errors are listed in a focused summary
  (`role="alert"`) and next to each field (`aria-invalid`, `aria-describedby`).
- Due date for vulnerabilities and findings (optional, not in the past); an expiry for
  exceptions (required, at most 12 months).
- A server refusal is shown as a catalog message, never with the server's text, and the
  input is kept. On success the queues are refreshed and the new work item opens.
- Without services from the inventory (route missing or failing), the services field
  says so and the form still works.

## The Workstation look (RD-027)

- `/create`: page header "New › Create a work item", then the window "Work item types"
  (`create.types`) with one raised link per type in contract order, named "{type}
  ({group})" as before. A role that creates nothing gets the notice instead.
- `/create/$ticketType`: page header "New › Create a work item › New Incident" (the h1 is
  the form's name through `titleId`), the error summary, then the window "Details"
  (`create.details`) with every field, the services, and Create / Cancel. No window title
  starts with a field label, so `getByLabel(/^Title/)` and the like stay unambiguous.
