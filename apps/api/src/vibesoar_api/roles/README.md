# Role activation (`vibesoar_api.roles`, LV-040)

One person, several roles, least privilege by default: a session starts with the person's
default role only, and the person switches into their other **eligible** roles for a
time box. The rules are `vibesoar_policy.roles`; sessions, eligibility and the activation
store live in `vibesoar_api.auth` (see its README).

## Routes (contract `session` tag)

| Operation | Route | Answer |
|---|---|---|
| `getMe` | `GET /api/v1/me` | `Session` with `eligibleRoles`, `activeRoles` (each with `source`, `since`, `expiresAt`, `activationId`, `ticketId`), `defaultRole`, `conflicts`, `roleRules`, `demoPasswordOnly` (`true` for every session while the stack accepts password-only sign-ins, absent otherwise); `user.roles` are the active roles |
| `activateRole` | `POST /api/v1/me/roles` `{role, durationMinutes?, justification, ticketId?}` | the new `Session` |
| `deactivateRole` | `DELETE /api/v1/me/roles/{role}` | the new `Session` |
| `listRoleActivations` | `GET /api/v1/role-activations?userId=&activeOnly=&cursor=&limit=` | `Page[RoleActivation]`, newest first |

Refusals carry `details.reason`:

| Status | `reason` | When |
|---|---|---|
| 401 `step_up_required` | `step_up_required` | `approver`, `incident_responder`, `soc_lead`, `auditor`, `platform_admin` without a step-up in the last 5 min; `details.stepUpUrl`, `details.maxAgeSeconds` |
| 401 `unauthenticated` | | no browser session (a service principal never switches roles) |
| 403 `forbidden` | `not_eligible` | the IdP does not list the role for the person (audited, `denied`) |
| 409 `conflict` | `role_conflict` | `details.conflictsWith`: active roles of the person, in any of their live sessions (audited, `denied`) |
| 409 `conflict` | `already_active`, `always_active`, `not_active` | |
| 422 `validation_failed` | `duration_too_long`, `duration_too_short` (`details.maxDurationMinutes`), `possible_client_data`, `too_long`, `empty` (justification), `ticket_unknown` (no such work item, or one the caller cannot read: one answer for both) | |
| 429 `rate_limited` | | more than 20 role changes per person in 10 minutes, on top of the global mutation limits |

`durationMinutes` absent: the role's default (8 h, 4 h for `platform_admin`); every
activation also ends with the session. The justification is one plain line of at most 200
characters through the portal's free-text check (IBAN, card and AHV numbers refused,
links defanged); it is stored in `role_activations` and never put into an event.

`listRoleActivations` shows the caller's own activations; a person with an **active**
`auditor` role reads everyone's (`userId` filters), and each such read is one audit
record (`role_activations.read`). Anyone else asking for another person gets 403.

## Audit

Each activation, deactivation and expiry is one outbox event in the same transaction as
the row, so exactly one audit record: `role.activated` (`reason` `default` or
`requested`), `role.deactivated` (`deactivated`, `session_ended`, `ineligible`),
`role.expired`, plus `role.activation_refused` (outcome `denied`; reasons
`not_eligible`, `role_conflict`, `possible_client_data` and, at sign-in,
`default_conflict`). A closure by the system (the sweep, another browser's request)
records in `activeRoles` the session's other open activations. The database holds the
time box too (migration 0016: 8 h at most, never starting or ending in the future,
`expired` exactly at the expiry, inserted open). An activation that
names a work item also yields one system note on it. Every audit record the caller's
requests cause carries `actorRoles`, the roles active at that moment
(`vibesoar_api.kernel.events`).

## Tests

`apps/api/tests/auth/test_role_activation.py` (real sessions against the fake IdP,
PostgreSQL, the audit chain) and `apps/api/tests/roles/` (CSRF, no session, cursors,
justification).
