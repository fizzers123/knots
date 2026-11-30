# Findings (`vibesoar_api.findings`, KN-016)

Findings (`SEC-FND`) from internal audit, external audit, penetration tests or the regulator, with a remediation owner, a due date and evidence. The workflow is `open -> remediation -> verified -> closed`, with `risk_accepted` (an exception) in between.

## Routes (under `/api/v1`)

| Operation | Route | Notes |
|---|---|---|
| `createFindingDetails` | `POST /findings/{ticketId}` | Records the details once: `source`, `authority` (exactly for `regulator`), `reference`, `remediationOwnerId` (an active user, else `422`), `dueAt` (also the ticket's `dueAt`), `evidenceRefs`. `201`; `409 details_exist` when recorded, `409 finding_closed` once verified or closed |
| `getFindingDetails` | `GET /findings/{ticketId}` | Source, authority (regulator only), reference, remediation owner, due date, evidence. `404` without details |
| `updateFindingDetails` | `PATCH /findings/{ticketId}` | Partial: `reference`, `remediationOwnerId` (an active user, else `422`), `dueAt` (also the ticket's `dueAt`), `evidenceRefs`. `409 finding_closed` once verified or closed, `409 details_missing` without a details row |

Reads need the full view of the ticket and, on a `cid` ticket, the right to unmask (otherwise `404`); `cid` reads are audited. Updates need `ticket.update`.

`source` and `authority` are set when the details are recorded (`createFindingDetails`) and never change.

## Events

`finding.recorded` (`source`, `authority`, `dueAt`, `remediationOwnerId`, `evidenceCount`) and `finding.updated` (`fields`, `dueAt`, `remediationOwnerId`, `evidenceCount`): one activity entry and one audit record each; the reference stays out of the outbox. An update that changes nothing emits nothing.

## Tests

`apps/api/tests/findings/`.
