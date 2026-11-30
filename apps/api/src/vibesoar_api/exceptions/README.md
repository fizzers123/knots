# Security exceptions (`vibesoar_api.exceptions`, KN-016)

An exception (`SEC-EXC`) is a time-limited risk acceptance, for example a legacy server that cannot be patched. Workflow: `requested -> assessing -> approved -> active -> expired`, or `rejected`, or `revoked`; an `approved` exception that was never activated expires too.

## Approval (four-eyes)

While `assessing`, the exception waits for a decision: `decideTicket` by an `approver` who neither requested nor created it (`vibesoar_policy.four_eyes.REQUEST_REQUIREMENTS`). A plain transition to `approved` or `rejected` answers `409 invalid_transition`. Approving needs recorded details whose expiry still lies ahead (`409 details_missing`, `expiry_passed`) and sets `approvedAt`, from which the 12 months are counted. Rejecting needs no details.

## Routes (under `/api/v1`)

| Operation | Route | Notes |
|---|---|---|
| `getExceptionDetails` | `GET /exceptions/{ticketId}` | Risk owner, risk statement, compensating controls, requested, approved, expiry, reminder, covered work items. `404` without details |
| `updateExceptionDetails` | `PATCH /exceptions/{ticketId}` | See the rules below. `reminderAt` is always computed: 30 days before `expiresAt`. The expiry is also the ticket's `dueAt` |

Rules:

- The first update records the details and must name the risk owner, risk statement, compensating controls and expiry (`409 details_missing`). `requestedAt` is the ticket's creation time.
- The expiry lies in the future and at most 12 months after approval, or after the request while not approved (`422`, also enforced by the database).
- Covered work items are vulnerabilities or findings the caller can read (`422`).
- Rejected, expired and revoked exceptions are final (`409 exception_closed`).
- Once `approved` or `active`, the accepted risk is fixed: only the risk owner may change, the expiry may only move earlier and covered items may only be removed (`409 approved_exception_locked`, `details.fields`). A longer or wider acceptance is a new exception.

Reads need the full view and, on `cid` tickets, the right to unmask; updates need `ticket.update`.

`approvedAt` is the `updatedAt` of the approval. It stays as it is (AN-107): a masked read of a `cid` exception (without `cid.reveal`) gets 404 for `getExceptionDetails`, so no masked date can follow from it (`tests/exceptions/test_masked_approved_at.py`).

## Reminder and expiry

The worker job `vibesoar.exceptions.sweep` (`vibesoar_worker.exceptions`, every five minutes) writes the reminder note and notifies the risk owner at `reminderAt`, expires the exception at `expiresAt` and reopens what it covered. See its README.

## Events

`security_exception.updated` (`fields`, `detailsCreated`, `riskOwnerId`, `expiresAt`, `reminderAt`, `coveredTicketIds`): one activity entry and one audit record.

## Tests

`apps/api/tests/exceptions/`; the expiry in `apps/worker/tests/exceptions/`.
