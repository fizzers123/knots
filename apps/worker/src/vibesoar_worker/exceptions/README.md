# Exception reminder and expiry (`vibesoar_worker.exceptions`, KN-016)

| Task | Queue | Schedule |
|---|---|---|
| `vibesoar.exceptions.sweep` | `exceptions` | every 5 minutes (Procrastinate periodic task, queueing lock on the task name) |

One sweep, in one transaction in system scope (`sweep.py`):

1. **Reminder**: an exception in `approved` or `active` whose `reminderAt` (30 days before expiry) has passed gets a system note (`security_exception.reminder`) and an in-app notification (`exception_expiry`) for its risk owner. Once per expiry date: if the expiry moves, a new reminder follows.
2. **Expiry**: an `approved` or `active` exception whose `expiresAt` has passed moves to `expired` (`ticket.transitioned`, actor: the system). Every covered work item is reopened: a vulnerability in `resolved` goes back to `in_progress`, a finding in `risk_accepted` back to `remediation`. Items in other states are left as they are and named in the event (`unchangedTicketIds`); a `closed` vulnerability has no transition back in the contract.

Each change is one outbox event, so one activity entry and one audit record. Rows are claimed with `FOR UPDATE SKIP LOCKED`, so overlapping sweeps never act twice. An `approved` exception that was never activated expires the same way (`fromState: approved`; the workflow allows `approved -> expired`).

Tests: `apps/worker/tests/exceptions/`.
