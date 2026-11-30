# Just-in-time privileged access (`vibesoar_api.access`, VS-026)

"Connect" inside a ticket activates a privileged role through PAM for a few hours at most. The ticket is the justification; step-up MFA still applies. Rules come from `vibesoar_policy.jit` (VS-011), step-up from `vibesoar_api.auth.require_step_up` (VS-010), PAM calls go through the connector SDK runners (VS-016).

## Routes (under `/api/v1`, from `vibesoar_contracts.routes`)

| Operation | Route | Notes |
|---|---|---|
| `createAccessSession` | `POST /tickets/{ticketId}/access-sessions` | Body `targetEntityId`, optional `role`, `minutes` (15 to 240). No justification field: the ticket is the justification. `201` with `active` (auto-approved) or `waiting_for_approval` |
| `listAccessSessions` | `GET /tickets/{ticketId}/access-sessions` | Anyone who may read the ticket. Each returned session is an audited read (`access_session.read`), committed before the answer |
| `extendAccessSession` | `POST /access-sessions/{sessionId}/extend` | Requester only, step-up, active sessions only, never past 4 hours from the start |
| `endAccessSession` | `POST /access-sessions/{sessionId}/end` | Requester (`user_ended`), a team member who could request on the ticket, or an approver who can read it (`revoked`). If the PAM does not confirm the cleanup the answer shows `endReason` with `endedAt: null` (revocation pending); calling again retries |

Errors are `ErrorResponse` with `details.reason`: `404` ticket or session not readable; `422` unknown, hidden or non-device target (`unknown_target`, all alike) or `role_not_available`; `401 step_up_required`; `403` `not_permitted` (with `policyReason`), `not_requester`; `409` `ticket_not_open`, `session_already_open`, `no_access_path`, `pam_unavailable`, `pam_failed` (with `step`, `sessionId`), `session_revoked`, `exceeds_maximum`, `not_extendable`, `needs_new_approval`, `not_active`, `not_open`; `429` more than 10 connects or extends per user and minute.

**Every refusal is audited.** Any error of a connect, extend, end, decision or review rolls back the request's own work, then commits an audit-only record `access_session.<request|extend|end|decide|review>` with outcome `denied`, `status`, `code` and the reason codes.

## Connect flow

1. Rate limit; the ticket under row level security; the target must be a device the caller may see (aliases resolve).
2. `can(access_session.request)`. A denial is an audit-only record (`access_session.request`, outcome `denied`) and `403`.
3. The ticket must be in a state that allows access: incidents `new` to `recovery`, tasks `open`/`in_progress`, requests `approved`.
4. Step-up MFA within `VIBESOAR_ACCESS_STEP_UP_MAX_AGE_SECONDS` (default 300, max 900).
5. The access path is planned **server-side** from the EDR and the vault (`targets.py`):

   | Target | Role | Method | Provider | Auto-approvable |
   |---|---|---|---|---|
   | Isolated workstation (EDR) | `edr_live_response` | `edr_live_response` | `entra-pim` (`security-operator`, scoped to the device) | yes, if scoped |
   | Isolated server or unknown platform | `server_live_response` | `edr_live_response` | `entra-pim` (`security-administrator`, scoped) | never |
   | Workstation local admin (vault `WinDesktopLocal`, EDR knows it as a workstation) | `workstation_admin` | `rdp_via_pam` | `cyberark` | yes |
   | Local server account (`WinServerLocal`) | `server_admin` | `rdp_via_pam` | `cyberark` | never |
   | Domain account (`WinDomain`, tier 0) | `domain_admin` | `rdp_via_pam` | `cyberark` | never; **two different approvers** |
   | Network device (`UnixSSH`) | `network_admin` | `ssh_via_pam` | `cyberark` | never |

   A requested `role` must be one the target offers. Someone else's personal admin account (`adm-<login>`, compared case-insensitively) is never used.

   **PIM scope.** EDR activations carry `directoryScopeId: /devices/<machineId>`, so live response is granted on that one device only, and the PIM must echo exactly that scope (`scope_not_applied` otherwise). A PIM whose `pim.activate_role` has no scope parameter can only activate tenant-wide: such sessions are never auto-approved (`unscoped_activation`); an approver may still approve them and the `role_activated` event records `pimScope: "tenant"`. The Entra PIM mock accepts and echoes `directoryScopeId`, so in the demo an EDR session of the incident's assignee can be auto-approved.
6. `evaluate()` decides with the facts from the ticket history (`facts.py`): who set the priority, the assignment, a reopening, and who first linked the target. Links are entity references in the ticket's outbox events and system notes; JIT's own events never link. If the history does not explain the current priority or assignee, auto-approval is refused (`history_incomplete`).
7. **Approver needed**: the session waits (`waiting_for_approval`) with one `approvals` row per step (`subjectType: access_session`; one `approver`, two different ones for `domain_admin`). Nothing happens at the PAM until the last step is approved. A request not decided within `VIBESOAR_ACCESS_APPROVAL_TIMEOUT_MINUTES` (30, from `createdAt`) expires.
8. **Auto-approved** (`reviewRequired: true`, persisted): the row is committed as `activating` **before** the first PAM call, so a crash cannot leave a role active without a record. Then Entra PIM activation, or CyberArk exclusive check-out plus a recorded PSM session. EDR sessions get `recordingRef` `mde-lr:<machineId>:<sessionId>` (Defender records every live response command under the analyst); PSM sessions the vault's recording reference. No recording, no session. Any failure deprovisions what was done and ends the session as `failed`.

## Credentials (NFR-08)

KNOTS never sees a vaulted password. Connector answers are parsed into allowlisted fields only (`pam.py`). A check-out must answer `credentialDelivery: psm-only`; an answer with a credential-like key at any depth is refused, checked in again (the vault rotates the password) and the session fails. Errors keep a step and an error class name, never a connector message. Tests prove a leaked value reaches no response, outbox payload, session row or log.

## Extend and end

`may_extend` re-checks that the incident is still open and the requester still its assignee; the 4-hour cap counts from the start. Auto-approved sessions must also still qualify for auto-approval; approved sessions never run longer than the approved duration (both `needs_new_approval`). The PIM activation (same scope) or check-out is renewed for the remaining time.

Ending deprovisions first: PIM role deactivated, or every live PSM session of the account and requester terminated (found by recording reference **or** account and requester) and the account checked in. Each attempt uses fresh idempotency keys, and the PAM state is read back afterwards (`role_active`, live sessions, account locks); an assignment in any status, including `PendingProvisioning`, counts as still active. `pamCleanup` reports each step as `ok`, `still_active` or the error class. Only a confirmed cleanup ends the session; otherwise it stays **revocation pending** (`endReason` set, `endedAt` null), one `access_session.revocation_pending` alert (`alert: true`) is emitted and the loop retries every sweep.

## After-the-fact review

Auto-approved sessions have `reviewRequired: true` until an approver other than the requester calls `review(session, principal, runtime, request, session_id, now)` (step-up; the database also rejects `reviewed_by = requested_by`). It sets `reviewedBy`/`reviewed_at` and emits `access_session.reviewed`. `pending_reviews(session, principal, now)` lists what a reviewer may review. Routes: `reviewAccessSession` (`POST /access-sessions/{sessionId}/review`) and `listPendingAccessReviews` (`GET /access-sessions/pending-reviews`, each listed session is audited as a read).

## Automatic revocation (`revocation.py`)

`setup(app)` wraps the app lifespan with a loop that sweeps every `VIBESOAR_ACCESS_SWEEP_INTERVAL_SECONDS` (default 15, max 30), so **a resolved ticket loses all its sessions within one minute**, also those still waiting. It also ends expired sessions, unanswered requests and sessions stuck in `activating` past `VIBESOAR_ACCESS_ACTIVATION_GRACE_MINUTES` (5), and retries every revocation pending session. Each sweep also re-checks the requester's entitlement: `can(access_session.request)` with the roles and clearance recorded in the `requested` event and the directory's current group memberships (`group_members`), so reassignment, group removal, a classification raise or a deactivated user revoke the session (`revoked`); auto-approved sessions must also still pass `evaluate()` with the current facts. Each session is handled in its own transaction under `FOR UPDATE SKIP LOCKED`, so API replicas can run it side by side. The record ends even if the PAM is down; the PAM side then expires on its own because every activation and check-out is requested for the session's duration only. `VIBESOAR_ACCESS_REVOCATION_LOOP=false` only where another process calls `sweep()` as often.

## Events (outbox, aggregate `access_session`, `via: jit-access`)

Each step is one event, so one activity note on the ticket and one audit record. Every payload has `ticketId`, `sessionId`, `entityRef` (the target), `role`, `method`, `pamProvider`, `status`, `via`, `viaLabel`, `verb`, `object`.

| Event | Extra keys | Actor |
|---|---|---|
| `access_session.requested` | `decision` (`auto_approved`/`approval_required`), `reason` (JIT reason code, `history_incomplete`, `unscoped_activation`), `reviewRequired`, `approvalsRequired`, `minutes`, `pimScope`, `requester` (`roles`, `groups`, `clearance` at request time), `justification: "ticket"` | requester |
| `access_session.approved` / `.rejected` | `step`, `stepsRequired` | approver |
| `access_session.reviewed` | | reviewer |
| `access_session.revocation_pending` | `endReason`, `pamCleanup`, `alert: true` | who ended it, `null` for the loop |
| `access_session.role_activated` | `pimRole`, `pimScope` (`/devices/<id>` or `tenant`), `justification`, `expiresAt` | requester |
| `access_session.account_checked_out` | `account` (name only), `justification`, `expiresAt` | requester |
| `access_session.started` | `recordingRef`, `startedAt`, `expiresAt`, `reviewRequired` | requester |
| `access_session.extended` | `minutes`, `previousExpiresAt`, `expiresAt` | requester |
| `access_session.failed` | `step`, `errorType` | requester |
| `access_session.ended` | `endReason`, `pamCleanup` | who ended it, `null` for the revocation loop |
| `access_session.request`, `.extend`, `.end`, `.decide`, `.review` (audit only) | `status`, `code`, `reason`, other reason codes; outcome `denied` | caller |
| `access_session.read` (audit only) | `ticketId` | reader |

## Wiring and settings

- Connectors: `add_connector_factory(lambda: MyPamConnector(secrets))` before the first request. Without PAM, PIM and EDR connectors every connect answers `409 pam_unavailable` (fail closed).
- `decide(session, principal, runtime, request, session_id, decision, note, now)` approves or rejects the next step; it checks the approver role and clearance, four-eyes (never the requester, never one person for two steps), step-up, the approval timeout and that the ticket is still open, and re-plans the target (`target_changed` if the path or PIM scope changed). Unknown sessions and sessions the caller may not decide both answer `404`.
- Settings (`VIBESOAR_ACCESS_` prefix): `STEP_UP_MAX_AGE_SECONDS`, `SWEEP_INTERVAL_SECONDS`, `APPROVAL_TIMEOUT_MINUTES`, `ACTIVATION_GRACE_MINUTES`, `REVOCATION_LOOP`, `REQUESTS_PER_MINUTE`.

## Open points (need a contract or shared change)

- `decideApproval` (`/approvals/{approvalId}/decision`) has no owner; until it is wired to `decide()`, waiting sessions can only be decided in code.
- The API process calls the PAM directly (synchronous connect), not through the worker queue (NFR-12 deviation, needs an ADR). It needs `vibesoar-connectors-mock` (demo) or real connectors registered via `add_connector_factory`; `apps/api` does not declare the mocks (the tests import them from the workspace).
- Group memberships are re-checked against the `group_members` directory cache; roles and clearance stay as at request time because the database holds no clearance.
- Pending approval rows of ended or expired requests stay undecided; an approvals queue must filter by the session status.
- `access_sessions` has no row level security; this module always reaches sessions through their ticket under RLS (VS-040 M6).
- The rate limiter is in memory per process.

## Tests

`apps/api/tests/access/` uses a throwaway database (pattern of `packages/db/tests/conftest.py`), runs every request, the sweep and the writers as `app_rw`, and drives the VS-017 mocks (Defender, Entra PIM, CyberArk) through real SDK runners.
