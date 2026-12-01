# Identity module (`vibesoar_api.identity`, VS-024)

Joiner, mover and leaver from role templates, access requests approved by the group owner, provenance for every membership, access reviews, and incident response actions (reset password, revoke sessions, MFA re-registration, temporary group removal that reverts when the incident is resolved). AD and Entra ID are always integrated: every change is a connector action run executed by the worker.

## Routes (all under `/api/v1/identity`)

Models are in `vibesoar_contracts.identity`, routes in `vibesoar_contracts.routes` (tag `identity`).

| Operation | Route | Notes |
|---|---|---|
| `listRoleTemplates` | `GET /role-templates` | Data in `catalog.py` (Finance Accountant, Client Advisor, SOC Analyst) |
| `getUserIdentity` | `GET /users/{userId}` | Role template, leaver schedule, every membership with its `provenance` |
| `getIdentityGroup` | `GET /groups/{groupId}` | Group, owner, memberships |
| `submitAccessRequest` | `POST /access-requests` | `{ticketId, userId, groupId, reason}` on an `open` ACC-REQ ticket; moves it to `waiting_for_approval`. 201 `Membership` |
| `planJoiner` | `POST /joiners` | `{ticketId, userId, displayName, templateId}` on an `open` ACC-JNR ticket |
| `planMover` | `POST /movers` | `{ticketId, userId, templateId, effectiveAt?}` on an `open` ACC-MVR ticket |
| `scheduleLeaver` | `POST /leavers` | `{ticketId, userId, effectiveAt}` on an `open` ACC-LVR ticket; moves it to `approved` (leavers need no approval) |
| `startAccessReview` | `POST /access-reviews` | `{ticketId, groupId}` on an ACC-REV ticket; every active or suspended member becomes an item |
| `getAccessReview` | `GET /access-reviews/{ticketId}` | Readable by ticket readers and by the group owner |
| `decideAccessReviewItem` | `POST /access-reviews/{ticketId}/decisions` | `{userId, decision: confirm\|revoke, note}`; group owner only, never for their own access |
| `requestResponseAction` | `POST /response-actions` | `{ticketId, userId, action: reset_password\|revoke_sessions\|require_mfa_reregistration}` on an open incident. 202 |
| `requestTemporaryRemoval` | `POST /temporary-removals` | `{ticketId, userId, groupIds, reason}` on an open incident. 202 |
| `listIdentityActionRuns` | `GET /tickets/{ticketId}/action-runs` | Identity runs of a ticket with their approval steps |
| `decideIdentityActionRun` | `POST /action-runs/{runId}/decision` | `ApprovalDecisionRequest`; one four-eyes step of an identity run |

Errors are `ErrorResponse`: `404` for tickets the caller may not read, `403 forbidden` with `details.reason` from the policy, `409 conflict` with `details.reason` (`ticket_state`, `already_member`, `group_has_no_owner`, `beneficiary_is_group_owner`, `requester_is_group_owner`, `ticket_in_use`, `already_joined`, `no_new_access`, `leaver_scheduled`, `nothing_to_review`, `already_decided`, `not_active`, `incident_resolved`, ...), `422 validation_failed` with `details.field`.

## Authorization and four-eyes

- Reads need one of `analyst_l1`, `analyst_l2`, `incident_responder`, `approver`, `auditor`. `platform_admin` sees no business data. Approvals in a membership's provenance are shown only when the caller reads the request ticket unmasked (`readable_unmasked`, like `getEntityProvenance`, AN-107): an approval's note is free text and its time a moment of the ticket's dates. The request ticket id is always shown. `listIdentityActionRuns` answers exactly as `listActionRuns`: run parameters, results and approval notes cannot be masked, so a masked read of a `cid` ticket gets 404 (`tests/identity/test_masked_identity.py`).
- A membership copies times and texts of its tickets, so it is masked like them for the caller (NFR-07, AN-112, `views.py`). The tickets of one answer are loaded once, in one batch, under the caller's row level security (AN-109's `entities.masking.load_tickets`). The same statements run for one membership or many (`test_membership_times.py`). A ticket that does not load for the caller masks every copy (fail closed). Masking goes through `masks_dates` and `mask_fields`; `Membership.maskedFields` and `Provenance.maskedFields` name what was replaced, and they are `[]` for a cleared reader, whose answer is otherwise unchanged:
  - `updatedAt` is withheld where a ticket it can equal masks its dates. That is every ticket the membership names (request, pending change, scheduled removal, review, incident), and for a removed membership also the person's leaver and the movers that granted them a group. Submitting a request moves its ticket in the same instant. The reconciler's pass that settles the last run implements the request (or finishes the leaver) in the same instant too, and a finished removal no longer names its mover or leaver.
  - The provenance `reason` follows AN-109's rule (`reason_masked`: the request's description is masked, or the request does not load). The free text keeps the marker. `nextReviewAt` is withheld where the request masks its dates, because provisioning sets it to the instant of implementing plus `REVIEW_INTERVAL`.
  - `temporaryRemoval.reason` follows the same reason rule on the incident. `temporaryRemoval.restoredAt` is withheld where the incident masks its dates, because the restore follows the resolution within one pass.
  - `review.decidedAt` and `temporaryRemoval.requestedAt` stay for every reader. Deciding a review item and asking for a removal never write the ticket row (`tickets_track_changes` moves `updatedAt` only on a real change). So neither is the instant of a ticket date, only a lower bound of its `closedAt` (`test_deciding_a_review_item_and_asking_for_a_removal_never_move_the_ticket`).
  - The web has no view of a `Membership` (no consumer of the identity routes in `apps/web`), so there is no placeholder to show. A membership's provenance in the entity panel comes from `getEntityProvenance` (AN-109).
  - The entity graph serves the same stored record (`getEntity`, `getEntityNeighbourhood`, `getEntityProvenance`) and masks it through these rules, `membership_masking` (AN-118, entities README), so both answers withhold the same fields; a reader learns nothing from their difference. `review.decidedAt` stays there too, for the reason above. The graph also withholds the approvers the record stores (`pending.approvedBy`, `temporaryRemoval.approvedBy`), which `Membership` does not carry, unless the caller reads the approved ticket unmasked.
- Attaching a request needs the ticket's requester or `ticket.update` on it (the IAM team).
- Request tickets are approved only through `decideTicket` (`vibesoar_policy.four_eyes.REQUEST_REQUIREMENTS`): ACC-REQ needs the group owner (data owner = `business_owner_id` of the membership's provenance), then an approver; joiners one approver; movers the owner of the new groups. A group owner can neither be the beneficiary nor the requester of their own group's request (`409`), since they would approve themselves.
- Response actions pass `can(action_run.request)` (incident scope, risk ceiling per role) and get one `approvals` row per step of `requirement_for_action` (medium and high: one approval by a responder or approver). `decideIdentityActionRun` applies `can(action_run.decide)`: never the requester, one person per step, eligible role only.
- Runs justified by an approved ticket are stored as approved: requester = ticket requester, `approved_by` = the ticket's final approver. A restore re-grants exactly what the original request granted, under the approval of the removal ("until the incident is resolved"). Removals by a leaver or by a review revoke need no second approval, like leavers in the policy.

## Persistence (shared tables only)

- Group `group:<groupId>`: owner and technical owner group in its `provenance` row; `attributes.identityDirectory` (`active-directory` | `entra-id`) and `attributes.cloudObjectId`.
- Membership `group:<groupId>:member:<userId>` (entity kind `group`, `attributes.objectType = "membership"`): state, pending operation with its run ids, temporary removal, review, scheduled removal. Its `provenance` row has the request ticket, owner, technical owner group, reason and `nextReviewAt` (one year after provisioning or the last confirmation). While active, the edge `user:<userId> member_of group:<groupId>` exists.
- Person `user:<userId>`: `attributes.identity` with `templateId`, `pendingTemplateId`, `leaver`.
- `register_group()` and `seed_membership()` in `store.py` are the import and seed helpers (VS-041).

Membership states: `requested` → `provisioning` → `active` → `suspending` → `suspended` → `restoring` → `active`; `removing` → `removed`; `rejected`; `failed` (a connector run failed, needs a person).

## Connector runs

`actions.py` writes `action_runs` (idempotency key `identity:<uuid>`), the approval steps, and, when nothing is outstanding, defers the worker task `vibesoar.actions.execute_run` (queue `actions`, queueing lock `action-run:<id>`) with `procrastinate_defer_jobs_v1` in the same transaction. The worker executes the run once. Action specs in `catalog.py` mirror the AD and Entra connectors; a test checks risk class, blast radius and params against the mocks.

## KNOTS Simple Identity Governance (SM-012)

Two decisions of the capability `identity` are made by decision flows ([ADR 0016](../../../../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md)); both fail closed (without a promoted flow, or when a run fails: `unknown`, risk `high`):

| Decision point | Flow | Asked by | About |
|---|---|---|---|
| `identity_sod` | `capabilities/identity/decide-identity-sod.ipynb` (flow `simple-sod`) | the portal (`createAccessRequest`) | the SoD conflicts of an access request, added to the catalog check's (portal README); `require_sod_assessed` holds approval decisions for up to 2 minutes while it is pending |
| `identity_jml` | `capabilities/identity/decide-identity-jml.ipynb` (flow `simple-jml`) | `planJoiner`, `planMover`, `scheduleLeaver` | the proposal of the work item: grants and removals as findings |

- `decisions.py`: what the worker's `flows.decisions.request` and `defer` do, for the API (which cannot import the worker): a `pending` row in `decisions` (context plain JSON, at most 64 KiB, validated as `DecisionInput`; a pending request for the same subject is reused) and the job `vibesoar.decisions.identity` (queue `decisions`, queueing lock `decisions-<point>`) in the caller's transaction. `latest()` reads the newest decision per work item, re-validated. The JML context (`jml_context`, `held_entitlements`): the lifecycle, the role templates and their groups, and every entitlement held or awaited (groups and portal application roles), read before the plan changes anything.
- **Nothing is granted by a flow.** The JML plan, the approvals and four-eyes are unchanged; the proposal is shown to the approver. The `identity.*_planned` / `leaver_scheduled` events carry `proposal: pending`.
- `assessments.py` (reconciler step 6): one system note per finished decision on its work item, with the verdict, the risk, the findings in plain words and the producer ("KNOTS Simple Identity Governance, flow simple-sod v3"), or "could not assess … (no decision flow is in PROD). Fail closed: verdict unknown, risk high". One `identity.assessment_recorded` event each (actor KNOTS; payload ids, statuses, flow version, finding kinds and the entitlement ids of the findings). Noted once: the marker is `AccessDetails.assessmentNoted` (access requests) or the record `application:identity-proposal~<ticket>` (JML). Only the newest decision of an item within 7 days is noted.
- The worker side (the specs, the defaults, the catalog of finding kinds and message keys) is `vibesoar_worker.identity.decision_spec`; the web texts of the keys are in `apps/web/src/identity/messages.ts`.

## Reconciler (scheduled work)

`reconciler.reconcile(session, now)` runs one idempotent pass under an advisory lock: apply finished runs to memberships; provision approved requests and remove a mover's old groups once effective; close memberships of rejected or closed requests; restore temporary removals whose incident is `resolved` (a removal that has not run yet is cancelled); run leavers at `effectiveAt` (disable AD account, revoke Entra sessions, remove every group) and finish them; move fully provisioned requests from `approved` to `implemented`; note finished KNOTS Simple Identity Governance assessments on their work items. Each unit runs in a savepoint. Run it with `python -m vibesoar_api.identity` (every 5 s). Tickets are locked in id order and `FOR NO KEY UPDATE` (the pass never changes a ticket's key), so the activity consumer's foreign key locks (`FOR KEY SHARE`) never wait for the pass. `run_once` runs the pass again after a deadlock, serialization failure, lock timeout or lost connection (jittered backoff, `vibesoar_identity_reconciler_retries_total{reason}`); `run_forever` never exits on an error: it logs `identity.reconcile_pass_failed` (error class only), counts `vibesoar_identity_reconciler_failed_passes_total` and tries again after a backoff of up to 60 s. Logs are JSON on stdout.

## Events

One outbox event per mutation, aggregate `identity`. Every payload has `ticketId`, `verb`, `object`, `via` (`identity`, or the directory for run results), `viaLabel` and mostly `entityRef` (`user:<id>`), plus ids and states. Reasons and notes never enter the outbox.

| Event | Extra payload |
|---|---|
| `identity.access_requested` | `membershipId`, `userId`, `groupId`, `ownerId`, `fromState`, `toState`, `slaMet` |
| `identity.joiner_planned` | `userId`, `templateId`, `groupIds`, `membershipIds`, `fromState`, `toState`, `slaMet` |
| `identity.mover_planned` | `userId`, `fromTemplateId`, `toTemplateId`, `addGroupIds`, `removeGroupIds`, `effectiveAt`, states |
| `identity.leaver_scheduled` | `userId`, `effectiveAt`, `fromState`, `toState`, `slaMet` |
| `identity.review_started` | `groupId`, `ownerId`, `membershipIds` |
| `identity.review_decided` | `membershipId`, `userId`, `groupId`, `decision`, `runIds` |
| `identity.response_action_requested` | `userId`, `action`, `actionId`, `runId`, `status`, `approvalsNeeded` |
| `identity.temporary_removal_requested` | `userId`, `groupIds`, `membershipIds`, `runIds`, `statuses` |
| `identity.action_run_decided` | `runId`, `actionId`, `decision`, `step`, `stepsRequired`, `status` |
| `identity.provisioning_started`, `identity.removal_started` | `membershipIds`, `groupIds`, `runIds` (actor KNOTS) |
| `identity.request_closed` | `membershipIds`, `ticketState` |
| `identity.membership_changed` | `membershipId`, `userId`, `groupId`, `state`; `via` is the directory |
| `identity.temporary_removal_reverted` | `userId`, `membershipIds`, `groupIds`, `requestTicketIds`, `runIds`, `cancelledMembershipIds` |
| `identity.leaver_started`, `identity.leaver_finished` | `userId`, `groupIds` or `status`, `runIds` |
| `identity.assessment_recorded` | `decisionId`, `point`, `status`, `fallbackReason`, `flowId`, `version`, `commitSha`, `verdict`, `riskClass`, `findingKinds`; SoD: `sodConflict`, `sodConflictsWith`; JML: `grantIds`, `removalIds` (actor KNOTS, `via` `knots-simple-identity`) |
| `ticket.transitioned` | System move `approved` → `implemented` (actor KNOTS) |

## Tests

`apps/api/tests/identity/` uses a throwaway database (pattern of `packages/db/tests/conftest.py`), seeds as owner and runs requests, the reconciler, the worker's real `ActionService` with the AD and Entra mocks, the activity consumer and the audit writer as `app_rw` in one rolled-back transaction. Fixtures: Jana Meier (`jmeier`) with `ACC-REQ-27760`, `ACC-REQ-29815`, `ACC-REQ-30551`, and `SEC-INC-48213`.
