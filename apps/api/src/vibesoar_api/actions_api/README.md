# Actions, approvals and connectors (`vibesoar_api.actions_api`)

The HTTP side of the action engine (VS-016) and the four-eyes inbox (VS-011, VS-035). The API validates, authorizes and stores runs; the worker executes them (`vibesoar.actions.execute_run`, NFR-12). No connector is ever called from these routes.

## Routes (from `vibesoar_contracts.routes`)

| Operation | Route | Notes |
|---|---|---|
| `listActions` | `GET /actions` | The catalog of the registered connectors (`ActionSpec.definition()`), sorted by id. Any role; none answers 403. |
| `createActionRun` | `POST /tickets/{ticketId}/action-runs` | `202` with the run. See below. |
| `listActionRuns` | `GET /tickets/{ticketId}/action-runs` | Newest first. 404 when the ticket is not readable. |
| `getActionRun` | `GET /action-runs/{runId}` | Readable with the ticket, or by a decider (see "Visibility"). Otherwise 404. |
| `listApprovals` | `GET /approvals?pending=true&subjectType=…` | Pending (default) or decided steps, at most 200, newest first. |
| `listApprovalInbox` | `GET /approvals/inbox?subjectType=…&limit=…` | What the caller may decide now, one item per request, with the context to decide (`inbox.py`, see below). Read-only |
| `decideApproval` | `POST /approvals/{approvalId}/decision` | Dispatches on the subject (below). Returns the decided approval. |
| `listConnectors` | `GET /connectors` | `ConnectorStatus` per connector (health and circuit state of this process). Any role, `platform_admin` included. Never configuration or secrets. |

## Requesting a run

1. The ticket must be readable (404 otherwise, so the caller cannot probe).
2. `idempotencyKey` must match `^[A-Za-z0-9._-]{8,128}$`. Keys with `:` are reserved for KNOTS' own modules (`identity:<uuid>`, `<ticket>:push:<n>`, playbook steps), so a client can never pre-empt or impersonate their runs.
3. `plan_run` (connector SDK) validates the action id, the parameters (errors carry locations only, never the rejected values) and dry-run support: `422 validation_failed` with `details.field`.
4. `can(action_run.request)`: the caller works the ticket's queue and the risk class is within the role's ceiling (`analyst_l1` medium, `analyst_l2` high, `incident_responder` critical). `403` with `details.reason` otherwise.
5. Approvals come from `vibesoar_policy.four_eyes.requirement_for_action` (`PolicyApprovalRule`): low none, medium and high one, critical two, plus one above the blast-radius limit or for a destructive action (`supportsDryRun`) without a limit. Dry runs need none.
6. The planned version (`plannedConnectorVersion`, CG16) is `connector_runtime.planned_version`: under `notebooks` the PROD version of the action's Act notebook when one is in PROD, which executes the run (NB-050b; its chain `<capability>--act-<source>-<action>` is in the event), otherwise the connector definition's version, `null` for a code connector. The worker plans the same way and re-checks the approvals at execution against the Act version that executes (CN-R7).
   The run is inserted with `ON CONFLICT (idempotency_key) DO NOTHING`. The same key with the same action, ticket, requester, dry-run flag and parameters returns the existing run (nothing new is written); anything else is `409 idempotency_key_reused`.
7. One `approvals` row per step, one `action_run.requested` outbox event (`verb`, `object`, `via` for the activity note; `plannedConnectorVersion` and `plannedConnectorChain` when the run has a planned version) and, when no approval is needed, the worker job in the same transaction (`kernel.queue.defer_with_procrastinate`, queueing lock `action-run:<id>`).

Both `createActionRun` and `decideApproval` commit before they answer (NB-026): the request session's own commit runs after the response is sent, so a caller reading the approvals list right after the `202` would otherwise race the commit.

## Deciding (`decideApproval`)

Steps are decided in order: an approval that is not the first open step of its subject answers `409 not_next_step`.

| Subject | Handled by |
|---|---|
| `access_session` | `vibesoar_api.access.service.decide()`: JIT four-eyes, step-up MFA, tier-0 needs two approvers, PAM activation after the last approval |
| `action_run` of the identity module (key `identity:…`) | `vibesoar_api.identity.service.decide_run()`, which also drives the membership reconciliation |
| any other `action_run` | here: `can(action_run.decide)` with the recorded steps (requester and creator never approve, one person fills one step, roles per step), then the last approval queues the run and defers the worker job, a rejection ends it. One outbox event `action_run.approved`, `.approval_recorded` or `.rejected` |
| `ticket` | `409 use_decide_ticket`: request tickets are decided with `decideTicket` |

## Approvals inbox (`listApprovalInbox`, UX-0)

One `ApprovalInboxItem` per subject whose next step the caller may decide now, oldest request first, at most `limit` (default 50), `nextCursor` always null:

- **request tickets** (`approvalId` absent, decide with `decideTicket`): the `approvals` queue rule, waiting for a decision, readable (full or requester view, so a routed `employee` line manager sees their step) and `can(ticket.decide)` for the next step;
- **action runs** and **access sessions** (`approvalId` = the caller's pending step for `decideApproval`): `can(action_run.decide)` or `check_approver` with the JIT requirement on the first undecided step, for whoever `decideApproval` would let decide (identity runs need the ticket in the full view).

Each item carries the ticket title as `serialize` shows it to the caller (CID mask without need to know; absent when they do not read the ticket, for example an approver of another team deciding a run), requester and the person the access is for with display names, the entitlement (portal access requests) or firewall rule (portal firewall requests, object names only where the entity is visible to the caller), the risk class, `step` of `stepsTotal`, every step with its role label and status and, once decided, who decided and when, the four-eyes rule key (`FourEyesRule`) and the segregation-of-duties conflicts in full (as `getMyRequest` shows them to routed approvers). A ticket whose title or description is masked for the caller shows no entitlement, rule, person or conflicts. `maskedFields` (AN-083) names the title where `serialize` masked it, and each part of that summary the item withholds although the ticket has it (`requestedForId`, `entitlement`, `firewallRule`, `sodConflicts`; `requestedForName` and `riskClass` go with them); a cleared reader gets `[]` (`tests/portal/test_inbox_masked.py`). On a request ticket whose `updatedAt` or `closedAt` is masked for the caller, every step withholds `decidedAt` (`null`, `steps.decidedAt` named, AN-105); who decided stays. `listApprovals` leaves out a decided step of such a ticket, except one the caller decided: `Approval` has no `maskedFields`, the list has no total or cursor, and what it leaves out depends on the ticket's masking only (`decision_time_withheld`, `tests/portal/test_masked_step_times.py`). `cid` tickets shown are read-audited, suppression items included.

**Approval notes (AN-107).** `Approval.maskedFields` names `note` where the title or description of the subject's ticket is masked for the caller (a decider cleared for the ticket without need to know): a note is free text that can repeat them, so it keeps the marker, as they do (`approval_shown`). The approver reading their own note sees it. Every other reader gets `maskedFields: []` (`tests/actions_api/test_masked_approval_note.py`). The web reads pending approvals only, whose note is empty.

## Target labels (`targets.py`, UX-0)

`createActionRun`, `listActionRuns` and `getActionRun` return `targetDetails`: the targets in order with `label` (the entity's display name) and `ownerName` (a mail's mailbox owner through a `received` edge, a device's owner through an `owns` edge), resolved in the entity graph within the caller's visibility (business role and `ClassificationVisibility`). A hidden or unknown entity keeps its id only.

## Visibility

An approval, and the action run behind it, is visible to whoever may read its ticket, and to deciders: a role whose policy rules include the decide action for that subject, cleared for the ticket's classification. An approver usually does not work the ticket's queue but needs the run's parameters and targets to decide. Everyone else gets 404.

## Module actions (AN-034)

A KNOTS module that builds its own runs (as `vibesoar_api.cti` builds a sighting's `cti.publish_objects`) registers its action specs for its idempotency key prefix with `runtime.add_module_actions(prefix, specs)`; the prefix holds `:`, which no client key may. `decideApproval` and the inbox then decide and show those runs with the module's spec (`runtime.run_spec`: the module's spec for a key with its prefix, else the catalog's). `GET /actions` never lists a module action and `createActionRun` refuses it as an unknown action, so only the module creates such a run.

## Wiring

`add_connector_factory(factory)` registers a connector for this API process (the demo wiring adds the mock suite, see `vibesoar_api.demo`); the registry is built on first use. Tests call `configure(registry)` or override `get_registry`. Without connectors the catalog is empty and every request is an unknown action. The deferrer is `vibesoar_api.identity.deps.get_deferrer` (tests override it).

## Tests

`apps/api/tests/actions_api/` (catalog, connector health, idempotency, reserved keys, invalid params, dry run, role ceiling, scope, hidden tickets, critical two-step four-eyes, self-approval, rejection, blast radius, visibility), `apps/api/tests/access/test_review_routes.py` (access sessions through `decideApproval`) and `apps/api/tests/identity/test_decide_approval.py` (identity runs through `decideApproval`).
