# Ticketing core (`vibesoar_api.tickets`, VS-013, KN-011)

Tickets with workflow enforcement, assignment, child tasks, SLA clocks and four-eyes decisions for request tickets. Queues live in `vibesoar_api.queues`.

## Routes (all under `/api/v1`, paths and models from `vibesoar_contracts.routes`)

| Operation | Route | Notes |
|---|---|---|
| `listTickets` | `GET /tickets` | Every `TicketQuery` sort and filter (below), keyset cursor pagination. Never an insider case (below) |
| `listTicketStubs` | `GET /ticket-stubs` | Insider risk cases as `TicketStub` (AN-023, below) |
| `createTicket` | `POST /tickets` | ID = `TICKET_PREFIX[type]` + `nextval('ticket_number_seq')`, initial state of the workflow; optional `dueAt` and `serviceIds` (known services, else `422`) |
| `getTicket` | `GET /tickets/{ticketId}` | |
| `updateTicket` | `PATCH /tickets/{ticketId}` | Title, description, priority (`ticket.update`); classification (`ticket.reclassify`) |
| `transitionTicket` | `POST /tickets/{ticketId}/transitions` | `409 invalid_transition` with `details.allowedNextStates` |
| `assignTicket` | `POST /tickets/{ticketId}/assignment` | Assignee must be an active member of the (new) group. A `data_breach` never leaves its controller's DPO team: a move to another group is `409 breach_team_fixed`, whoever asks (AN-046) |
| `decideTicket` | `POST /tickets/{ticketId}/decision` | Approve or reject the next approval step |
| `listChildTickets`, `createChildTicket` | `/tickets/{ticketId}/children` | Child tasks for other groups; creating one needs `ticket.update` on the parent |
| `getTicketContext` | `GET /tickets/{ticketId}/context` | Sections filled by enrichment (VS-021); full view only |
| `watchTicket`, `unwatchTicket` | `PUT`, `DELETE /tickets/{ticketId}/watch` | Follow a ticket without working on it; idempotent, answers the ticket with `watching` |
| `listWorkflows`, `listAssignmentGroups`, `listSlaPolicies` | reference data; every group carries its `topic` (ADR 0020 U4) | Any authenticated caller |

Errors are `ErrorResponse`. A ticket that does not exist and one the caller may not read both answer `404`. Unknown groups, assignees, parents or SLA policies answer `422 validation_failed` with `details.field`.

## Lists (KN-011)

`listTickets` and `listQueueTickets` take `TicketQuery` (`listing.py`). List filters match any of their values; different filters must all match.

| Parameter | Meaning |
|---|---|
| `type`, `state`, `priority`, `classification`, `assignmentGroupId` | Multi-value (`?type=incident&type=problem`), at most 20 values each |
| `assigneeId`, `requesterId`, `parentId` | Exact match |
| `q` | 2 to 200 characters, case-insensitive substring of the ID or the title. `%` and `_` are literal |
| `createdFrom`, `createdTo` | Inclusive range on `createdAt`; `createdFrom` after `createdTo` answers 422 |
| `slaStatus` | Multi-value `ok`, `at_risk`, `breached` (`SlaStatus`): `breached` when a clock is breached (open past due, met late or marked), `at_risk` when not breached and an open clock is due within 60 minutes (`sla.AT_RISK`, the web badge's rule), `ok` otherwise (also without clocks). Exact in SQL (`listing.sla_status_sql` on `ticket_sla_clocks`) and checked again per ticket. Never matches a ticket whose `sla` the caller does not see (requester view, `sla` as a CID field without need to know) |
| `tag`, `excludeTag` | Tag IDs (LV-014): `tag` is "any of", `excludeTag` "none of", multi-value. Both at once with the same ID answers 422 |
| `includeTesting` | `false` (default): items tagged `testing` are left out (`TicketQuery.excluded_tags`); `true` shows them. `tag=testing` needs `includeTesting=true`, and `excludeTag=testing` with `includeTesting=true` answers 422 |
| `status` | `open` (default), `closed` or `all`. Closed means a closed state of the ticket's own workflow (`WorkflowDefinition.closed_states`, the same rule as the `closed_at` trigger of migration 0011) |
| `involved=me` | Requester, creator, assignee, approver (decided or assigned), watcher, mentioned, the person a request is for, or data owner (`vibesoar_policy.involved`). Watched and mentioned tickets appear only while the caller can read them anyway |
| `sort`, `order` | `priority` (critical first in `desc`), `createdAt` (default), `updatedAt`, `dueAt`, `state`, `id`, `title`, `type`, `assignmentGroupId`, `assigneeId`, `slaDueAt` (the next open SLA deadline: the earliest `dueAt` of the clocks not yet met; nulls last); `asc` or `desc` (default). `title`, `type`, `assignmentGroupId` and `assigneeId` order bytewise (collation `C`) |
| `cursor`, `limit` | Opaque keyset cursor, 1 to 200 items (default 50) |

- **Keyset pagination** (`pagination.py`) on `(sort key, id)` with the ID as tie breaker in the same direction, so paging is stable under every sort, also across equal keys. The priority key is `priority_rank()`, the expression of `ix_tickets_priority_rank_id`. `updatedAt`, `dueAt`, `assigneeId` and `slaDueAt` may be null: null keys come last in both directions. `slaDueAt` is a correlated `min(due_at)` over the ticket's open clocks (primary key `(ticket_id, name)`, no extra index or column) and the cursor's key comes from the same hydrated clocks; a sort by it leaves out tickets whose SLA the caller does not see. A `title` cursor holds the title of the last ticket returned (it was just shown to the caller); a sort by a field the caller does not see on a ticket (a masked CID title, the requester view's team) leaves that ticket out. A cursor of another sort or order, or one not issued here, answers 422.
- **Cursors carry nothing new**: sort, order, key and ID of the last ticket returned to the caller. A tampered cursor only moves the start of the page. `total` is always null: a list never counts beyond what it returns.
- **No oracle through filters, sorts or `q`** (one rule, AN-085). Rows are pre-filtered in SQL (a superset), then each passes the read policy and a check with the policy data. A filter or a sort that reads a field the caller does not see on that ticket (a CID field without need-to-know, or a field the requester view hides) leaves the ticket out, whatever its value, and `q` matches the title only where the caller sees it. So a masked CID title cannot be probed letter by letter, and no masked value decides whether a ticket is listed or where. The fields each filter reads (`listing.from_query`): `priority`, `assignmentGroupId`, `assigneeId`, `requesterId`, `parentId` and `slaStatus` their own field; every sort its field (`SORT_FIELD`); `involved=me` `assigneeId`, `requesterId` and `createdBy` (`listing.INVOLVEMENT_FIELDS`); `tag` and `excludeTag` with a team tag `tags` (the system tags stay visible on a masked `tags`, so `testing` decides for everyone); a queue's own filters what its `QueueSpec.fields` names (`Assigned to me` `assigneeId`, `Requested by me` `requesterId`, `Involving me` the involvement fields). **Known choice:** a team queue names no field, so a member of the team sees in their team's queue that a ticket with a masked team is the team's: the team is their need to know. Tests: `tests/tickets/test_masked_probes.py` (one probe per filter, sort and queue: the ticket is listed while the field is visible, and neither a matching nor another value lists it once masked).
- **Read scope in SQL** (`listing.reader_scope`, security review L4): every list is narrowed to a superset of what the caller may read (raised by them, an approval step of theirs, grants; for business roles also their teams, assigned to them, data owner, internal request tickets behind a provenance record for scope `provenance`, waiting requests for scope `approval`, the ticket types a role reads with scope `global` by type (`vibesoar_policy.engine.globally_read_types`, GP-009); no narrowing for `auditor`). The policy still decides each ticket. One list request examines at most 20 batches of 100 rows (`LIST_MAX_BATCHES`), a queue count 50; when the cap is reached the page holds what was found, with a cursor after the last ticket returned, or none. Queue counts are then a lower bound.
- **Tags** (`tagging.py`, LV-014): every ticket response carries `tags` (sorted IDs from the catalog, `vibesoar_api.tags`). The requester view shows the system tags only (`testing`, `migrated-history`), so the tag filters decide on the tags the caller sees: a team tag never finds or drops a requester-view ticket. The SQL half narrows by `tag` and by the excluded system tags (index `(tag_id, ticket_id)`); every view shows those. Lists, queues, queue counts and the home page all go through `listing.from_query`, so `testing` is left out by default everywhere.
- **The active policy** (CONFIG CF-012, ADR 0017): every rule lookup of the API reads `vibesoar_policy.active_policy()`, never a module table (`RULES`, `TYPE_READ_RULES`, `ROUTED_REQUIREMENTS`, ...) or `BASELINE`. `reader_scope` takes the `ticket.read` scopes and the per-type reads from the active `PolicySet` and builds its SQL from enum members only (a `Scope` picks a fixed term, ticket types are bound as `TicketType` values), so a list and a single read follow the same policy under `use_policy(...)`. The same holds for the queues (`vibesoar_api.queues`), JIT access (`vibesoar_api.access`: open incident states, the session requirement, the decide rule), the approvals inbox and action-run visibility (`vibesoar_api.actions_api`), routed request steps and the role order of `getMe`. The repository rule VL-5 (`packages/lint`, run by `make lint` through `vs-repo-lint rules`) refuses an import of a rule table anywhere under `apps/`, and `BASELINE` in source modules. Tests: `tests/tickets/test_active_policy.py`, `tests/access/test_active_policy.py`, `tests/actions_api/test_active_policy.py`.
- **The SOC reads every firewall ticket** (GAPS GP-009, decision of the user): `analyst_l1`, `analyst_l2`, `incident_responder` and `soc_lead` read and may watch every `firewall_request`, `firewall_change` and `rule_recertification` ticket, read only (`vibesoar_policy.engine.TYPE_READ_RULES`). `getTicket`, the activity feed, `listTickets` (`status=all`, `q`, `type`, ...), `search` and the rule's provenance approvals (`getEntityProvenance`) all follow the one policy decision, because `reader_scope` adds `type IN (...)` from `globally_read_types`. Comment, update, transition, assignment, decision and action runs answer 403 as before; the classification cap, CID masking and the `ticket.read` audit of `cid` tickets are unchanged; identity requests (`ACC-*`) keep the provenance trail (404 outside it). Work queues are not widened: a queue is a team's (`vibesoar_api.queues`). Row level security gates by classification and grants only, so no migration was needed. Tests: `tests/tickets/test_soc_firewall_read.py`; the trail tests (`tests/tickets/test_provenance_trail.py`) now use an access request.
- **Canary test items** (`canary_items.py`, GAPS GP-006, decision G3): `hydrate` sets `LoadedTicket.canary_item` for a work item of `knots-canary` tagged `testing` whose linked signals are all `testing` and registered by a canary run (`vibesoar_policy.testing.is_canary_item`), so every module that reads tickets through `tickets.service` applies the same rule. `soc_lead` (activated) and `auditor` read them, read only: every mutation answers 403 (`test_item_read_only`) or 404, writes nothing. `reader_scope` adds `canary_item_sql()` for `soc_lead`; like every `testing` item they show only with `includeTesting=true`. A look-alike alert or forged test markers (the tag and the team without a registered signal) are no canary item. Tests: `tests/tickets/test_canary_items.py`.
- **CID masking and the classification cap** are the same as for `getTicket`: row level security first, then `ticket_view()` per row, then `serialize_ticket`. Involvement never lifts the cap. Every `cid` ticket returned gets a read audit record.
- **A DPO reads the parent incident of their breach** (AN-058, ADR 0028 PD7, scope `breach_parent` in the analyst `rbac` version): `hydrate` fills `LoadedTicket.breach_children` with the team and assignee of each direct `data_breach` child of an incident (`service.breach_children`, in the caller's session, so a breach above their clearance never opens its parent; skipped when the active policy has no `breach_parent` rule, as in the shipped baseline). Every module that reads through `hydrate` follows (single read, lists, queues, search, activity feed, entities, signals, compliance). `reader_scope` adds the same scope in SQL (`_breach_parents`: the direct parent of a breach the caller works, for a role that works breaches, `service.breach_parent_types`), so a list shows exactly what a single read shows. Row level security returns a `cid` parent masked (`authz.rls.masked_cid_ids`). The read is read only: CID masked, no reveal, no signals, no comment, update, transition, assignment or child, no watch (`watchers`, 403 `breach_parent_read_only`) and no mention notification (`activity.policy.mention_recipients`). A grandparent, a sibling, an incident without a breach and the parent of the other DPO team's breach answer 404. Tests: `tests/tickets/test_breach_parent.py`; the list benchmark `tests/tickets/test_list_latency.py` (`make py-bench`, p95 of a page of 50 at most 300 ms for an analyst and a DPO).

## Insider risk cases: no path from a person (ADR 0029 IR3, IR4; AN-023)

- **No list, queue, count, home page number, `involved` filter or search carries an
  insider case**, for any reader: the owning team, `auditor` and a reveal holder included.
  `service.scan_views` (every list, queue, queue count and the home page, through
  `listing.from_query`) selects with `service.not_insider_case()`, and `LoadedTicket.view`
  answers `None` for an `insider_case`, so a module that selects tickets itself and hydrates
  them cannot read one either (`readable`, `serialize` paths, the UEBA risk page, search,
  reference links). Single reads were already closed by AN-022 (`service.load`).
- **`listTicketStubs`** (`stubs.py`) is the one list of insider cases: `Page[TicketStub]`
  (id, type, state, team, created and review dates, the fixed title "Insider risk case";
  never the description, the requester, the assignee, the priority, the classification or
  anything of the subject). Its readers are exactly `getInsiderCaseStub`'s, decided per
  case by `vibesoar_policy.insider.read_level` on the case's facts (`stub`, `case`,
  `identity`): the SOC roles that read tickets, the owning team with the topic `insider`,
  `auditor`, a case role while named on the case or with a step pending. Nobody else, and
  nobody while no `rbac` version names `insider_case`; a deleted case is left out.
- It takes `listTickets`' query so the web can send the list's query unchanged, but only
  `status`, `state`, `type` (with `insider_case`), `createdFrom`, `createdTo`, the sorts
  `createdAt` and `state`, `order`, `cursor` and `limit` can match. Any other filter
  (`priority`, `classification`, `assignmentGroupId`, `assigneeId`, `requesterId`,
  `parentId`, `q`, `tag`, `excludeTag`, `slaStatus`, `involved`) or sort gives an empty
  page: no person, text or tag ever selects a stub. `testing` is left out unless
  `includeTesting`. Not audited (a stub is no read of the case).
- Tests: `tests/tickets/insider_paths/` (in AN-022's insider world, with a reader `omni`
  who holds every other right, the case's reveal included): every list, queue and search
  for nine readers, the queue counts and SLA numbers before and after a case, the stub list
  per reader and per filter, the person sweep over every `GET` route
  (`test_sweep.py`), and one test per path of IR4 (`test_person_paths.py`).

- **Import order:** `stubs.py` (and `activity/insider_note.py`) import `vibesoar_api.insider_cases` inside the function that uses it, never at module level: the package's `__init__` loads its routes, whose imports lead back into `identity` and `tickets`, and a module-level import crashed the identity reconciler at start. `tests/tickets/test_import_order.py` imports each compose entry point and each `vibesoar_api` subpackage first, in a fresh `python -I`, so no import order can hide a cycle.

## Description HTML (UX-0)

Every ticket serialized by `serialize_ticket` carries `descriptionHtml`: `descriptionMd` as the caller sees it, rendered by `vibesoar_markdown.render` (markdown-it with HTML disabled, sanitized with nh3, references not linked). It is computed after CID masking and after the requester view, so a masked description renders as the CID mask and a hidden description has no HTML. The web sanitizes it again (DOMPurify) before inserting it.

## Approval steps (UX-0)

`approval_steps.ticket_steps` describes the approval of request tickets in role terms for the requester's progress (`MyRequest.approvalSteps`) and the approvals inbox: the requirement the four-eyes engine applies (`requirement_for_request` with the stored step assignees; once a routed request no longer waits, its routed steps stay shown after `release_assignments`), a label per step (`four_eyes.step_labels`: `line_manager`, `service_owner`, `data_owner`, `team_approver`, `approver`, ...), the rule key (`FourEyesRule`) and the status of each step from the latest decision (`pending`, `approved`, `rejected`, `skipped` after a rejection or once closed).

## Views and involvement

- `service.hydrate` loads what the policy needs per ticket: data owner, decisions, provenance links, watchers (`ticket_watchers`, under RLS like its ticket), approvers and routed step assignees (`approvals.approver_id` and `assigned_to`), mentions (`notifications` of kind `mention`), `requested_for_id` and affected services. `LoadedTicket.resource` passes all of it to `vibesoar_policy`.
- **Watches and mentions never grant access** (security review M1, L1). They only decide `involved=me`, the `watching` queue, `Ticket.watching` and notifications. A watch kept after leaving a team grants nothing; the ticket disappears from the caller's lists.
- **Routed assignees** (security review L5): a pending `assigned_to` names its person only while the ticket waits for approval and routing applies (every step assigned to a distinct person). When a request leaves `waiting_for_approval` (decision or transition), `assigned_to` is cleared on the steps nobody decided (`mutations.release_assignments`); who decided stays named.
- **Full or requester view** (`vibesoar_policy.ticket_view`, ADR 0012). The requester view applies to a caller who reads the ticket only through `employee`. It shows the item's fields without `priority`, `assignmentGroupId`, `assigneeId`, `parentId`, `slaPolicyId`, `sla`, `serviceIds`, `source` and `cidFields` (emptied: `null` or `[]`; both `Ticket.priority` and `Ticket.assignmentGroupId` are optional in the contract for this view only), and without `createdBy` unless that is the requester; filters and sorts on those never match.
- **Deny by default for the requester view.** `service.readable()` and `service.require_readable()` accept the full view only, so every other module that reads ticket-bound data (actions, entities, context, children, compliance, firewall, identity) answers 404 to a requester-view caller. Only `getTicket`, the lists, watching, `decideTicket` (routed approvers such as an `employee` line manager) and the activity feed opt in (`requester_view=True`). Every mutation besides those answers 404 too.
- An `employee` without a business role is listed only what names them: the lists add a SQL narrowing (`listing.reader_scope`), and the policy decides per row.

## Watchers

- A watch is a notification subscription, never an access grant. `watchTicket` needs `ticket.watch`: current read access. No read access answers 404, read without the right to watch (`auditor`) 403 `no_rule`. A read that comes only from `breach_parent` (a DPO on their breach's parent incident, AN-058) answers 403 `breach_parent_read_only`: that read is read only, and a watch would send its notifications. `unwatchTicket` needs no rule, but answers 404 if the caller does not read the ticket.
- Both are idempotent; a change inserts or deletes one `ticket_watchers` row with `RETURNING` and emits exactly one event (`ticket.watched`, `ticket.unwatched`), so concurrent requests never emit twice. Each event becomes one activity note ("R. Keller started watching this ticket") and one audit record.
- `Ticket.watching` is true when the caller watches the ticket; other watchers are never returned.
- `Ticket.mayWatch` (AN-063) is true when `watchTicket` would let the caller start watching: `service.may_watch`, the same rule the route refuses by (`ticket.watch`, and not a read only as a breach's parent). It is set on every read through `serialize` (single read, lists, the watch answers); the web offers Watch only where it is true. Tests: `test_breach_parent.py::test_may_watch_on_the_read_is_what_the_watch_route_answers` (the DPO on the parent, the SOC analyst, internal audit).

## Authorization

- Requests use `get_authorized_session`, so row level security (VS-011, migration 0004) hides tickets above the caller's clearance. The API must connect as a non-owner member of `app_rw`; the tests do (`SET LOCAL ROLE app_rw`).
- On top, every ticket passes `ticket_view()` (scope, roles, grants, involvement). Lists apply the same check per row, so they never show what `getTicket` would hide.
- Mutations check `ticket.create`, `ticket.update`, `ticket.transition`, `ticket.assign`, `ticket.decide` with `vibesoar_policy` and answer `403 forbidden` with `details.reason`.
- `createdBy` and `requesterId` are always the caller. A request body naming another requester answers `403` (`requester_must_be_caller`): delegations are not modelled, and a foreign requester would let an approver approve their own request (NFR-05).
- A caller missing from `users` (directory cache) is added on their first write, because `created_by` and `approver_id` reference it.
- Responses go through `serialize_ticket`: CID is masked without need-to-know. On a `cid` ticket without need-to-know, context sections come back with empty `data` and a masked `message`.
- **`maskedFields` (AN-079, NFR-07).** Every ticket says which of its fields were masked for this reader: `serialize_ticket` names each non-null field it replaced (`TicketMaskedField`: `title` and `descriptionMd` on every `cid` ticket, plus its `cidFields`; `descriptionHtml` follows `descriptionMd`), read before masking, so a real text that equals the marker is never named and a cleared reader always gets `[]`. `cidFields` takes the same closed enum: every ticket field except `NEVER_MASKED` (`id`, `type`, `state`, `classification`, `createdAt`, the masking fields, the derived `descriptionHtml` and the caller's `watching` and `mayWatch`), so `dueAt`, `assigneeId` or `sla` as a CID field are named like the texts (`tests/authz/test_serializers.py::test_every_ticket_field_is_maskable_or_named_never_masked`). A withheld context section carries `maskedFields: ["message", "data"]`. The free text (`title`, `descriptionMd`) keeps the marker for API clients that read it; **every other masked field is withheld** (AN-085, `vibesoar_policy.mask_fields`): `null`, or `[]` for a list, so the answer is always a valid `Ticket` and a person, a team or a priority never reaches a reader without need to know (`tests/tickets/test_masked_non_text.py`, parametrized over every `TicketMaskedField`). A masked `tags` keeps the system tags (`testing`), which every reader sees. Nothing is refused in `cidFields`, so no stored row changes. The web decides from the list only (`apps/web/src/ticket/masked.ts`), never from the value or from an empty value.
- **A masked field is never changed blind (AN-085).** `updateTicket` with a `title`, `descriptionMd` or `priority` the caller reads masked, and `assignTicket` where the team or the assignee is masked, answer 403 `masked_field` (`details.fields`) before the sent value is compared with the stored one: the same answer for every value, no change and no activity entry. Each such refusal is committed as one audit-only `denied` record (AN-106, NFR-06: `ticket.update` or `ticket.assign` on the ticket, with `operation`, `status`, `code`, `reason` and the masked field names in `fields`, never a stored or a sent value; nothing logged), so an auditor sees an uncleared caller probing a masked ticket. `mutations.refuse_masked` writes it for every caller, the tag routes included (`ticket.tag_change`, AN-096). Before, an unchanged value answered 200 (no change) and another one 403 or 200 with a recorded change, which told the reader the stored value. (An uncleared reader of a `cid` ticket has no `ticket.assign` anyway: `assignTicket` answers 403 `classification` the same for every value.) Every answer built through `service.serialize` carries it (get, lists, queues, children, peeks, create and changes, tags, advisories, reports, breach creation, the inbox's and the portal's own reading of it: `portal.service._view` masks the outcome where the title is in the list, never by comparing the title). Tests: `tests/tickets/test_masked_fields.py`, `tests/authz/test_serializers.py`, `tests/portal/test_masked_outcome.py`, `tests/tickets/test_masked_refusal_audit.py` (every masked refusal path: one `denied` record, no value, the hash chain verifies, the answer unchanged).
- **List rows name their masked fields too (AN-083).** `SearchResult` (`SearchResultMaskedField`: `title`), `ApprovalInboxItem` (`ApprovalInboxMaskedField`: `title`, and the summary of a request ticket whose text is masked: `requestedForId`, `entitlement`, `firewallRule`, `sodConflicts`, each where the ticket has it), `MyRequest` (`MyRequestMaskedField`: `title`, `outcome`), `RiskTicket` (`RiskTicketMaskedField`: `title`, `priority`, a masked priority withheld as `null`) and `ActivityEntry` (`ActivityEntryMaskedField`: `textMd`, in a `cid` context `entityRef` and `eventRef`, a comment's `attachments`; named whatever the entry held) take the names from this serialization's `maskedFields`, never from the value; a cleared reader gets `[]`. Queue rows are tickets and carried the list already. The web shows the placeholder from these lists (`isMasked`). A firewall change names its masked `reasonMd` in `FirewallChange.maskedFields` (AN-107), its record entity in `Entity.maskedFields` (AN-109), and a rule's provenance its masked `reason` and `nextReviewAt` in `Provenance.maskedFields` and `RuleProvenance.maskedFields` (AN-109, AN-113). The insider objects carry their own `masked` flag (AN-063).
- Every `cid` ticket returned by `getTicket`, `listTickets`, `listChildTickets`, `getTicketContext` and queue lists gets a read audit record (`vibesoar_api.audit.record_ticket_read`), committed before the response.

## Workflows

The workflows are data in `vibesoar_contracts.workflows`. `approved` and `rejected` are reached only through `decideTicket`, so four-eyes cannot be skipped. The one exception: a type whose requirement has no steps (leavers) may go from `waiting_for_approval` to `approved` by a transition. A security exception waits for its decision in `assessing` instead of `waiting_for_approval` (`vibesoar_policy.model.DECISION_STATES`); from there, too, only `decideTicket` approves or rejects. `allowedNextStates` lists only what `transitionTicket` accepts.

## Decisions (four-eyes, VS-011)

The next step comes from `vibesoar_policy.four_eyes.requirement_for_request`: `REQUEST_REQUIREMENTS`, or for a portal access request whose two steps routing assigned to two distinct people (`approvals.assigned_to`) `ROUTED_REQUIREMENTS`, decided by exactly those people in order. A routed decision fills the pending row of its step instead of adding one. Neither the requester nor the creator may decide, one person fills at most one step, and one rejection ends the request. Each decision is an `approvals` row. When all steps are approved the ticket moves to `approved`; a rejection moves it to `rejected`. A security exception (one step, any approver who is not a party) is approved only with recorded details whose expiry lies ahead (`409 details_missing`, `expiry_passed`); the approval sets `exception_details.approved_at`, from which its 12 months run. The approvals queue and the approver's read scope cover exceptions in `assessing`. Decision states other than "waiting" answer `409 conflict` (`not_waiting_for_approval`, `not_approvable`). The data owner of a request is the `business_owner_id` of the provenance it created (`provenance.request_ticket_id`). The approval note holds at most 2 000 characters (`approvals.note`).

## Classification

Raising the classification is allowed in scope up to the caller's clearance. Lowering it needs an approved reclassification (`authorize_reclassification`); the contract has no route to propose or approve one yet, so a downgrade currently always answers `403 not_approved`. Leaving `cid` clears `cidFields`. A child ticket is never classified below its parent.

## SLA

`sla_policies.targets` holds either `{"targets": [{"name", "minutes", "businessHours"}]}` or `{"<name>": <minutes> | {"minutes", "businessHours"}}`. Malformed rows are skipped. Policies form families by id prefix: `incident-*` for incidents, `request-*` for requests and tasks (as in the demo seed). A new ticket gets the named policy, or the first policy for its priority of its own family, else one of no family; a policy of the other family is never chosen and naming one answers `422` (a request never gets incident clocks). A priority change switches to that priority's policy the same way and restarts open clocks from `createdAt`. Business-hours targets count whole working days (Monday to Friday, Europe/Zurich, no holidays). `containment` stops at `contained` or later, `resolution` at `resolved`, `implemented`, `closed` or `rejected`, any other clock when the ticket leaves its initial state. `breached` is true when a clock was met late or is overdue now.

## Events

Exactly one outbox event per mutation; a request that changes nothing emits none. Aggregate `ticket`, actor the caller, payload always with `ticketId`:

| Event | Payload |
|---|---|
| `ticket.created` | `type`, `state`, `priority`, `classification`, `assignmentGroupId`, `assigneeId`, `parentId`, `slaPolicyId`, `dueAt`, `serviceIds` |
| `ticket.updated` | `fields`, plus `previousPriority`/`priority`, `previousClassification`/`classification`, `slaPolicyId` when changed |
| `ticket.transitioned` | `fromState`, `toState`, `slaMet`, `noteMd` (or `noteSha256` on `cid` tickets) |
| `ticket.assigned` | `assigneeId`, `assignmentGroupId`, `previousAssigneeId`, `previousAssignmentGroupId`; `verb`/`object` when the group changes |
| `ticket.decided` | `verb` (`approved`/`rejected`), `object` (`approval step 1 of 2`), `decision`, `step`, `stepsRequired`, `approvalStatus`, `fromState`, `toState`, `slaMet`, note as above |
| `ticket.watched`, `ticket.unwatched` | `verb` (`started watching`/`stopped watching`), `object` (`this ticket`), `watcherId` |
| `ticket.update`, `ticket.assign` (refused, masked field) | `operation` (`updateTicket`, `assignTicket`), `status` (403), `code` (`forbidden`), `reason` (`masked_field`), `fields` (the masked field names); never a value. Audit only: outcome `denied`, no activity entry (AN-106) |

Titles and descriptions never enter the outbox. The activity consumer (VS-014) and the audit writer (VS-012) turn each event into one activity entry and one audit record; `tests/tickets/test_integration.py` runs both writers to prove it.

## Tests

`apps/api/tests/tickets/` uses a throwaway database (same pattern as `packages/db/tests/conftest.py`), seeds as owner, then runs every request as `app_rw` inside one rolled-back transaction with a savepoint per request.

## Open points

- Counts and lists scan the matching tickets through the policy in batches of 100. Fine for the demo; a large deployment would push the scope into SQL.
