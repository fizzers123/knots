# Queues (`vibesoar_api.queues`, VS-013, KN-011)

| Operation | Route | Notes |
|---|---|---|
| `listQueues` | `GET /api/v1/queues` | The caller's queues with the count of their default list and `slaCounts` (`atRisk`, `breached`) |
| `listQueueTickets` | `GET /api/v1/queues/{queueId}/tickets` | `Page[Ticket]` with every filter and sort of `listTickets` (`TicketQuery`, default `status=open`) |

| Queue id | Kind | Content | Listed for |
|---|---|---|---|
| `<group id>` | `group` | Tickets of the assignment group | Members of the group with a business role; every group for roles that read all queues (`auditor`) |
| `mine` | `assigned_to_me` | Tickets assigned to the caller | Business roles that read tickets |
| `approvals` | `approvals` | Tickets waiting for a decision the caller may take now | Roles that decide tickets (`approver`, and `employee` for routed steps) |
| `involved` | `involved` | Requester, creator, assignee, approver, watcher, mentioned, the person a request is for or data owner (`involved=me`) | Every role that reads tickets |
| `requested_by_me` | `requested_by_me` | The caller is the requester | Every role that reads tickets |
| `watching` | `watching` | The caller watches the ticket and can still read it (a watch grants nothing) | Roles that may watch (not `auditor`) |

- `slaCounts` come from the same scan as `count` (`tickets.service.count_with_sla`), with the `slaStatus` rule of `listTickets`. A ticket whose SLA the caller does not see (requester view, `sla` as a masked CID field) counts in `count` only, so the counts never tell more than the list shows. `listQueueTickets?slaStatus=at_risk` lists what `atRisk` counts.
- Counts use the default query (`status=open`, so closed and resolved work items are not counted); `listQueueTickets?status=closed` or `all` lists them.
- Items tagged `testing` (canaries, scenario runs, rehearsals) are in no queue and no count by default (LV-014); `listQueueTickets?includeTesting=true` lists them. `tag` (any of) and `excludeTag` (none of) work as in `listTickets`. The system team `knots-canary` is never a queue, and every queue leaves its items out.
- **Firewall tickets for the SOC** (GP-009): the SOC roles read every firewall request, change and recertification (`listTickets`, search), but queues are not widened: Network Security's queue stays Network Security's, and a SOC analyst's queues and counts are those of their teams and their personal queues (a watched firewall ticket shows under `watching`).
- **Canary test items** (decision G3, GP-006): with `includeTesting=true` ("Show test items"), any queue of a caller who reads them (`soc_lead` activated, `auditor`) also lists the canary items, with the query's other filters (status, type, tags, ...), read only. They never count: `listQueues` counts the default view. Everyone else never sees them, with or without the switch.
- The approvals queue applies four-eyes: the caller's own requests, steps they already filled and steps for someone else (for example the data owner's step, or a routed step of another person) do not count.
- Mentioned and watched tickets count in `involved` and `watching` only while the caller can read them without the mention or watch.
- Counts and lists go through the same row level security and read policy as `listTickets` (`vibesoar_api.tickets.listing`), so a count never includes a ticket the caller cannot open, and involvement never lifts the classification cap. An `employee` reads the personal queues in the requester view. `cid` tickets in a list get a read audit record.
- **Topic** (RD-001, ADR 0020 U4): every team queue carries its team's `topic` (`detection_response`, `network_firewall`, `identity`, `exposure`, from `assignment_groups.topic`); personal queues carry `null`. The contract refuses a team queue without a topic and a personal queue with one. The web groups the sidebar by it and never maps team ids itself.
- A queue the caller does not have answers `404`. `platform_admin` has no queues.
- The personal queue ids are reserved: a group with one of these ids gets no group queue.
- Counts scan the matching tickets through the policy; fine for the demo, a large deployment would push the scope into SQL.
