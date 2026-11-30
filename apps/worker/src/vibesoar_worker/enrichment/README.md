# Enrichment (`vibesoar_worker.enrichment`, VS-021)

When a ticket is created, the worker asks the integrated products about the ticket's devices, users, mails and files and fills the seven context sections (`context_sections` table, served by `GET /tickets/{ticketId}/context`). Each section records its `source` (connector id), `fetchedAt`, `status` (`pending`, `ok`, `degraded`, `unavailable`) and, when it is not `ok`, a redacted `message`. If one product is down, only its own section is degraded (NFR-12).

## Triggers

| Task | Queue | Payload | When |
|---|---|---|---|
| `vibesoar.enrichment.enrich_ticket` | `enrichment` | `{"ticket_id": "SEC-INC-48213", "entity_ids": ["device:laptop-zh-0412", ...], "kinds": null}` | Deferred on ticket creation (detection VS-020 passes the alert's entity ids; the API may defer it with none). `kinds` refreshes only those sections. |
| `vibesoar.enrichment.sweep` | `enrichment` | none (periodic, every 10 s) | Queues enrichment for active security tickets (incident, threat hunt, problem, vulnerability, not resolved or closed, created in the last 30 days) that have missing sections, `pending` sections without a job in flight (the worker crashed), or sections `degraded` for longer than 5 minutes (only those are refreshed). |

```python
from vibesoar_worker.enrichment import defer_enrichment

await defer_enrichment("SEC-INC-48213", entity_ids=alert.entity_ids)
```

The payload is validated with Pydantic (`EnrichJob`) both when it is deferred and when it comes off the queue. Each job takes the procrastinate lock `enrichment:<ticketId>`, so enrichments of one ticket never run in parallel; the sweep skips tickets with such a job waiting or running. No outbox columns are used.

## What a ticket is about

Subjects, in this order, de-duplicated, at most 10 per kind:

1. `entity_ids` from the job.
2. `entityRef` of the ticket's activity entries.
3. Entity ids written in the title or description (`device:fs-zh01`), plus hostnames and mail addresses that the entity graph knows as aliases (`LAPTOP-ZH-0412`). A token the graph does not know (for example `FW-REQ-31402`) is ignored.

4. The subjects the ticket's saved sections were built for (BD-013, `subjects.looked_up`): the devices of `endpoint`, `network` (`nac`, `paths`, `devicesWithoutIp`, the not-found lists) and `vulnerabilities`, the users of `identity_risk` and `access`, the mails of `email`, the files of `sandbox`, the IP indicators of `indicatorTraffic`; found or not, never a relay such as `srcDeviceId`.

Aliases resolve to the canonical node (`user:jmeier@privatbank.example` becomes `user:jmeier`). Malformed ids are dropped.

Source 4 is why a refresh of some sections without entity ids (the sweep's retry of a `degraded` or stuck `pending` section, a `kinds`-only job) sees the same subjects as the first enrichment. Neither the job's `entity_ids` nor a title that named the host is stored anywhere else: SEC-INC-48198 (a seeded work item whose alert note has no `entityRef`, its device named only by the job) and SEC-INC-48243 (opened from signals that name IPs only, its host only in the routed title, which an analyst renamed) lost their device on such a refresh and showed "No device on this ticket." (`tests/enrichment/test_section_refresh.py`). The ticket page's Retry only reloads `GET /tickets/{ticketId}/context`; no API route queues an enrichment.

While it runs, the pipeline learns more: the endpoint section adds the users, mails and files named in the Defender alerts and the device IP, the network section the NAC IP, the email section the attachment hashes. Sections that need them wait for the endpoint (and the sandbox also for the email) section, at most `pivot_wait_seconds`.

## Sections

| Section | Connector(s) | Data (camelCase) |
|---|---|---|
| `endpoint` | `defender-endpoint` | `devices[]`: `deviceId`, `isolated`, `riskScore`, `machine`, `alerts`, `machineActions`, `timeline` (50) |
| `network` | `fortinac`, then `fortigate` | `nac[]`: `deviceId`, `zoneId`, `vlan`, `quarantined`, `ipAddress`, switch and port. `paths[]`: the device's flows from the firewall log (`dstIp`, `dstPort`, `app`, `sessions`, `lastSeen`, `ruleId` of the effective rule). `rules[]`: each rule matching a path with zones, services, `hitCount`, `lastHit`, `policy` (the normalized rule, when the address objects resolve; BD-006), `provenance`, `provenanceLink` (`objectId`, `requestTicketId`, e.g. `FW-REQ-31402`), `orphaned`, `paths` (indexes). `indicatorTraffic[]`: sessions towards the ticket's IP indicators that are not its devices (`srcIp`, `srcDeviceId` or null, `dstIp`, `indicatorId`, `dstPort`, `app`, `policyId`, `sessions`, `lastSeen`), for example the proxy reaching the C2 through rule #40; kept out of `paths` and `rules` |
| `email` | `defender-office` | `messages[]` (the ticket's mails), `campaign[]` (same sender: recipient, delivery location, `onThisTicket`) |
| `sandbox` | `anyrun` | `verdict` (worst), `reports[]`, `notAnalysed[]` |
| `identity_risk` | `entra-id` | `riskLevel` (highest), `users[]`: `riskLevel`, `riskState`, `user`, `risk`, `signIns` (20), `riskySignIns` |
| `vulnerabilities` | `tenable` | `summary` per severity, `exploitable`, `devices[]` with `findings` |
| `access` | `active-directory` | `users[]`: `account`, `groups[]` (`groupId`, `grantedByRequestId`, `provenanceLink`, `orphaned`), `resources[]` (share, `rights`, `viaGroupId`, the granting request, the resource's own request, `dataOwnerId`) |

Every section also has `data.sources[]`: per connector `connectorId`, `status`, `fetchedAt`, `message`. Subjects a product does not know (`HTTP 404`) are listed in `notFound` and do not degrade the section; malformed answers do.

Status rules:

- `ok`: every part answered. A part whose connector is not configured is listed in `sources` and named in `message`.
- `degraded`: a part failed (outage, timeout, circuit open, invalid answer, or no answer within the budget). `source` is the failing connector; data from the parts that answered is kept.
- `unavailable`: nothing to look up (`No device on this ticket.`) or no connector configured for it.

**`access` on Gold (NB-041).** With the Identity switch on `gold` (read only where the process runs a Gold runtime), `_shares` reads Identity's Gold `memberships` (`share_access`) instead of the directory's inventory: only what the latest inventory read holds, shares in its order, each ACE its own entry in the ACL's order with its rights exactly as the product sent them (a name, or a list). The `user` and `user_groups` queries are unchanged, so the section is identical. A directory whose latest scheduled read failed or is late degrades the part; its message names the scheduled read instead of the HTTP error (status, source and data are today's). The equivalence consumer `identity-access-shares` is registered in `ueba/collect.py`.

**`sandbox` and `vulnerabilities` on Gold (NB-092, `gold.py`).** `fetch_sandbox` reads Sandbox's Gold `sample_verdicts` (by key, one per file) instead of the `analysis` query, and `fetch_vulnerabilities` reads Ticketing's Gold `vulnerabilities` (by key, per device) for the devices and findings of Tenable's newest inventory read in Silver (`silver.inventory`; Gold never deletes, so a finding the scanner stopped listing is left out), with each device's asset id from that read. A part reads Gold only where the process runs a Gold runtime, the capability's latest switch is `gold` **and the switch's equivalence run compared this consumer** (`enrichment-sandbox`, `enrichment-vulnerabilities`): a switch made before the consumer existed leaves it on today's read until a new run compares it and a second admin switches again. A switch that cannot be read is today's read. On Gold, a subject Gold has no record of (a file not analysed yet, a device the newest read does not list) is asked as today; a source Gold's consumers treat as degraded (`source_degraded`: no successful scheduled read, the latest one failed or is older than three intervals, or a schema reject) and a store that cannot be read fail the part (the section is `degraded`, as a failed or malformed answer is today). A report or finding shows the product's names, its `None` fields left out and a device's findings in plugin order (Gold carries no product order); otherwise the section is today's (`tests/enrichment/test_gold_sandbox_vulnerabilities.py`). On Gold, a part answered from Gold cites no Bronze items (`bronzeRefs`): no request was made. The consumers register late, through `capability_data.tasks.REGISTRATIONS`.

## Service context of the hosts (KN-012)

After the sections, the run links the ticket to the services of its devices (all device subjects, including those discovered by the endpoint section) from the synced inventory (`vibesoar_worker.inventory.store.link_ticket_services`): new rows in `ticket_services` and, for a `vulnerability` without a due date, `dueAt` from the SLA of the strictest host (PROD tier 0: 7 days … DEV: 90 days). It reads the database only, never the CMDB, so a CMDB outage cannot degrade a section; it never fails the run. Which hosts link the ticket is decided by the pipeline's `service_linker` (KN-014): `enrichment.runtime` passes `vibesoar_worker.flows.enrichment.FlowServiceLinker`, which runs the enabled and promoted CMDB enrichment flow (`cmdb-service-context`, since NB-030 the notebook `capabilities/ticketing/enrich-service-context.ipynb`) and links only the hosts it emits (nothing if its run fails); only when no such flow is enabled and promoted does every host link the ticket. A change writes one `ticket.services_linked` event (one activity note, one audit record); `EnrichmentReport.services_linked` lists the new services. The section kinds are unchanged; the "Affected hosts" panel reads `getTicketServices` (`vibesoar_api.inventory`).

## Rules with provenance on the device paths (GP-001)

After the sections, the run looks at the network section it just built (`enrichment.rules.effective_rules`): every rule that is the **effective** rule of at least one device path (`paths[].ruleId`) and was created by a request ticket (`rules[].provenanceLink.requestTicketId`) gets **one system note per ticket and rule**, with `entityRef` = the rule:

> KNOTS found SMB to FS-ZH01 allowed by rule #88, created by FW-REQ-31402 via FortiGate

That reference is what the rest of KNOTS reads: the request ticket becomes readable for the people who work the incident (`vibesoar_api.tickets.service.provenance_links`, policy `Scope.PROVENANCE`), and the hosts the rule names (`/32`) are listed in the ticket's affected hosts (`vibesoar_api.inventory.service.ticket_host_ids`). It is product behaviour, not demo data: any ticket whose device crossed a rule with provenance gets it, and comments (which carry no `entityRef` when posted through the UI) are not needed for it.

- Left out: rules that only match a path another rule decided, orphaned rules (no request ticket), malformed ids. At most 10 notes per run.
- The text names the rule's services and destination objects (or, for a rule to `all`, the addresses reached, at most three), "allowed" or "blocked" from the rule's action, the policy number and the request ticket. No user, no section data, no CID.
- **Idempotent** (`store.add_rule_notes`): under a transaction-scoped advisory lock per ticket, a rule counts as noted if a `ticket.rule_found` event for it is still waiting for the activity writer, or a system note of the ticket carries it and its `event_ref` is such an event. A refresh, the sweep or a re-run never writes a second note; a note about the rule from another source (an action, a comment) does not replace it.
- A degraded NAC part keeps the firewall's rules, so the note is still written; a firewall outage writes none, and the next run that sees the rule writes it.
- `EnrichmentReport.rules_noted` lists the rules noted in this run; the log line `enrichment.rule_notes` names ticket and rule ids only.

## The section's rules and zones in the entity graph (BD-006)

The network section reads its rules straight from the firewall, so a rule can be on a work item before the rulebase import (`importFirewallRulebase`) has put it into the entity graph: a rule created on the firewall since the last import, or one a demo story planted (SEC-INC-48240's rule #61). Its links ("Rule #61" in the tables, the rule cards, the header's `/rules/61`) then opened an empty drawer. So after the sections, and before the rule notes that reference the rules, the run resolves what the section shows (`enrichment.graph.resolve_network`):

- The firewall part also reads the address objects (`address_objects`, best effort) and gives each rule its normalized `policy` (`RuleSnapshot`: zone ids, address objects with networks, services, ports, action, enabled), the same as the rulebase import computes. An unresolvable object (FQDN, unknown name) leaves `policy` out; a failing query never degrades the section.
- Each rule of `rules[]` the graph does not know becomes a `firewall_rule` node: `Rule #<policy id> <name>`, source `fortigate`, classification `internal`, attributes `policy`, `firewall`, `service`, `hitCount`, `lastHit`, `comments`. A known rule keeps what the import, a verified change or the seed wrote; only missing keys (and the source) are added, and the classification is never touched. Each zone a rule or the NAC names becomes a `zone` node if unknown; the rule gets `located_in` its source zone and `allowed_by` its destination zone, like the import.
- Provenance only for a rule without a row, from the firewall's report, as the first import takes it: a request ticket, business owner or technical owner group that KNOTS does not know is not recorded (the rule is orphaned, "No request"); next review one year after the rule's creation, or after now. KNOTS owns the row afterwards. Enrichment opens no ticket: the rulebase import still opens the FW-RCT of an orphaned rule, and its next run merges its attributes over the node.
- One `entity.upserted` per new or changed node and one `entity.edge_upserted` per new edge (aggregate `entity`, no actor, no attribute values), recorded by the audit writer. No activity entry: no ticket changed. `EnrichmentReport.entities_resolved` lists the nodes created; the log line `enrichment.graph_resolved` names entity ids and counts only. A database error is logged and never fails the run.
- Need-to-know is unchanged: the nodes are internal staff data, so `getEntity` still answers 404 to a caller without a business role.

## The users the directory sections found in the entity graph (FT-091)

Only detection created `user:` nodes, from the entities of an alert it ingested. A work item whose alerts KNOTS never ingested, a seeded history story such as SEC-INC-48198 (its job names the story's entities, `history_subjects` of the live reset), showed its user in `identity_risk` and `access` while the graph did not know them: the user's entity page was empty, and KNOTS Simple UEBA, which scores only users of the graph (`not_in_graph`), skipped the demo's highest score, `u10227`, so its risk page answered 404. So after the sections the run also resolves the users (`enrichment.graph.resolve_users`):

- Each user in `users[]` of `identity_risk` (Entra ID) or `access` (the directory) the graph does not know becomes a `user` node: the product's display name (`user.displayName`, `account.displayName`; else the login), classification `internal`, the section's connector as source, its id as alias. Never a user of `notFound`, never ticket data.
- A known user (detection's node, the seed's people) keeps its name and attributes; only the source is added once.
- The same events as above (`entity.upserted` without values), `entities_resolved` lists the users created, the log line `enrichment.users_resolved` carries counts only. A database error is logged and never fails the run.

## Timing (acceptance: all seven sections within 15 s)

All sections run concurrently and are saved the moment each one is done, so the UI fills progressively; missing ones show `pending` first. The whole run is bounded by `VIBESOAR_ENRICHMENT_BUDGET_SECONDS` (default 12): a product that hangs ends as `degraded` with `"<connector>: no answer within 12 s"`. The SDK runner's own call timeout (10 s) and circuit breaker apply underneath.

## Events, logs, security

- Each newly found effective rule with provenance writes one outbox event `ticket.rule_found` (aggregate `ticket`, no actor; payload `verb`, `object`, `via` `fortigate`, `viaLabel`, `entityRef` = the rule, `requestTicketId`): one system note and one audit record (see above).
- A run whose section statuses differ from before writes one outbox event `ticket.enriched` (aggregate `ticket`, no actor), which the activity writer turns into a system note ("KNOTS enriched this ticket with 6 of 7 context sections, degraded: vulnerabilities via Enrichment") and the audit writer into one record. The payload holds kinds, statuses and connector ids only, never section data (NFR-07). An unchanged re-run writes nothing.
- Logs (`vibesoar.enrichment`) carry the ticket id, statuses and timings, never section data.
- Connector output passes the SDK runner (validation and secret redaction, NFR-08) before it is stored.
- Enrichment is a system writer: every transaction runs `set_config('vibesoar.max_classification', 'cid', true)`, so it works under row level security when the worker connects as a non-owner `app_rw` login. The API masks section data of CID tickets for readers without need-to-know.

## Wiring and settings

The service is built on the first job and shares the action engine's `ConnectorRegistry` (`vibesoar_worker.actions.runtime.add_connector_factory`), so each connector has one circuit breaker per worker process. Tests call `runtime.configure(service)`.

| Variable | Default | Meaning |
|---|---|---|
| `VIBESOAR_ENRICHMENT_BUDGET_SECONDS` | 12 | Upper bound for one run |
| `VIBESOAR_ENRICHMENT_PIVOT_WAIT_SECONDS` | 4 | How long a section waits for the discoveries of another |
| `VIBESOAR_ENRICHMENT_MAX_AGE_DAYS` | 30 | Sweep only tickets created within this window |
| `VIBESOAR_ENRICHMENT_RETRY_DEGRADED_SECONDS` | 300 | Sweep retries a degraded section after this time |
| `VIBESOAR_ENRICHMENT_SWEEP_LIMIT` | 50 | Tickets queued per sweep |

Another product for a section (CrowdStrike instead of Defender, say) is a new adapter in `sections.py` and a different `SectionSpec` set passed to `EnrichmentService(specs=...)`.

## Tests

`apps/worker/tests/enrichment/` replays `sec-inc-48213` into the mocks, creates the fixture incident in a throwaway database and runs the task through Procrastinate: all seven sections `ok` within 15 s; Tenable unreachable, failing or hanging degrades only `vulnerabilities`; plus partial network, not-configured connectors, one rule note per ticket and rule across repeated enrichments (pending and processed events, a refresh of the network section, a NAC or firewall outage; `test_rules.py`, with the activity and audit writers), tickets without subjects, payload validation, the sweep rules, the outbox event, and enrichment as a non-owner `app_rw` login under row level security.
