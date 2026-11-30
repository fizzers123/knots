# Inventory sync (`vibesoar_worker.inventory`, KN-012)

KNOTS does not own the inventory (ADR 0013). The bank's ServiceNow-style CMDB is the source of truth; this module copies it one way into KNOTS: the tables `services` and `service_instances`, and the entity graph.

| What | Entity | Edges |
|---|---|---|
| Service `AA-1107` "Finance File Services" | `service:aa-1107` (`criticality`, `dataClassification`, `businessUnit`, `ownerId`) | `service -owned_by-> user:<owner>` |
| Service instance `AT-1108` (PROD) | `service_instance:at-1108` (`environment`, `serviceId`) | `service_instance -instance_of-> service` |
| Host `FS-ZH01` | `device:fs-zh01`, attributes `serviceInstanceId` and `cmdb` (fqdn, address, OS, site, class) | `device -runs_on-> service_instance` |

## Tasks

| Task | Queue | When |
|---|---|---|
| `vibesoar.inventory.sync` | `inventory` | On demand: `await defer_sync()` (one waits at a time) |
| `vibesoar.inventory.sync_periodic` | `inventory` | Every 15 minutes (`*/15 * * * *`), with a queueing lock |

`uv run vs-inventory sync` runs one sync in its own process, with the connectors the worker would register (`VIBESOAR_DEMO_CONNECTORS=mock`: the demo's `servicenow-cmdb` mock); `make demo-reset` runs it after the seed. It prints counts only and exits 1 unless the sync succeeded.

The payload is empty and validated (`SyncJob`). The sync takes the advisory lock `vibesoar.inventory.sync`, so two runs never interleave.

## How a run works

1. Page through the CMDB tables `services`, `service_instances` and `hosts` (`offset`/`limit`, 100 per page) through the SDK runner of `servicenow-cmdb` (timeouts, circuit breaker, validation, secret redaction).
2. Validate every record with Pydantic (`models.py`) and map the ServiceNow choices: `busines_criticality` `1 - most critical` … `4 - not critical` to `tier0` … `tier3`, `u_data_classification` to `internal`/`confidential`/`cid`, `environment` `Production`/`Test`/`Development` to `PROD`/`TEST`/`DEV`. A malformed record, a duplicate, an instance of an unknown service or a host of an unknown instance is rejected and counted, never stored and never logged.
3. Write everything in one transaction, in system scope:
   - service owners the KNOTS directory cache does not know yet are added to `users` without roles (they cannot log in or be assigned work);
   - `services` and `service_instances` are created or updated, and their `synced_at` is set to the run's time;
   - entities and edges follow the graph's merge rules: aliases (`device:<fqdn>`) resolve to the existing node, `servicenow-cmdb` is added to `sources` once, a classification is never lowered (new inventory entities are `internal`), hosts keep the display name another product gave them;
   - a host the CMDB moved gets its old `runs_on` edge removed; a changed owner its old `owned_by` edge;
   - a host the CMDB no longer lists loses `serviceInstanceId` and its `runs_on` edge ("not in inventory"), but only if the run rejected nothing.

A rerun with an unchanged CMDB writes nothing but `synced_at` (idempotent).

## The Gold read (NB-043, behind the ticketing switch)

With the ticketing capability's switch on `gold` (`capability_switches`, ND11; `legacy` is the default and the rollback) the sync never calls the CMDB. It reads, in one system-scope transaction:

- the services from Gold `ticketing.services` (`capabilities/ticketing/gold.ipynb`, from `silver.cmdb_services`);
- the instances and hosts from Silver `inventory` of `servicenow-cmdb`: they are entities, which KNOTS code resolves into the graph from their Silver observations (ADR 0021 section 1), so the ticketing contract has no Gold dataset for them (decided for NB-043);
- the rejects of the newest read from `silver_outcomes` (the inventory read's items a Silver notebook rejected: refused, oversize, a repeated number or host).

The snapshot is the newest CMDB read Silver holds (the items observed at the newest `observedAt`). A service item of that read the parser refuses, or without a Gold service, is rejected (Gold keeps a service's last valid record); every Silver reject of the read counts as a reject as well. Everything then goes through `models.normalise`, so the rules above apply unchanged: first one wins, orphans are rejected, and **a read with any reject never unlinks a host**. `silver-servicenow-cmdb` keeps the first of a repeated instance or host and reports the repeat as `duplicate`, so a repeated number or host keeps the first and counts one reject, as today.

**A deliberate difference from today's sync.** An item Silver refuses is a reject of the read even where today's parser would accept it, for example a host with more than 64 attributes (`silver.inventory`'s limit; `CmdbHost` ignores extra fields). With `gold`, that read unlinks no host the CMDB dropped; with `legacy`, the same read would unlink it. A bank's sync never acts on a read it knows it could not take whole (decided for NB-043).

| Situation (gold) | Result |
|---|---|
| The CMDB degraded by the Gold consumers' rule (NB-041, `capability_data.runtime.read_degraded` of its `scheduled_reads` row): no successful scheduled read yet, the latest one failed (the CMDB is down), or the last success older than three intervals of `silver-servicenow-cmdb`'s schedule (900 s) | `degraded`, nothing written; `synced_at` keeps its age |
| An empty answer | no newer read in Silver: as above once it is stale, the same rows until then |
| No CMDB read in Silver yet, a failed store read, more records than the bounds | `degraded`, nothing written |

The run's time is the read's time, so `synced_at` says how old the CMDB data is. Gold follows Silver after its debounce (about 200 ms): a sync in that moment takes a service's previous Gold record, and the next sync the new one (accepted). The CMDB read itself is `silver-servicenow-cmdb`'s scheduled read; it sends nothing while every consumer of ticketing is `legacy` (NB-041's gate).

The equivalence shadow (NB-034) compares both reads as the consumer `inventory-sync` (services, instances, hosts by id and the rejected count); `capability_data.tasks.REGISTRATIONS` registers it before a run (it cannot register at import: the enrichment imports this package). `apps/worker/tests/inventory_sync/test_gold_equivalence.py` runs one story (the demo CMDB, a re-read, a move and a new owner, a dropped host, a malformed service, no services, an outage) both ways with a real equivalence run and switch: equal rows, events and reports after every step; and the rejects of `silver_outcomes` (a refused host blocks the unlink; a repeated number and host equal today's sync).

## Resilience (NFR-12)

| Situation | Result |
|---|---|
| CMDB unreachable, HTTP 5xx, rate limited, a page fails mid-run, more than 100 pages | `degraded`, nothing written; the last synced data stays with its old `synced_at` |
| Answer without one valid service | `degraded`, nothing written (a misconfigured CMDB never wipes the inventory) |
| No `servicenow-cmdb` connector registered | `unavailable`, nothing written |
| Database error | `degraded`, the transaction rolls back |

The API reads only the synced copy and reports an answer as `degraded` once `synced_at` is older than `VIBESOAR_INVENTORY_STALE_AFTER_SECONDS` (`vibesoar_api.inventory`). A CMDB outage therefore degrades only the inventory answer; enrichment and every context section keep working.

## Events, audit, logs

- Every changed entity writes `entity.upserted`, every new or extended edge `entity.edge_upserted`, every removed edge `entity.edge_removed` (aggregate `entity`, no actor, like the other graph writers), and a run that changed anything one `inventory.synced` (aggregate `inventory:servicenow-cmdb`) with counts only. The audit writer turns each into one audit record; there is no ticket, so no activity entry.
- Logs (`vibesoar.inventory`) carry counts, statuses and error class names, never record content.

## Ticket services and the vulnerability SLA

`store.link_ticket_services(session, ticket_id, device_ids)` is called by enrichment (`vibesoar_worker.enrichment`) for the ticket's devices. It records their services in `ticket_services` and, for a `vulnerability` without a due date, sets `dueAt` from the strictest affected host. A change writes one `ticket.services_linked` outbox event, so one activity note ("KNOTS linked the affected services AA-1107 Finance File Services (PROD, tier1) via ServiceNow CMDB") and one audit record. A rerun changes nothing. A vulnerability that gained hosts or its due date also gets a prioritisation request in the same transaction (SM-020, [KNOTS Simple Vulnerability Prioritisation](../vulnerability_priority/README.md)): the decision may later raise the priority or shorten the due date, never lower or extend them without a person (`LinkOutcome.prioritisation_requested`).

`vibesoar_policy.sla` holds the SLA as pure functions (`vulnerability_sla_days`, `strictest`, `vulnerability_due_at`), shared by every place that creates a vulnerability: enrichment here, `createTicket` and advisory children (from the instances of the named services) and playbook child tasks (from the parent's services):

| Environment | tier0 | tier1 | tier2 | tier3 |
|---|---|---|---|---|
| PROD | 7 | 14 | 30 | 60 |
| TEST | 30 | 45 | 60 | 90 |
| DEV | 90 | 90 | 90 | 90 |

## Wiring

The sync shares the action engine's `ConnectorRegistry` (`vibesoar_worker.actions.runtime`), so with `VIBESOAR_DEMO_CONNECTORS=mock` it uses the `servicenow-cmdb` mock (`vibesoar_connectors_mock.servicenow_cmdb`). Tests call `runtime.configure(InventorySync(...))`.

## Tests

`apps/worker/tests/inventory_sync/`: first sync into tables and graph, idempotency, merging with existing devices, moves and owner changes, dropped hosts, outages (unreachable, 5xx, 429, a failing later page, no connector), malformed and empty answers, the sync as a non-owner `app_rw` login, the tasks, the SLA table, ticket linking and the due date. `apps/worker/tests/enrichment/test_inventory.py`: enrichment links `AA-1042` for `LAPTOP-ZH-0412`, and a CMDB outage degrades no context section.
