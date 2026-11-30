# Inventory API (`vibesoar_api.inventory`, KN-012)

Read routes over the CMDB copy that the worker syncs (`vibesoar_worker.inventory`, ADR 0013). They never call the CMDB.

| Operation | Route | Answer |
|---|---|---|
| `listServices` | `GET /inventory/services?q=&criticality=&ownerId=&cursor=&limit=` | `Page[Service]` by id, keyset cursor, `total` |
| `getService` | `GET /inventory/services/{serviceId}` | `ServiceDetail`: service, owner (display name from `users`), instances |
| `getHostContext` | `GET /inventory/hosts/{entityId}` | `HostContext`: host, instance and environment, service and criticality, service owner |
| `getTicketServices` | `GET /tickets/{ticketId}/services` | `TicketServices`: the ticket's affected hosts, each with its context, and the services (from the hosts plus `ticket_services`) |

`getHostContext` accepts any id or alias of a device (`device:fs-zh01.corp.privatbank.example` resolves to `device:fs-zh01`).

## Affected hosts of a work item

In order of discovery, at most 200, each a visible `device` entity:

1. Device references of the ticket's activity entries (detection's alert, comments).
2. Devices of the ticket's endpoint context section (enrichment).
3. Host names and `device:` ids in the title and description that the graph knows.
4. The graph around the other references: hosts a firewall rule names as a single address (`/32`, so rule #88 lists `FS-ZH01`; networks are not expanded), hosts with a referenced vulnerability (`has_vulnerability`), hosts a referenced share, process or application `runs_on`.

## Status (NFR-12)

| Status | When | Data |
|---|---|---|
| `ok` | Synced within `VIBESOAR_INVENTORY_STALE_AFTER_SECONDS` (default 3600; the sync runs every 15 minutes) | Full context; a host the CMDB does not list says "Not in inventory" |
| `degraded` | The last sync is older (the CMDB is down), or a host names an instance that is not synced | The last synced data with `fetchedAt` (its `synced_at`) and a message with its age |
| `unavailable` | Nothing has been synced yet | No inventory parts |

A CMDB outage degrades only these answers. The ticket, its activity and its context sections keep working.

## Access

The routes check `inventory.read` (`vibesoar_policy.Action.INVENTORY_READ`), deny by default: every business role holds it. Employees name firewall objects through the portal catalog (`listFirewallObjects`) instead. `employee` and a pure `platform_admin` get 403 for the list and 404 for the rest. `getTicketServices` follows the ticket: 404 unless the caller has the full view (not the requester view), and 404 for a masked-only read of a `cid` ticket. Hosts pass the entity visibility rule (classification and grants), so a `cid` host is hidden from a caller without clearance. Reading the services of a `cid` ticket writes one sensitive-read audit record, like `getTicketContext`.

## Tests

`apps/api/tests/inventory/`: `LAPTOP-ZH-0412` resolves to Client Workplace PROD and Nadia Ammann, `FS-ZH01` to Finance File Services PROD and R. Huber; SEC-INC-48213 lists both hosts, rule #88 and the SMB-signing vulnerability list `FS-ZH01`; a stale inventory is degraded with its data while the ticket, its context and its activity still answer 200; no inventory is unavailable; list filters and paging; access for employees, platform admins, requesters, auditors and CID tickets.
