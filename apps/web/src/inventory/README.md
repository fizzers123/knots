# inventory/ (KN-022): hosts and services on a work item

The inventory views of the web app. KNOTS does not own the inventory: a ServiceNow-style
CMDB (mock connector `servicenow-cmdb`) is synced into the entity graph by the worker, and
the API (`apps/api/src/vibesoar_api/inventory/`, KN-012) serves it. Terms follow
`docs/glossary.md`, "Inventory": **service** (AA id), **service instance** (AT id, one
environment: DEV, TEST or PROD), **host**, **criticality** (tier 0 to tier 3), **service
owner**, **affected hosts**.

```
ticketSlots.tsx           mounts the panel (slot main.afterContext, order -10): always on cases and
                          vulnerabilities; on other types only when the inventory names a host
AffectedHostsPanel.tsx    the "Affected hosts" panel (`hideWhenEmpty`: nothing while loading, without
                          hosts or on 403/404)
ServiceEntityView.tsx     drawer view for services and service instances
entityViews.tsx           registers the view with the entity drawer (per-kind views)
badges.tsx                environment and criticality badges
format.ts                 host state, sync age, id helpers (pure)
queries.ts                query options; every response validated with the generated zod schema
messages.ts               strings (keys inventory.*)
test/fixtures.ts          Client Workplace / LAPTOP-ZH-0412 and Finance File Services / FS-ZH01
```

## Affected hosts panel

On every work item, below the context tabs and above the activity feed. Data:
`getTicketServices` (`GET /tickets/{ticketId}/services`), query key
`["ticket", id, "services"]`, so the ticket page's mutations refresh it too.

Each host shows:

- the host name (link to the entity drawer) and the **environment badge** of its service
  instance;
- the **service instance** (`AT-1043 Client Workplace PROD`, link to the drawer);
- the **service** with its AA id, name (link to the drawer) and **criticality badge**;
- the **service owner** (link to `user:<id>` in the drawer).

Badges never rely on colour alone: they carry their text and an accessible name
("Environment PROD", "Criticality Tier 1") on a `role="img"` wrapper around the UI kit's
box `Chip` (RD-028): PROD in the danger tone, TEST dashed in the warning tone, DEV neutral;
tier 0 danger, tier 1 warning, tiers 2 and 3 neutral. The chip's contrast is tested in
`src/ui/badges.test.tsx`.

### Status (NFR-12)

The panel follows the API's status rules (see the API README):

| API answer                                                         | Panel                                                                                                                                                                                   |
| ------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ok`                                                               | hosts with their context, no note                                                                                                                                                       |
| `ok`, host without a service instance                              | the host is flagged **Not in inventory** (dashed border) with a hint; not an error                                                                                                      |
| `degraded` (last sync older than the stale window, 1 h by default) | note "Inventory partly unavailable" with "Last sync 3 hours ago" (oldest `fetchedAt` of the degraded hosts, as `<time>`), the last synced data, each stale host marked with its own age |
| `degraded`, host names an instance that is not synced              | the host is flagged "Service instance not synced"                                                                                                                                       |
| `unavailable` (never synced)                                       | note "Inventory unavailable", "Never synced"; hosts listed without service                                                                                                              |
| request fails                                                      | error with "Try again" inside the panel; 403 and 404 say the hosts are not visible                                                                                                      |

The panel has its own query and runs in the slot's error boundary, so none of this touches
the header, the context tabs, the rail or the activity feed. A degraded CMDB shows its note
in this panel only. Server messages are not shown (they are not in the catalog); the
"Not in inventory" case on a stale inventory is recognised by the API's message prefix.

## Drawer view for services and service instances

`InventoryEntityView` (props `entityId`, `kind`, `attributes`, `headingLevel`):

- **Service** (`service:aa-1107`): `getService` gives the AA id and name, service owner
  (drawer link), criticality, data classification, business unit, description, and the
  service instances with their environment badges (drawer links).
- **Service instance** (`service_instance:at-1108`): the same service facts (the service id
  comes from the entity's `serviceId` attribute), its environment and AT id, the instance
  marked `aria-current` in the list, and the **hosts** with a `runs_on` edge to it
  (`getEntityNeighbourhood`, same cache key as the drawer's related entities).

A failing request shows an error in the view only.

**In the drawer.** `entityViews.tsx` registers the view for the kinds `service` and
`service_instance` (convention "entity views per kind" in `apps/web/README.md`). The drawer
renders it between "Sources" and "Fields", on the entity page and in the overlay, with the
drawer's section heading level, inside its own error boundary.

## Look (RD-028, Workstation)

The panel is a raised Workstation panel (`bevelRaised` on `--color-raised`); each host is a
ruled box on the well colour, a host the inventory does not know with a dashed edge in the
high colour. Flags ("Not in inventory", "Last sync …") and the badges are the UI kit's
`Chip`, the service's data classification its `Classification` pill, Retry its small
`Button`. A degraded CMDB is a note in the well with the high edge, as the mockup's warning
card. Names, roles and texts are unchanged.

## Tests

`AffectedHostsPanel.test.tsx` (MSW overrides of the contract fixtures, full ticket page):
SEC-INC-48213 shows LAPTOP-ZH-0412 with Client Workplace AA-1042, PROD instance AT-1043,
tier 2 and Nadia Ammann; the rule #88 problem SEC-PRB-48241 shows FS-ZH01 with Finance
File Services AA-1107, PROD AT-1108 and R. Huber; a degraded CMDB shows one note with the
sync age in this panel only while the header, tabs and activity feed render; never synced,
not in inventory, failed and invalid responses, 404; DEV, TEST and PROD badges; helpers.
`ServiceEntityView.test.tsx`: both views on a test page, hosts from the neighbourhood,
failure; in the real drawer, a service opened over SEC-INC-48213 shows the view between
Sources and Fields, the walk from the panel to the service and on to its PROD instance
with its hosts, and no view for other kinds.
