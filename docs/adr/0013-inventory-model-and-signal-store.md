# ADR 0013: Inventory model and a separate store for signals

- Status: accepted
- Date: 2026-10-30
- Decided in: `docs/history/knots/KNOTS_BACKLOG.md`, decision D5 and section 2 (Signal, Source)
- Implemented in: KN-002 (contracts), KN-003 (tables and row level security), KN-012 (inventory), KN-013 (signals and sources), KN-014 (flows that feed the store), KN-022 and KN-023 (UI)

## Context

**Inventory.** Analysts keep asking the same questions about a host: which application runs here, is it production, how critical is it, and who is responsible? The entity graph knows devices, but not the bank's applications or their environments. Banks keep this in a CMDB, usually ServiceNow, where an application has an ID and an owner and each environment is its own record. Regulators expect a complete asset inventory, and remediation deadlines depend on it: a vulnerability on a critical production service is more urgent than the same one on a development server.

**Signals.** Detection used to turn alerts straight into tickets. A bank's sources deliver thousands of items a day: alerts, events, reported mails. Only a few become cases. Turning each into a work item floods the queues. Dropping the rest loses evidence, and nobody can tell whether a source has gone quiet or is broken.

## Decision

### Inventory

- **KNOTS does not own the inventory.** It is integrated, never replaced: a ServiceNow-style CMDB is the source of truth, connected through the mock connector `servicenow-cmdb`. A sync job writes it one way into the entity graph, and an enrich flow (ADR 0011) adds the service context to signals and work items. For inventory attributes the CMDB wins; the entity's `sources` names the connector.
- **Service** (ID `AA-` and 4 digits): a business application of the bank, with a responsible person (the **service owner**), a criticality from `tier0` (most critical) to `tier3`, a data classification and a business unit. Entity kind `service`.
- **Service instance** (ID `AT-` and 4 digits): one environment of a service, `DEV`, `TEST` or `PROD`. Entity kind `service_instance`, edge `instance_of` to the service.
- **Host:** a `device` entity that belongs to **exactly one** service instance (attribute `serviceInstanceId`, edge `runs_on`). Clients belong to a workplace service, so `LAPTOP-ZH-0412` resolves like a server.
- The service owner is the edge `owned_by` from the service to the person.
- A host the CMDB does not know is shown as "not in inventory". It is a gap to fix, not an error.
- `service` is not the existing entity kind `application`. `application` stays the installed software found on hosts (7-Zip); `service` is the managed business application.
- Uses: the "Affected hosts" panel on every work item, the vulnerability SLA by environment and criticality (PROD tier 0: 7 days, DEV: 90 days), the pickers of the firewall request form, and the applicability check of advisories.
- When the CMDB is unavailable, only the service panel is degraded. It shows the last synced data with its age, and the rest of the work item works as before (NFR-12).

### Signals as their own store

- Every item a source delivers becomes a **`Signal`** in its own table, `signals`, separate from work items. It is validated with Pydantic at the boundary. Fields: `id`, `sourceId`, `externalId`, `kind`, `severity`, `title`, `observedAt`, `receivedAt`, `entityRefs`, `ticketId` and `disposition`.
- `(sourceId, externalId)` is unique, so a source that sends the same item twice is counted as a duplicate, not stored twice.
- The steps that produce and handle signals (ingest, normalise, enrich, correlate, route) run as **flows** (ADR 0011). A flow emits records through the SDK, and the worker validates them against the contract before they reach this store. The rules below apply to whatever flow produced a signal.
- **Detection correlates signals into work items** and records a disposition: `new`, `correlated`, `suppressed` or `false_positive`. Duplicates and suppressions are counted, never dropped silently. A malformed signal is rejected and counted per source, and it never reaches a work item. Its raw payload is not logged (NFR-07, NFR-15).
- **Access:** row level security on `signals`, scoped like work items. A signal linked to a work item can be read by whoever can read that work item. Unlinked signals can be read by the detection teams. `platform_admin` sees only counts and health through `getSourceStats`, never signal content (NFR-04).
- **Source health from the store:** `getSourceStats` counts signals per source and hour or day, and reports the last item received, the error rate and the lag (`receivedAt` minus `observedAt`). The same figures are Prometheus metrics per source. A source outage shows as errors and growing lag, and other sources are unaffected.
- The SIEM, or the bank's lakehouse, stays the system of record for raw events and their long-term retention. KNOTS keeps a **short-lived Bronze copy** of exactly the items its own connectors fetched (alerts, reports and events at the volume of its intake, not the raw log stream), sealed in the audit chain, for replay, recorded shadow runs, reprocessing and lineage. It keeps the raw items of signals linked to a work item as long as the work item. KNOTS keeps the normalised signal, the link to its work item and the disposition as before (ADR 0019).

## Consequences

- Every host on a work item shows its environment, service, criticality and owner, which makes triage and SLAs depend on business impact, not only on the CVSS score.
- The inventory is only as good as the CMDB. Hosts outside it are visible as such, which feeds the regulator's "asset inventory incomplete" finding instead of hiding it.
- One host belongs to one instance. Shared infrastructure, such as a database cluster serving several services, is modelled as its own service for now. More than one instance per host can come later without changing the IDs.
- Queues hold only work items. The signal volume is in its own table, which can be partitioned by month when it grows. Retention of signals that are not linked to a work item needs a configured limit before production. Linked signals are kept as long as their work item.
- The admin dashboard (KN-023) can show intake and health per source without touching business data.

## Alternatives considered

- **KNOTS as its own CMDB.** Rejected: the bank already has one, and two inventories drift apart. It contradicts "integrated, never replaced".
- **Reuse the entity kind `application` for services.** Rejected: it mixes installed software with business applications, and the vulnerability model already uses `application` for software.
- **Signals as work items of a type "alert".** Rejected: it floods queues, gives every alert a workflow it does not need, and multiplies activity and audit records.
- **Keep signals only in the SIEM and store references.** Rejected: correlation, source statistics and the demo need the data locally, and NFR-01 rules out live lookups in an air-gapped setup.
- **An event streaming platform** (for example Kafka) for intake. Rejected for now: it adds an infrastructure component, and PostgreSQL with Procrastinate handles the expected volume. It can be revisited if intake outgrows one database.
