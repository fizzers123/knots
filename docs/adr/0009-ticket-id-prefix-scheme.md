# ADR 0009: Ticket IDs with domain and type prefixes

- Status: accepted
- Date: 2026-10-30
- Changes: the first draft of the backlog (prefix by type only: `INC`, `CHG`, `REQ`, `RCT`, `VUL`, `SR`)
- Introduced by: commit `365b5ab`, before Wave 0. Backlog section 4 and `vibesoar_contracts.ids` follow it

## Context

The first draft used one short prefix per kind of work (`INC-48213`, `REQ-31402`). With thirteen ticket types, several types shared a prefix (a firewall request and an access request were both `REQ`), and a reader could not tell from the ID which team owns a ticket. Banks usually separate security incidents, firewall changes and identity requests into different queues, often in different tools, and auditors search by those domains.

## Decision

Ticket IDs are `<DOMAIN>-<TYPE>-<number>`, with one prefix per ticket type:

| Domain | Prefixes |
|---|---|
| Security | `SEC-INC` incident, `SEC-HUN` threat hunt, `SEC-PRB` problem, `SEC-VUL` vulnerability |
| Firewall | `FW-CHG` firewall change, `FW-REQ` firewall request, `FW-RCT` rule recertification |
| Access | `ACC-REQ` access request, `ACC-JNR` joiner, `ACC-MVR` mover, `ACC-LVR` leaver, `ACC-REV` access review |
| Service | `SVC-REQ` service request |

- The number comes from one shared sequence (`ticket_number_seq`), so a number is unique across all types. The demo seed sets the sequence so that the Defender alert becomes `SEC-INC-48213`.
- The contract enforces that the prefix matches the type (`TICKET_PREFIX` in `vibesoar_contracts.ids`): `SEC-INC-…` is always an incident.
- The markdown reference parser recognises the same pattern, so `FW-REQ-31402` in a comment becomes a link for readers who may see that ticket.

## Consequences

- The ID alone tells the owning domain and the workflow: all `FW-*` and `ACC-*` types and `SVC-REQ` use the request workflow.
- A type's prefix can never change once tickets exist, because the IDs appear in provenance, firewall rule comments and authority reports.
