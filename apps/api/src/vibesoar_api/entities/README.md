# Entity graph (`vibesoar_api.entities`)

Users, devices, IPs, domains, files, processes, mails, firewall rules, zones, vulnerabilities, shares, groups and applications are resolved once and linked. Tables: `entities`, `entity_aliases`, `edges`, `provenance`, plus `tickets` and `approvals` for provenance.

## Routes

All routes are under `/api/v1` and come from `vibesoar_contracts.routes`.

| Operation | Path | Notes |
|---|---|---|
| `getEntity` | `GET /entities/{entityId}` | `entityId` may be any alias, for example `user:jmeier@corp.example`. The canonical node comes back. |
| `getEntityNeighbourhood` | `GET /entities/{entityId}/neighbourhood?depth=1..3&kinds=…` | Edges in both directions. `kinds` restricts every node except the root, and traversal only goes on through nodes that pass it. At most 500 nodes. |
| `getEntityProvenance` | `GET /entities/{entityId}/provenance` | Request ticket, business owner, technical owner group, reason, next review, and the approvals whose subject is the request ticket. 404 when there is no provenance record. An orphaned object has a record with `requestTicketId: null`. |
| `search` | `GET /search?q=…&limit=…` | Tickets by id and title, entities by id, display name and alias. Exact matches first. `%` and `_` match literally. Work items tagged `testing` are no hit unless `includeTesting=true` (LV-014). |

A hidden entity answers 404, the same as an unknown one, so the API never confirms that it exists.

**Staff only** (KN-033, findings KT-F1 and KT-F2 of the threat model): the graph is staff data. A caller without a business role (`vibesoar_policy.has_business_role`: an `employee` only, a `platform_admin`, also with grants) gets 404 on `getEntity`, `getEntityNeighbourhood` and `getEntityProvenance`, and an empty list from `search`. A platform admin's audited reveal grant opens that one ticket through the ticket routes, never the graph.

**Search and tickets:** the SQL filter only preselects ticket candidates (up to four per result slot). Each candidate is then hydrated through `vibesoar_api.tickets.service` under the caller's row level security and shown only if `readable(principal, ticket)` holds, exactly as `getTicket` decides. The title is the one the caller sees (CID masked without need-to-know), and a masked title is matched by its ticket id only, never by its hidden text. A ticket hit names its masked title in `maskedFields` (`["title"]`, AN-083), read from the ticket's serialization; a cleared reader and every entity hit get `[]` (`tests/entities/test_search_masked.py`). Every `cid` ticket returned gets a read audit record (`tickets.service.audit_reads`).

**Insider risk cases** (ADR 0029 IR4, AN-023): no entity route leads to one, for any reader. Search leaves `insider_case` out in SQL (not even a candidate, so a case takes no result slot) and `tickets.service.readable` refuses one; neighbourhoods hold entities only; a provenance record that names a case answers `requestTicketId: null` (no module writes one). Tests: `tests/tickets/insider_paths/`.

## Visibility (NFR-04, NFR-07)

`get_visibility_rule()` is a FastAPI dependency that returns a `VisibilityRule`: two SQL filters, one for tickets and one for entities. Every read applies them in the `WHERE` clause, before any `LIMIT`, so a hidden row can never take a result slot.

The default `ClassificationVisibility`:

- A ticket is visible if its `classification` ranks at or below `principal.max_classification`, or the principal has the grant `ticket:<id>`.
- An entity is visible if `attributes.classification` (default `internal`) ranks at or below `principal.max_classification`, or the principal has a grant naming the entity id, for example `share:srv-finance-payroll`.
- An unknown classification value is hidden from everyone without a grant (deny by default).
- Neighbourhoods never show or traverse through a hidden entity. Provenance leaves out the approvals when the caller may not see the request ticket.

- Clearance and grants come from `vibesoar_policy`: `clearance()` (a subject without a business role, such as a pure `platform_admin`, is held at `internal`), `readable_grants()` for tickets (`ticket:<id>` and `reveal:ticket:<id>`) and `readable_entity_grants()` for entities (only grants whose prefix is an entity kind, and only for a business role).

VS-011 replaces this rule with full authorization through `app.dependency_overrides[get_visibility_rule]`.

## Ticket copies follow the ticket's masking (NFR-07, AN-109)

Some graph rows copy fields of a ticket. They are masked where the ticket masks them for the caller, read under the caller's row level security (`masking.load_tickets`: every ticket once per answer, in one batch), and named in the answer's `maskedFields` (`[]` for a cleared reader, whose answer is otherwise unchanged):

- **Firewall records** in `getEntity` and `getEntityNeighbourhood`: the firewall module decides (`vibesoar_api.firewall.record_masking`, see its README): a change record masks what its change masks, a recertification record its `appliedAt`.
- **Memberships** (`group:<g>:member:<u>`, AN-118) in `getEntity` and `getEntityNeighbourhood` withhold exactly what the identity answer withholds, decided by the identity module's own rules (`identity.views.membership_masking`, AN-112, no copy; `memberships.py`). A reader must not learn anything from a difference between the two answers. `attributes.updatedAt` and `attributes.temporaryRemoval.restoredAt` are `null` and `attributes.temporaryRemoval.reason` keeps the marker, each where its ticket masks it for the caller. The approvers the record stores (`attributes.pending.approvedBy`, `attributes.temporaryRemoval.approvedBy`) follow the rule of a provenance's approvals: shown only where the caller reads the approved ticket unmasked (`readable_unmasked`), otherwise `null`. `review.decidedAt` and `temporaryRemoval.requestedAt` stay, as in the identity answer: deciding a review item and asking for a removal never move the ticket, so neither is the instant of a masked date (AN-112's `test_deciding_a_review_item_and_asking_for_a_removal_never_move_the_ticket`). A record that does not validate withholds every one of these it holds; a ticket that does not load masks every copy. One membership and five run the same statements, and an answer without a firewall record or a membership runs none (`tests/entities/test_membership_masked.py`). The web entity panel shows the CID placeholder (`ticket.cid.label`) for every path the list names; it needs no membership-specific view.
- **`getEntityProvenance`**: the `reason` is the request's justification. It keeps the marker (`maskedFields: ["reason"]`) where the request ticket masks its `descriptionMd` for the caller (`tickets.service.masked_for`), or the request ticket does not load for them (fail closed: hidden by row level security, an insider case, unknown). An empty reason and an orphan's reason stay. A rule's `nextReviewAt` is withheld where a masked recertification set it (firewall README). A membership's `nextReviewAt` is withheld where its request ticket masks its dates or does not load (`maskedFields: ["reason", "nextReviewAt"]`), as in the identity answer: provisioning sets it to the instant of implementing plus `REVIEW_INTERVAL`.

The firewall and the identity modules are imported in the call (`api._masked_records`, `memberships.mask_memberships`): both import this package at load. The shared helpers live in `masking.py`: `load_tickets`, `reason_masked`, `dates_masked` and `mask_attributes` (replaces the named attributes and names them in `maskedFields`).

## Restricted attributes: HR signals (NFR-07, NFR-06)

Every entity that `getEntity` and `getEntityNeighbourhood` return goes through `restricted.redact_entities()`, which applies `vibesoar_policy.need_to_know` (see the policy README):

- A restricted envelope (a top-level attribute with `"restricted": true`, and `uebaHr` whatever it contains) is shown only to a working role (`analyst_l1`, `analyst_l2`, `incident_responder`, `approver`) with the grant `need-to-know:<topic>` (`need-to-know:hr`) and clearance for the envelope's classification (`cid`).
- Everyone else, including `auditor` and `platform_admin`, gets `{"restricted": true, "needToKnow": "hr", "masked": true}`. A malformed envelope is masked for everyone.
- Each envelope shown unmasked is audited as a sensitive read (`entity.read` on `entity:<id>`, details `attribute` and `needToKnow`, never the values), committed before the response leaves.
- `search` never returns attributes.

## Writing to the graph (connectors and enrichment)

```python
from vibesoar_api.entities import EdgeObservation, EntityObservation, upsert_edge, upsert_entity

await upsert_entity(
    session,
    EntityObservation(
        id="user:jmeier",
        display_name="Jonas Meier",
        aliases=["jmeier@corp.example"],
        attributes={"department": "Finance"},
        source="active-directory",
    ),
)
await upsert_edge(
    session,
    EdgeObservation.model_validate(
        {
            "from": "user:jmeier@corp.example",
            "to": "device:laptop-zh-0412",
            "kind": "logged_on_to",
            "source": "defender-endpoint",
        }
    ),
)
```

- The observations are Pydantic models and validate connector input (kind, connector id, alias format, classification value).
- **Source attribution:** each connector id is added to `sources` of the entity or edge once.
- **Identity resolution:** the id and every alias become rows `<kind>:<value>` in lower case in `entity_aliases`. An observation whose id or any alias is already known merges into that node, so `jmeier`, `jmeier@corp.example` and the Entra object id are one user, whichever source reports first. Aliases are scoped to their kind: `device:jmeier` is a different node.
- If the aliases of one observation belong to two different nodes, `IdentityConflictError` is raised and nothing is written. Merging identities is a decision for a person.
- Attributes merge key by key, newest value wins, except `classification`, which never goes down.
- An edge's `from` and `to` resolve through aliases. An unknown endpoint raises `UnknownEntityError`, an edge from a node to itself raises `ValueError`.
- A change emits one outbox event (`entity.upserted` or `entity.edge_upserted`, aggregate type `entity`) for the audit writer. The payload holds the source and what changed, never attribute values. An unchanged observation emits nothing.
- The functions only flush; the caller owns the transaction.

## Tests

`apps/api/tests/entities/` creates a throwaway database (same pattern as `packages/db/tests`) and inserts rule `#88`, `FW-REQ-31402` with its approvals, and hidden confidential and CID data, since the demo seed arrives with VS-041.
