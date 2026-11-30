# Tags (`vibesoar_api.tags`, LV-014, LIVE L12)

A general tagging system for work items. Tags are IDs from a catalog, never free text, so no client data ends up in a tag (NFR-07). Contracts: `vibesoar_contracts.tags`; policy: `vibesoar_policy.tags` and `vibesoar_policy.testing`; tables `tags` and `ticket_tags` (migration 0014, ADR 0014).

- **System tags** (`kind = system`): `testing` (canaries, scenario runs, operator rehearsals) and `migrated-history` (L4). Set by KNOTS only, in system scope. **Nobody** adds or removes them through the API, not even `platform_admin` or `soc_lead`; the database refuses it too outside system scope. So nobody can hide a real incident by tagging it `testing`.
- **Team tags** (`kind = team`): the catalog SOC leads keep. Whoever may update a work item (`ticket.update`) adds and removes them.

## Routes (under `/api/v1`, from `vibesoar_contracts.routes`)

| Operation | Route | Who | Notes |
|---|---|---|---|
| `listTags` | `GET /tags?kind=&includeInactive=` | `tag.read`: analysts, responders, SOC leads, approvers, auditors | System tags first, then team tags, each by ID. Inactive team tags only with `includeInactive=true`. Employees and platform admins: 403 `no_rule` |
| `createTag` | `POST /tags` (`TagCreate`) | `soc_lead` (`tag.manage`) | 201 with the `Tag` (`kind = team`, `active`). A reserved system ID answers 422, an existing ID 409 |
| `updateTag` | `PATCH /tags/{tagId}` (`TagUpdate`) | `soc_lead` | Label, description, colour, `active`. A system tag answers 403 `system_tag`, an unknown one 404. Nothing changed: 200, no event |
| `addTicketTag` | `POST /tickets/{ticketId}/tags` (`{"tagId"}`) | `ticket.update` on the item | Answers the `Ticket` in the caller's view |
| `removeTicketTag` | `DELETE /tickets/{ticketId}/tags/{tagId}` | `ticket.update` on the item | Also for an inactive tag. Answers the `Ticket` |

Refusals on a work item, in this order:

1. The item does not exist, or the caller does not read it in the full view: **404** (no existence oracle; a requester-view caller gets 404 too).
2. The item's `tags` are masked for the caller (its `cidFields` name `tags`, no `cid.reveal`): **403 `forbidden`**, `details = {"reason": "masked_field", "fields": ["tags"]}` (AN-096, NFR-07), through AN-085's `tickets.mutations.refuse_masked`. See "Masked tags" below.
3. A system tag: **403 `system_tag`** for everyone.
4. An unknown tag, or adding an inactive one: **422 `validation_failed`**, `details = {"field": "tagId", "reason": "tag_unknown" | "tag_inactive"}`.
5. Otherwise the `ticket.update` refusal: **403 `forbidden`** with `details.reason` (for example an auditor).
6. The item already has `MAX_TAGS_PER_TICKET` (20) tags: **409 `conflict`**, `details.reason = too_many_tags`.

Adding a tag the item has, or removing one it does not have, is idempotent: 200, no event. Tag changes are rate limited per user (60 per minute, 429 `rate_limited`, NFR-11).

### Masked tags (AN-096)

Since AN-085 a reader without need-to-know sees only the system tags of an item whose `tags` are masked. The idempotent answer above would otherwise tell such a reader with write access whether a hidden tag is there (a no-op against a change, or the 409 limit). So on such an item every add and remove is refused with the masked refusal **before** the tag is looked up in the catalog or compared with the item's tags: the same status, body and database statements for a tag present or absent, team or system, inactive or unknown. System tags follow the same refusal although the reader sees them (the stricter choice: answering `system_tag` would need the catalog read first and make the answer depend on the tag sent; the web editor is off while the tags are masked anyway). The refusal is committed as one audit-only `denied` record, `ticket.tag_change` on the item, with the operation (`addTicketTag` or `removeTicketTag`), the status, code and refusal details, never the tag; it has no activity entry. Nothing is logged. Since AN-106 `tickets.mutations.refuse_masked` writes this record for every masked refusal (`updateTicket`, `assignTicket` and the tag routes), so the tag routes no longer write it themselves; the record is unchanged. A cleared reader changes the tags as before.

## Events, activity and audit

| Event | Aggregate | Payload | Activity | Audit |
|---|---|---|---|---|
| `ticket.tag_added` | `ticket` | `ticketId`, `verb` (`added the tag`), `object` and `tagId` (the tag ID) | "R. Keller added the tag third-party" | one record |
| `ticket.tag_removed` | `ticket` | same, `removed the tag` | "R. Keller removed the tag third-party" | one record |
| `ticket.tag_change` (refused, masked tags) | `ticket` | `operation`, `status`, `code`, `reason` (`masked_field`), `fields` (`["tags"]`); never the tag | none | one record, outcome `denied` |
| `tag.created` | `tag` | `tagId`, `kind`, `active` | none (no work item) | one record |
| `tag.updated` | `tag` | `tagId`, `fields` (names only), `active` | none (no work item) | one record |

Exactly one event per change, written with `RETURNING` on the `ticket_tags` insert or delete, so concurrent requests never emit twice. A tag change also sets the item's `updatedAt`. The activity sentence goes through the activity writer (`activity/notes.py`), which escapes interpolated values, so the tag ID renders as plain text, not italics.

## Tags in responses and lists

- `Ticket.tags` (sorted IDs) is filled in every ticket response: `vibesoar_api.tickets.service.hydrate` loads them (`tickets/tagging.py`). The **requester view** (an employee on their own item) shows the system tags only; team tags are the SOC's own labels.
- Lists, queues, queue counts, the home page (the `mine` queue) and search leave out items tagged `testing` unless `includeTesting=true` (`TicketQuery.excluded_tags`). `tag` is "any of", `excludeTag` "none of", both multi-value. See `vibesoar_api.tickets` (Lists) and `vibesoar_api.queues`.

## Tests

`apps/api/tests/tags/`: a throwaway database, requests as `app_rw` (never the owner). Work items are tagged `testing` the way KNOTS does it, in system scope (`conftest.tag_as_knots`). The tests cover the catalog roles, that no role (all six, including `platform_admin` and `soc_lead`) adds or removes a system tag on any item, the 422 and 409 refusals, the masked refusal (`test_masked_tags.py`: one answer and one statement sequence for every tag, an audit record naming no tag, the change applied for a cleared reader), one activity entry and one audit record per change (activity and audit writers run, chain verified), the requester view, and the default exclusion in lists, queues, queue counts, the home query and search.
