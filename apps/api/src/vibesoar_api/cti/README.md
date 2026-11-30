# `vibesoar_api.cti`: sightings back to the CTI platform (AN-034)

ADR 0030 CT6, Q4 B, Q5 A and Q7 A. On an incident whose entities match an active CTI indicator, an analyst may report a sighting to the CTI platform the indicator came from. A person starts each one; one approver who is not the requester decides it; the worker sends it and confirms it by reading it back (`vibesoar_worker.cti_publish`).

## Routes (from `vibesoar_contracts.routes`)

| Operation | Route | What |
| --- | --- | --- |
| `previewSighting` | `POST /tickets/{ticketId}/cti-sightings/preview` | `SightingPreview`: the exact STIX objects that would leave (the TAXII envelope), its SHA-256, the collection, the TLP and the evidence. Nothing is stored or sent, so no audit record or activity entry. |
| `requestSighting` | `POST /tickets/{ticketId}/cti-sightings` | `202` with the `ActionRun` of `cti.publish_objects` (risk `medium`, blast radius one collection), `waiting_for_approval` with one approval step. `envelopeSha256` must be the preview's (`preview_changed` otherwise) and `confirm: true` (NFR-16). One `action_run.requested` event: one activity note and one audit record, ids and counts only. |

| `getCtiInstances` | `GET /cti/instances` | AN-036, the connector page of `taxii-cti`: `list[CtiInstanceStatus]`, read only (`instances.py`). |

Both sighting routes are rate limited per user (30 previews and 10 requests a minute, NFR-11). Both need what `createActionRun` needs for a `medium` run (`action_run.request`: the ticket's queue and the role's ceiling) and an unmasked read of the incident (a `cid` ticket read masked is 404).

The run is decided with `decideApproval` and shown in `listApprovalInbox` like every action run: the module registers `cti.publish_objects` of the worker's publish step `cti-sightings` with `vibesoar_api.actions_api.runtime.add_module_actions` for its key prefix `cti-sighting:` (contract change of AN-034). The approval step is the existing `actionRuns.medium` step (Q7): the requester and the run's creator never approve (`self_approval`). `GET /actions` never lists the action and `createActionRun` refuses it as unknown, so no run of it exists that this module did not build.

## The CTI instances (`getCtiInstances`, AN-036)

The `taxii-cti` instance of the `connectors` version in force, for the web's CTI sources page: `instanceId`, `enabled` (switched on and no emergency stop), `stopped` (an emergency stop of `taxii-cti` in force), `publishWriter` (a `taxii-cti-publish` writer of the same `instanceId` is configured and switched on) and the collections, each with its `directions` (`read`, `publish`), `advisories` (its reports become advisories; read collections only) and `lastRun`. No version or no instance answers `[]`.

- **Access:** `connector.read` on a connector, as the connector read routes: `platform_admin`, `soc_lead`, `auditor`; every other role `403` (deny by default, NFR-04). A test per role.
- **Never** a secret reference, an endpoint URL, a tenant or the bank's identity: only the fields above (NFR-08).
- **`lastRun`** (AN-050) is each read collection's row in `cti_reads`, written by the worker with every read's `cti.ingested` (`vibesoar_worker.cti_reads`). It holds read, accepted, context, refused per reason code, and `failed`, the code of a read that failed part-way, whose counts are then what it counted before. It is `null` until a read is recorded, and always for a publish-only collection. The table is system scope only: `instances.last_reads` reads it in a savepoint scoped to the system reader and rolled back, after the permission check (as the firewall gateway reads `scheduled_reads`). Another instance's rows are never shown.
- **How an instance names its collections** (`readCollections`, `publishCollections`, `advisoryCollections`, comma separated) is read by `instances.collections_of` alone, so a change of those attributes (AN-038) touches that one function.

## The sighting

Built by `sighting.py` (the same file byte for byte in the worker):

- **The instances** are two of the `connectors` version in force, read for their non-secret attributes only. `taxii-cti` (the reading account) names `instanceId`, the read collections and exactly one collection in `publishCollections` (two would need two writer identities); `taxii-cti-publish` (the push collection's own writer, CT6) names the same `instanceId` and the bank's identity: `identityId`, `identityName`, `identityCreated`. Either missing, no publish collection, another `instanceId`, or a writer for another reading instance is `409 no_publish_collection`; either switched off is `503 cti_unavailable` (only the sighting degrades, NFR-12).
- **The objects:** the identity object and the sighting, nothing else. The sighting's id is a UUIDv5 of the instance, the incident and the indicator; `created_by_ref` and `where_sighted_refs` are the identity (Q4 B: OpenCTI drops a sighting without `where_sighted_refs`; the instance has no setting for it); `sighting_of_ref` is the indicator's id as that instance serves it; `count`, `first_seen` and `last_seen` come from the incident's signals that name the indicator's entity (without one: count 1, no times); `created` is the incident's creation and `modified` moves with the evidence. `object_marking_refs` on both objects is the outgoing TLP of `cti.yaml` (`detection`, AMBER without one), never lower than the indicator's own, as TLP 2.0 plus its TLP 1.0 equivalent (Q5 A); never a marking-definition object; no `observed_data_refs`, no description, no names.
- **The idempotency key** of the run is `cti-sighting:<the sighting's UUID>`. The same request again returns the same run and writes nothing; a different envelope for the same sighting is `409 idempotency_key_reused`.

## Refusals (`409` with `details.reason`, `SightingRefusal`)

| Reason | When |
| --- | --- |
| `not_an_incident` | the ticket is not an incident |
| `no_publish_collection` | see above |
| `indicator_not_on_incident` | no entity of the incident carries the indicator (`cti.<instanceId>`) |
| `indicator_not_from_instance` | it carries it from another instance only: KNOTS never sights another platform's indicator |
| `indicator_not_active` | revoked, expired, or past `validUntil` now |
| `tlp_never_leaves` | the indicator is AMBER+STRICT (or the TLP would be RED): it never leaves the bank |
| `sighting_leaks_internal_value` | a text of the objects contains a value of an internal entity of the incident |
| `preview_changed` | the request's hash is not the current preview's |

**The incident's entities** are those its signals name, its activity's entity references and the identifiers its title and description quote in backticks, resolved through `entity_aliases` (`incident.py`). **The leak check** takes every internal entity among them and their neighbours one edge away: users, devices, mails, processes, shares, groups, firewall rules, zones and services always; IPs inside a zone's network, a device's IP or an IP with a host name; domains of the bank's users and devices; anything with `internal: true`. Their keys, display names, aliases and identifying attribute values (host names, IP and mail addresses, logins, message ids) must not appear in any text of the objects (case-insensitive; a value under six characters as a whole word). STIX ids and timestamps hold no free text and are skipped.

## Tests

`apps/api/tests/cti/test_instances.py`: `getCtiInstances` per role, the collections with their direction and no counts, the last read per read collection (never a publish-only collection's or another instance's), a read that failed part-way with its code, the system scope ending with the read, no read for a role without `connector.read`, no secret reference, URL or tenant in the answer, a stopped instance and a switched-off writer, no version, and `collections_of`.

`apps/api/tests/cti/` on a scratch database: the preview's exact envelope and that it writes nothing; one test per leak kind (host name, IP, login, mail address) and per refusal; the request, its single event, the same run again, `preview_changed`; the requester cannot approve, an approver can, which queues the run once; `createActionRun` refuses the action; an instance switched off answers 503 while the incident still loads.
