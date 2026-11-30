# Threat advisories (`vibesoar_api.advisories`, KN-016)

Advisories (`SEC-ADV`) bring outside threat intelligence (BACS, sector feeds, vendors). KNOTS checks them against the inventory and turns applicable ones into threat hunts and vulnerabilities.

## Routes (under `/api/v1`)

| Operation | Route | Notes |
|---|---|---|
| `getAdvisoryApplicability` | `GET /advisories/{ticketId}/applicability` | The last check. Hosts above the reader's entity visibility are left out. `404` before the first check |
| `checkAdvisoryApplicability` | `POST /advisories/{ticketId}/applicability` | Checks now and stores the result. `409 advisory_closed`, `409 no_criteria`. Does not move the advisory: the analyst sets `applicable` or `not_applicable` with `transitionTicket` |
| `createAdvisoryChildren` | `POST /advisories/{ticketId}/children` | Threat hunts and vulnerabilities only, as children of the advisory, with its classification, `dueAt` and affected services. Only from state `applicable` (`409 advisory_not_applicable`); unknown services `422` |

## Criteria

Stored in `advisory_applicability.criteria`, one string each; if none are stored, they are read from the advisory's title and description. `matching.py` has the rules:

| Criterion | Matches |
|---|---|
| `CVE-2025-0411` | hosts with a `has_vulnerability` edge to `vulnerability:cve-2025-0411`, or the CVE in their `cves` attribute |
| `service:AA-1042` | the service and the hosts of its instances |
| `tag:vpn-gateway` | hosts and service entities whose `tags` attribute holds it |
| `product:7-zip < 24.09` | hosts whose `os` (spaces as dashes) with `osVersion`, or whose `software` entry (`[{name, version}]` or `{name: version}`), matches; operators `< <= = >= >`, versions compared part by part |

A matched host adds the service of its `serviceInstanceId`. Hosts come from the `device` entities the caller may see (`entities.get_visibility_rule`); services and instances from the CMDB copy (`services`, `service_instances`, KN-012), read directly. Without any synced service the result is `unknown` and nothing is concluded (NFR-12).

## The CTI source (AN-033)

Advisories that KNOTS creates from a STIX `report` of a CTI collection (the worker step `vibesoar_worker.cti_advisories`, ADR 0030 CT5) carry `source` in `getAdvisoryApplicability` and `checkAdvisoryApplicability`, as `AdvisorySource`:
- `kind: cti`, the connector, the instance and the collection;
- the report's STIX id and the newest version KNOTS recorded;
- the producer's identity id and name.

`source.py` reads it, and only reads:
- **Where from:** the advisory's own outbox events (`ticket.created`, `threat_advisory.cti_updated`, `threat_advisory.cti_revoked`). These are append-only for `app_rw`, readable by ticket.
- **Only what KNOTS wrote:** events without an actor, `via: taxii-cti`, on a ticket with `source: taxii-cti` that KNOTS created. Their payloads are validated at this boundary.
- **The producer's name** comes from `silver.cti_reports` under the caller's clearance. A caller who may not read that row gets the ids without the name.
- **A caller who cannot see the advisory** gets `404` and nothing of its source.

Today the CTI criteria are CVE only, because the report's `software` does not reach Silver yet (see `vibesoar_worker.cti_advisories`). When the report referenced software that was not read (`softwareNotReadCount` of the creation event), `checkAdvisoryApplicability` adds "no product was checked" to its message, unless a `product:` criterion is stored.

Other advisories have no `source`. The step stores the CTI criteria (CVE ids and `product:<name> = <version>`) with status `unknown` until the first check, so `getAdvisoryApplicability` answers for a new CTI advisory before any check.

## Events

`threat_advisory.checked` on the advisory (`status`, `criteria`, `hostCount`, `serviceCount`), and `ticket.created` for each child: one activity entry and one audit record each.

## Tests

`apps/api/tests/advisories/` (the CTI source: `test_cti_source.py`).
