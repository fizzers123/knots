# `vibesoar_worker.cti_advisories`: CTI reports into advisories (AN-033)

ADR 0030 CT5. A STIX `report` of a collection marked for advisories becomes an advisory `SEC-ADV` with source `cti`. The step reads Detection's Silver `cti_reports` of `taxii-cti` (every version, from `capabilities/detection/silver/silver-taxii-cti.ipynb`). It never calls the TAXII server itself.

## Which reports

A report counts only when two things agree:
- its Silver row says `advisories: true`;
- the `connectors` version in force names its collection in the `taxii-cti` instance's `advisoryCollections` attribute, with the instance's `instanceId`.

Without a loaded `connectors` version, no collection counts and nothing is created (deny by default). A revoked report that KNOTS never saw is not created.

Rows of one instance that share any id are one report (`plan.group`). This covers a platform that rewrites ids and keeps the producer's in `originalIds`, as OpenCTI does (CT2). The newest version decides.

## The advisory

The step creates one ticket per report:
- **Ticket:** `SEC-ADV-<n>`, state `open`, priority `medium`, the SLA policy the `sla` domain chooses for it (never an incident's).
- **Team:** the first detection team, `soc-l2`, as seeded advisories are. Without that group, nothing is created (`no_team`).
- **Classification:** at least `confidential`. The CTI datasets classify a report's name, description and software `confidential`, and the TLP may ask for more (CT4).
- **Who created it:** KNOTS (`vibesoar`), with `source: taxii-cti`.
- **Title and description:** the report's `name` and `description` as plain text. Control and format characters are removed, and markdown is escaped, so nothing from the source becomes a link, emphasis, a heading or HTML (NFR-11). The description then names the instance, collection, report id, version, producer and TLP.
- **Criteria**, stored in `advisory_applicability` with status `unknown`, for the analyst's check (`checkAdvisoryApplicability`):
  - the CVE ids of the referenced vulnerabilities;
  - `product:<name> = <version>` for each referenced `software`, or `product:<name>` when it has no version.

  A version in free text (`before 24.09`) is not parsed. The step counts it, the description says so, and the analyst adds that criterion by hand.

  **Today the criteria are CVE only.** `software` does not reach Silver yet. AN-033's contract diff 1 lets the Silver notebook read a `software` object it receives, but the `taxii-cti` connector never delivers one, for two reasons:
  - its feed's `match[type]` does not name `software`;
  - it maps `occurredAt: /modified`, and an SCO has no `modified`, so the broker would refuse it as `transport_schema`.

  Both need a later change: `software` in `match[type]`, and a time for SCOs (a fallback pointer in `RecordMapping`, or a mapping without `/modified`). The orchestrator logs it as a follow-up after AN-034.

  Until then, an advisory must never look as if it checked a product. When the report references software that Silver did not resolve:
  - the description says "Not checked" with the count;
  - the stored criteria's message says "CVE only";
  - the creation event carries `softwareNotReadCount`;
  - the check's message (`checkAdvisoryApplicability`) adds that no product was checked, unless the analyst has added a `product:` criterion by hand.

## Later versions

The step compares a report's newest version with the last version it recorded on the advisory:
- **Revoked:** `threat_advisory.cti_revoked`, a system note and nothing else.
- **Other content changes:** `threat_advisory.cti_updated`, a system note that names the changed fields.
- **Only `modified` differs:** nothing. CT2 says `modified` is the platform's update time.

The step never changes the advisory's state, title, description or criteria. A closed advisory is never reopened.

## Once per STIX id

Each event's outbox `event_id` is a UUIDv5 of the source:
- the creation: the instance and the report's key id (the smallest of its ids);
- a note: the instance, that key and the version.

The outbox holds each `event_id` once, and `app_rw` cannot update or delete outbox rows (migration 0007). So the record of what was created stays.

The event is inserted before its ticket with `ON CONFLICT DO NOTHING`. If a concurrent run already holds the event id, nothing of the second run is kept: no ticket and no event. Runs also hold the advisory lock `vibesoar.cti.advisories` and the task lock `cti-advisories`. No migration was needed.

## Events, audit, logs

Each creation is one `ticket.created`, `via: taxii-cti`, so one activity entry and one audit record through the writers. Each note is one event the same way. Payloads hold ids and counts only: instance, collection, served id, the producer's ids, version, producer id, criteria count and changed field names. No title, description, producer name or criterion value goes into a payload. Logs hold counts.

## Tasks

- `vibesoar.cti.advisories`: every 15 minutes, queue `cti`.
- `vibesoar.cti.advisories.now`: once per instance after a Silver run that wrote report rows. The queueing lock `cti-advisories:<instance>` is its idempotency key. The call from `silver_records.store.commit` is AN-033's contract diff 2.

## Known limits

- Each run reads every Silver report row of the source. That is fine for an advisory feed; bound it with a cursor over `change_seq` before a large one.
- Criteria from a later version are not added to an existing advisory. The note names `cveIds` or `software` as changed, and the analyst decides.

## Tests

`apps/worker/tests/cti_advisories/` runs on a scratch database seeded with `demo`:
- the mock's 7-Zip report, read in process from both TAXII servers and refined by the Silver notebook, becomes one advisory, and its check finds `LAPTOP-ZH-0412`;
- a second run, concurrent runs, and a concurrent duplicate that passed the lookup each create nothing;
- a new version adds one note, and a `modified`-only version adds none;
- a revocation is a note only, and a closed advisory stays closed;
- each event gets one activity entry and one audit record;
- the criteria are tested with and without software, including the "not checked" notice;
- the trigger queues one run per instance.
