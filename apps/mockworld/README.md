# vibesoar-mockworld

The **mock world** (LV-010, [ADR 0014](../../docs/adr/0014-mock-world-over-http-and-the-live-demo.md)): the simulated products of Example Privatbank AG, served over HTTP in their vendors' API shapes, so KNOTS reaches them like real products. Demo infrastructure only: a bank replaces it with its real products, and nothing in the API or worker changes.

- **No second implementation.** The state is one `MockSuite` (the thirteen action and context mocks, `build_suite` / `build_demo_suite`) and one `SourceSuite` (the eight signal sources, `build_sources`) of `vibesoar_connectors_mock`, in memory, plus one `DatabricksModel` (the lakehouse, LY-030) per tenant.
- **Vendor-shaped.** Graph `{"value": [...], "@odata.nextLink"}` for Defender, Entra and PIM; FortiOS `{"results": [...], "status": "success"}` for FortiGate, FortiNAC and FortiAnalyzer; ServiceNow `{"result": [...]}`; ARM and CyberArk `{"value", "nextLink"}`; the product's own collection key elsewhere. The wire format is `vibesoar_connectors_mock.remote.wire`, shared with the clients.
- **Tenants.** PROD plus isolated test tenants, each a fresh copy of the world (LV-012's TEST scenario runs), each with its own product tokens (LR-6).

```sh
uv run vs-mockworld dev-secrets   # scenario token into secrets/dev-secrets.json, admin token into secrets/mock-world-admin.json
uv run vs-mockworld serve         # 127.0.0.1:8010; make dev starts it, compose runs service mock-world
```

## Products

Under each product's base path: `GET {base}/health`, `GET {base}/{events}?since=&until=&skip=&top=` (paged, at most 500 per page), `GET {base}/{inventory}?skip=&top=`, and for the action and context products `POST {base}/query/{kind}` (the query parameters as the body) and `POST {base}/actions/{actionId}` (`Idempotency-Key` header, body `{"parameters", "parametersType", "dryRun"}`). The tenant goes in the `X-Mock-World-Tenant` header (`prod` when absent).

| Connector | Base | Events | Inventory |
|---|---|---|---|
| `defender-endpoint` | `/mde/api` | `alerts` | `machines` |
| `defender-office` | `/mdo/api` | `messageTrace` | `mailboxes` |
| `fortigate` | `/fortigate/api/v2` | `log/traffic` | `cmdb/firewall/policy` |
| `fortinac` | `/fortinac/api/v2` | `event` | `host` |
| `active-directory` | `/ldap/v1` | `changes` | `entries` |
| `entra-id` | `/graph/entra-id/v1.0` | `auditLogs/signIns` | `users` |
| `entra-pim` | `/graph/entra-pim/v1.0` | `roleManagement/directory/roleAssignmentScheduleRequests` | `.../roleEligibilitySchedules` |
| `cyberark` | `/PasswordVault/API` | `Activities` | `Accounts` |
| `tenable` | `/tenable` | `audit-log/v1/events` | `assets` |
| `anyrun` | `/anyrun/v1` | `history` | `environment` |
| `threat-intel` | `/ti/api/v1` | `feeds` | `indicators` |
| `citrix` | `/cvad/manage` | `Sessions/events` | `Machines` |
| `servicenow-cmdb` | `/servicenow/api/now` | `table/sys_audit` | `table/cmdb_ci` |
| `taxii-cti` | `/taxii` (TAXII 2.1, [below](#cti-a-taxii-21-server-an-031)) | the collection `knots-cti` (paged by `added_after`, `next`) | |

| Signal source | Base | Events |
|---|---|---|
| `sentinel` | `/sentinel/v1` | `SecurityAlert` |
| `defender-xdr` | `/graph/defender-xdr/v1.0/security` | `alerts_v2` |
| `defender-office` | `/o365/api/v1.0/activity/feed` | `subscriptions/content` |
| `entra-id-protection` | `/graph/entra-id-protection/v1.0/identityProtection` | `riskDetections` |
| `fortianalyzer` | `/fortianalyzer/api/v2` | `logview/alerts` |
| `dlp-gateway` | `/dlp/api/v1` | `incidents` |
| `report-phishing` | `/report-phishing/api/v1` | `messages` |
| `portal` | `/portal/api/v1` | `reports` |

A record is the product's own JSON object; KNOTS's envelope fields (event id, kind, publication time, entity ids; or entity id, kind, display name) travel in one instance annotation `@knots.event` / `@knots.entity`. Payloads may never use the `@knots.` prefix, so the client hands the connector exactly what the in-process mock returns. Errors are `{"error": {"code", "message"}}` with the product's status: 4xx refused (404 unknown entity, 409 idempotency conflict), 429 with `Retry-After`, 500/503 unavailable, 504 timeout. Failure injection (`inject_failure`) on a served mock therefore shows over HTTP as the status the product would answer. The client keeps only the status and the code (LR-11): a KNOTS error reads `mock-world: HTTP 409 (conflict)`, never the message.

## CTI: a TAXII 2.1 server (AN-031)

`vibesoar_connectors_mock.taxii` ([ADR 0030](../../docs/adr/0030-cti-through-stix-and-taxii.md) CT7) serves a product-neutral TAXII 2.1 server with fictional STIX 2.1 content for the `taxii-cti` connector, in two shapes, in every tenant (the tenant from `X-Mock-World-Tenant`, PROD without it):

| Server | Discovery | API root | Behaviour |
|---|---|---|---|
| standard | `/taxii/taxii2/` | `/taxii/api1/` | the OASIS standard, strict: `Accept` must be `application/taxii+json;version=2.1` (other parameters such as `charset` are fine) or `406`; a `POST` body that type or `415`; TAXII error objects; `POST` answers `202` with a status `pending`, `complete` when read; duplicates are a success and stored once; statuses kept 24 hours for their poster; 500 objects per page, 1 MiB per envelope |
| OpenCTI-like | `/taxii/opencti/taxii2/` | `/taxii/opencti/taxii2/root/` | OpenCTI CE as the spike of 2026-11-16 saw it: a full page says `more: true`, so the last page is empty with `more: false`; `next` opaque base64; `limit` capped silently at 10 (the mock's value); `Content-Type` with `charset=utf-8`; `Accept` not enforced; errors `application/json` `{"title", "error_code", "http_status"}`; unknown collection `403`; ids rewritten, the producer's id in `extensions[…ea279b3e…].stix_ids`; `modified` the time of adding; `valid_until` (decay) and `confidence` (100) filled; expired indicators `revoked: true`; one revoked indicator un-revoked an hour after the tenant's content was made; markings by id only (AMBER+STRICT as `826578e1-…`, CLEAR as the TLP 1.0 WHITE id), TLP:RED hidden; `POST` answers `200`; a marking-definition object from the writer is `403`, TLP 2.0 refs dropped; a sighting without `where_sighted_refs` dropped while the status says complete; kept objects appear in `knots-cti` |

Routes under each API root (every URL ends with `/`): `collections/`, `collections/{id}/`, `collections/{id}/objects/` (`GET` with `added_after`, `limit`, `next`, `match[id]`, `match[type]`, `match[version]`, `match[spec_version]`; `POST` of an envelope), `collections/{id}/objects/{object-id}/`, `.../versions/`, `collections/{id}/manifest/`, `status/{id}/`. Pages carry `X-TAXII-Date-Added-First` and `-Last`; `added_after` is exclusive. Any other query parameter, or one given twice, is `400`.

| Collection | Alias | Reader `knots-cti-reader` | Writer `knots-sightings-writer` |
|---|---|---|---|
| the feed | `knots-cti` | reads | none |
| the sightings | `knots-sightings` | reads (standard) | writes; reads on the standard server only (OpenCTI-like: an ingestion collection, read back through `knots-cti`) |

**Credentials** (ADR 0030 CT6, a dedicated low-privilege writer): `Authorization: Bearer <secret>` or HTTP Basic `<user>:<secret>`. On PROD the secrets are `taxii-cti/api-token` (reader) and `taxii-cti-publish/api-token` (writer: the push collection's own writer is the definition `taxii-cti-publish`, AN-034) in the connectors' dev secrets (`vs-mockworld dev-secrets` adds them); on a TEST tenant its own tokens `taxii-cti` and `taxii-cti-publish`. A product fault (`"product": "taxii-cti"`, or `"taxii-cti-publish"` for the writer's definition, AN-034) on a TEST tenant answers as the server's error shape. A deleted tenant and a PROD reset start the TAXII content afresh.

**Content**, fictional and coherent with `SEC-INC-48213`: indicators for `203.0.113.47`, `update-check.example`, the stealer's SHA-256 and `invoices-portal.example`; a report on 7-Zip CVE-2025-0411 with its vulnerability, the `VaultLeech` malware and the vulnerable `software`; one revoked, one expired, one TLP:RED, one `AND` pattern, one Sigma indicator (no confidence), one AMBER+STRICT (the OASIS TLP 2.0 id on the standard server, OpenCTI's own id on the OpenCTI-like one); the producer's and the bank's `identity` (`taxii.BANK_IDENTITY_ID`, for sightings). Every object passes the `stix2` library's strict STIX 2.1 parse in the tests. The golden wire log of a reference conversation with both servers is `packages/connectors-mock/tests/remote/golden/wire-taxii-cti-2026-11.jsonl`.

## The lakehouse: a Databricks workspace (LY-030)

Every tenant also has a **Databricks workspace** in memory (`vibesoar_connectors_mock.databricks.DatabricksModel`, [ADR 0019](../../docs/adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md) sections 6 and 8), served under `/databricks` in Databricks' own shapes (snake_case bodies, errors `{"error_code", "message"}`). It is what the backend adapter (LY-031) and the product connector (LY-032) are tested against, offline. The routes are `vibesoar_mockworld.lakehouse`; the profile is `wire.DATABRICKS`.

| Route | What |
|---|---|
| `POST /databricks/oidc/v1/token`, `POST /databricks/oidc/tenants/{tenant}/v1/token` | OAuth M2M (the tenant from `X-Mock-World-Tenant`, or by path for KNOTS' broker, which sends no custom header on a token request and takes no token URL with a query), `grant_type=client_credentials` (`client_secret_post`, as the broker sends it, or HTTP Basic), `scope` `all-apis` if given. 200 `{"access_token", "token_type": "Bearer", "expires_in": 3600, "scope"}` with `Cache-Control: no-store`; 401 `invalid_client` before anything else is looked at; 400 `unsupported_grant_type`, `invalid_scope` |
| `PUT /databricks/api/2.0/fs/files/Volumes/<catalog>/<schema>/<volume>/<path>?overwrite=` | the Files API: 204; 409 `ALREADY_EXISTS` without `overwrite=true`; 413 above `lakehouse_max_file_bytes`; 400 `RESOURCE_EXHAUSTED` beyond the tenant's volume bytes or 10,000 files; 404 `NOT_FOUND` for any volume but `<catalog>.bronze.landing`; 400 for a path with `..` or odd characters |
| `GET`, `HEAD` (same path) | the file's bytes (`application/octet-stream`), `Content-Length`, `Last-Modified` |
| `GET /databricks/api/2.0/fs/directories/Volumes/...?page_size=&page_token=` | `{"contents": [{"path", "name", "is_directory", "file_size"?, "last_modified"?}], "next_page_token"?}` |
| `POST /databricks/api/2.0/sql/statements` | `{"warehouse_id", "statement", "parameters": [{"name", "value", "type"}], "wait_timeout", "disposition": "INLINE", "format": "JSON_ARRAY", "row_limit"?, "byte_limit"?}`. A **registered** statement only: 400 `the statement is not registered` (never echoed); `EXTERNAL_LINKS`, `ARROW_STREAM` and `CSV` are 400; 404 for another warehouse; 403 `PERMISSION_DENIED` without `SELECT` on a table it reads. The answer: `statement_id`, `status.state`, `manifest` (schema, chunks, `total_row_count`, `truncated`) and chunk 0 in `result` (`data_array`, every value a string, and `next_chunk_internal_link` on the same path). `wait_timeout: "0s"` answers `PENDING`, done by the first `GET` |
| `GET .../statements/{id}`, `GET .../statements/{id}/result/chunks/{index}`, `POST .../statements/{id}/cancel` | the caller's own statements only (another principal's is 404); the last 128 per tenant are kept |

Every route but the token route needs a live access token **of this tenant**: a product token, the admin or scenario token, a client secret, another tenant's access token or an expired one is 401 (`WWW-Authenticate: Bearer`). A product fault (`POST /_world/{tenant}/faults` with `"product": "databricks-lakehouse"`) applies to every lakehouse route of a TEST tenant.

**Principals and grants** (`databricks.GRANTS`, ADR 0019 section 6.1), with their client secrets as `<credential>/api-token` in the connectors' dev secrets on PROD (`vs-mockworld dev-secrets` adds them) and as `tokens[<credential>]` of a TEST tenant:

| Principal | Credential | Grants |
|---|---|---|
| `sp-knots-shipper` (the backend, LY-031) | `layers-databricks` | `READ VOLUME`, `WRITE VOLUME` on `knots_prod.bronze.landing` and `knots_test.bronze.landing`; `SELECT` on `<catalog>.bronze.events`, `.silver.signals`, `.silver.entities_daily`; `CAN USE` on the warehouse. No `MODIFY`: it cannot alter or delete what it shipped |
| `sp-knots-hunter` (the product connector, LY-032) | `databricks-lakehouse` | `SELECT` on `sec_lake.hunting.sign_ins`, `.proxy_hits`, `.peer_activity`; `CAN USE` on the warehouse |

**Not a SQL engine.** `databricks.REGISTRY` holds every statement the model answers, matched exactly after whitespace normalisation (runs of whitespace become one space), each with typed named parameters (`STRING`, `BIGINT`, `INT`, `BOOLEAN`, `DATE`, `TIMESTAMP`; a missing, extra, repeated or mistyped parameter is 400, named only when it is a registered name, its value never) and implemented in Python over the in-memory tables. `databricks.statement_text(name, catalog)` is the exact text to send; LY-031 and LY-032 compare their own texts with it in a test.

| Statement | Parameters | Columns |
|---|---|---|
| `bronze.reconcile_hour` | `source_id`, `seal_hour` | `row_count`, `root_sha256`: the seal's count and root (`vibesoar_layers.bronze.root_hash` over `(id, payload_sha256)` of the hour, canary rows left out), in SQL `sha2(array_join(array_sort(collect_list(...)), ''), 256)` |
| `bronze.read_window` | `source_id`, `window_start`, `window_end`, `include_testing`, `after_received_at`, `after_id`, `row_limit` (≤ 10,000) | the 18 export columns, ordered by `(received_at, id)`, keyset paged |
| `bronze.held` | `ids` (comma separated, ≤ 1,000) | `id`, `payload_sha256`, `testing`, `copies` |
| `bronze.count_before` | `before` | `row_count` (`purge_effective`) |
| `bronze.count_all` | | `row_count` (`vs-layers decommission`) |
| `silver.signals_count`, `silver.entities_daily_count` | | `row_count` |
| `hunt.sign_ins_of_user` | `user`, `since`, `until` | `user_id`, `ip_id`, `first_seen`, `last_seen`, `sign_ins` |
| `hunt.proxy_hits_to_ip` | `ip`, `since`, `until` | `ip_id`, `device_id`, `user_id`, `first_seen`, `last_seen`, `hits` |
| `ueba.peer_baseline` | `peer_group`, `since` and `until` (`DATE`) | `peer_group_id`, `metric`, `members`, `samples`, `p50`, `p90`, `p99` (`percentile_disc`) |

The `bronze.*` and `silver.*` statements exist for `knots_prod` and `knots_test`; the hunting ones read `sec_lake` only, a deterministic, fictional history of 400 days (the demo people `jmeier`, `rhuber`, `msteiner`, documentation addresses, and `laptop-zh-0412` reaching `203.0.113.47` in the last two days).

**The tables and the ingest job.** `<catalog>.bronze.events` has exactly the export schema's columns (`vibesoar_layers.export.EXPORT_FIELDS`, a test compares them). The job `knots-bronze-ingest` runs on the world clock every `lakehouse_ingest_seconds` (the next statement after the interval runs it), like `COPY INTO`: every waiting file of `landing/<source>/<YYYY-MM-DD>/<name>.ndjson.gz` goes into `bronze.events` and `landing/_silver/<signals|entities_daily>/<day>/<name>.ndjson.gz` into Silver, oldest first, idempotent by path (a loaded file is never loaded again, even overwritten); one line off the schema (a missing or extra column, a Silver row with `ticket_id`), a file that is not gzip or inflates beyond 16 times the file cap fails the file as a whole; other paths are skipped. Each handled file is a row of `<catalog>.ops.shipments`. `knots-retention` deletes rows older than `lakehouse_retention_days` (or a given `before`); the model has no time travel, so a deleted row is gone at once.

**The fault switch** (`DatabricksModel.set_fault`, or `POST /_world/{tenant}/lakehouse/faults`):

| Mode | Effect |
|---|---|
| `delay` (`seconds`) | a file loads only `seconds` after it landed |
| `drop_file` (`times`) | the next files the job would load are lost silently (no table row, no shipment row) |
| `alter_row` (`rowId`?, `sourceId`?) | **exactly one** row of `bronze.events` is altered: its payload gains `@lakehouse.altered` and its `payload_sha256` is recomputed, so a re-hash of the row passes and only the reconciliation against KNOTS' seal catches it. By default the first row by (seal hour, source, id); with no row yet, the first the next ingest loads (`pending`) |
| `unavailable` | every lakehouse route of the tenant answers 503 `TEMPORARILY_UNAVAILABLE` |
| `none` | clears them all |

**The shared fixture** for LY-031 (`vibesoar_mockworld.lakehouse_fixture`): the app in process through `httpx.ASGITransport`, one PROD world on a manual clock, and the switches around it. It imports no test framework:

```python
from pathlib import Path

import pytest

from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld, lakehouse_world


@pytest.fixture
def lakehouse(tmp_path: Path) -> LakehouseWorld:
    return lakehouse_world(tmp_path)
```

It gives the instance (`base_url`, `token_url`, `host`, `warehouse_id`, `transport`, `secrets` with both client secrets), the clock (`clock.advance`), the backend's side without the adapter (`run_ingest`, `run_retention`, `held`, `events`, `files`) and the switch: `alter_one_row()` (alters exactly one sealed row and proves that exactly one row differs, or raises), `drop_next_files`, `delay_ingest`, `outage()` and `clear_faults`. `apps/mockworld/tests/lakehouse_model/test_ingest.py` shows each one caught by `bronze.reconcile_hour` against the seal.

## Admin API `/_world/*`

Needs the bearer token `mock-world/admin-token` (from its own file, `VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE`) or, for the scenario runs, `mock-world/scenario-token` (in the connectors' file). A connector token never opens it, and neither credential opens a product. The scenario token may only `POST /_world/tenants`, `DELETE /_world/tenants/{id}`, `POST /_world/{tenant}/inject`, `GET /_world/tenants/{id}/digest` and `POST /_world/{tenant}/faults`, never on `prod` (403) and only on the tenants it created (404 otherwise). The last two are the **scenario credential's alone** (CN-022): the admin token and every connector token (PROD's and any tenant's) are 403 there. The three lakehouse routes `/_world/{tenant}/lakehouse*` (LY-030) take the scenario token on its own TEST tenants and the admin token on every tenant, PROD included: the lakehouse's faults change the lakehouse's own data, which an isolated stack's reconciliation must catch, and the admin token may reset PROD anyway.
## The products' own shapes and the native switch (CN-031)

`vibesoar_mockworld.native`. Two products are also served as the real API is called, so a connector definition can be written against the real product (ADR 0018 section 4, K16: `scripts/demo_connectors/`). A request picks the shape by its query: any OData option (`$filter`, `$orderby`, `$top`, `$skiptoken`) is the product's own; without one, the annotated shape above, byte for byte as before.

| Route | The product's own shape |
|---|---|
| `GET /graph/defender-xdr/v1.0/security/alerts_v2?$filter=createdDateTime ge <time>&$orderby=createdDateTime asc&$top=<n>` | Graph's alerts: each the product's record without the annotation, with its `id` and `createdDateTime` (a record the mock made without them, an injected test alert or a broken record of the rhythm, gets the event's id and its publication time); each alert id once (a record published again, as the sources' resends, is the same alert); oldest first; next links keep the four options, `$skiptoken` fixes the position and the upper bound of the listing. `$filter` is required and only `createdDateTime ge`; `$orderby` only `createdDateTime asc`; anything else is 400 naming the option |
| `GET /mde/api/machines?$filter=computerDnsName eq '<name>'&$top=<n>` | Defender for Endpoint's machine records of that name (its DNS name or its host name, any case; OData quotes doubled), without the annotation. A machine onboarded again after a reimage keeps its old record: an injected event of kind `machine_onboarded` (payload: the record, a 40 hex digit `id` and the `computerDnsName`) adds one, `healthStatus` `Inactive` unless given; no action reaches it. Any other filter is 400 |
| `POST /mde/api/machines/{id}/isolate` with `{"Comment", "IsolationType": "Full"\|"Selective"}` | 201 with the machine action: the machine isolated through the same mock as `POST /mde/api/actions/endpoint.isolate` (the same state, machine action and digest). The product has no idempotency key: an isolated machine is answered with its isolation and nothing changes. Unknown id 404, another body 400 |

**The native switch** (per tenant): in a tenant where `defender-xdr` is native, the annotated shape of its alerts lists the very same Graph alerts, its annotation only repeating the record (the alert id, kind `alert`, `createdDateTime`, no entity ids, which a real Defender XDR does not name). So `defender-xdr` version 1 (annotated) and version 2 (Graph) read equal events, and the read shadow of version 2 compares like with like (K7, K16). A tenant that is not native answers the annotated shape exactly as before. PROD's native products: `VIBESOAR_MOCK_WORLD_NATIVE` (none by default), `POST /_world/prod/native` (the demo's `scripts/demo_connectors.py --changes`), and a reset without them goes back to the configured default; a test tenant names its own in `POST /_world/tenants` (`native`, none by default).

## Admin API `/_world/*`

Needs the bearer token `mock-world/admin-token` (from its own file, `VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE`) or, for the scenario runs, `mock-world/scenario-token` (in the connectors' file). A connector token never opens it, and neither credential opens a product. The scenario token may only `POST /_world/tenants`, `DELETE /_world/tenants/{id}`, `POST /_world/{tenant}/inject`, `POST /_world/{tenant}/native`, `GET /_world/tenants/{id}/digest` and `POST /_world/{tenant}/faults`, never on `prod` (403) and only on the tenants it created (404 otherwise). The last two are the **scenario credential's alone** (CN-022): the admin token and every connector token (PROD's and any tenant's) are 403 there.

| Route | Body | Answer |
|---|---|---|
| `GET /_world/tenants` | | `{"tenants": [TenantInfo]}` (PROD first) |
| `POST /_world/tenants` | `{"baseline": "inventory"\|"demo", "signals": "off"\|"live", "label"?, "native"?: ["defender-xdr"]}` | 201 `TenantCreated`: `TenantInfo` (`tenantId` `t-<12 hex>`) plus `tokens`, the tenant's own bearer token per product, returned only here (`Cache-Control: no-store`); at most `max_tenants`, idle ones expire after `tenant_ttl_seconds` |
| `DELETE /_world/tenants/{id}` | | 204 (also when gone); 409 for `prod` |
| `POST /_world/{tenant}/inject` | `{"events": [{"product", "kind", "payload", "at"?, "eventId"?, "entityIds"?, "target"?}]}` (at most 500) | `{"tenantId", "eventIds"}`. A source id calls the source's `publish`, a connector id the mock's `emit`; `defender-office` is a source unless `"target": "connector"`. Products are checked before anything is published; a duplicate id is 409 |
| `GET /_world/tenants/{id}/digest` | | `TenantDigest` (`Cache-Control: no-store`): per product and role, one `{id, sha256, entityIds}` per object, never a value (below) |
| `POST /_world/{tenant}/faults` | `{"product", "mode": "refused"\|"rate_limited"\|"unavailable"\|"timeout"\|"malformed"\|"none", "times"?: 1..20, "hangSeconds"?: ≤ 10}` | `FaultSet`. The product's next `times` answers on that tenant: 400, 429 with `Retry-After: 1`, 503, an answer only after `hangSeconds` (504), or a 200 with a JSON list (no product's shape); `none` clears it; 422 for an unknown product. PROD never takes a fault |
| `POST /_world/plant` | `{"storyId", "start", "tenantId"?: "prod"}` | `{"storyId", "tenantId", "start"}`; 404 unknown story, 409 if the story conflicts with the world, 500 (type name only) if the planter fails |
| `GET /_world/planters` | | `{"planters": [...]}` |
| `GET /_world/{tenant}/lakehouse` | | `LakehouseStatus` (`Cache-Control: no-store`): per catalog the files per state, the volume bytes and the rows per table; the faults. Counts only |
| `POST /_world/{tenant}/lakehouse/faults` | `{"mode": "delay"\|"drop_file"\|"alter_row"\|"unavailable"\|"none", "catalog"?, "seconds"?, "times"?, "rowId"?, "sourceId"?}` | `LakehouseFaultSet`: ids, the seal hour and the two hashes of an altered row, never a value |
| `POST /_world/{tenant}/lakehouse/jobs/{job}/run` | `{"before"?}` (`knots-retention` only) | `LakehouseJobRun`: counts of files and rows. `job` is `knots-bronze-ingest` or `knots-retention` |
| `POST /_world/reset` | `{"baseline"?, "signals"?}` | PROD gets a fresh world (omitted fields: the configured defaults). Test tenants are left alone |
| `POST /_world/reset` | `{"baseline"?, "signals"?, "native"?}` | PROD gets a fresh world (omitted fields: the configured defaults). Test tenants are left alone |
| `POST /_world/{tenant}/native` | `{"products": ["defender-xdr"]}` (an empty list switches back) | The tenant's `TenantInfo` with its `native` products (CN-031). The admin token on any tenant, PROD included; the scenario token on the tenants it created (403 on PROD); 400 for an unknown or repeated product |

**The digest** (`vibesoar_mockworld.digest`, CN-022) is how the connector checks of a version in TEST see effects without seeing data: two digests are equal exactly when no object of any product changed (read purity, idempotency), and the objects that differ carry the entity ids they belong to (target confinement). Objects come from each mock's `snapshot()`: one per key of a mapping collection (`isolated/device:laptop-zh-0412`), one per member of a group (`groups/<group>/<member>`), one per element of a list (by its `id`), one per event (`events/<id>`). The hash is the SHA-256 of the object's state as canonical JSON. Entity ids come from the object's key, its member, strings of its state that are exactly an entity id, the key of an entity the tenant's inventories and events know (`jmeier` is `user:jmeier`, a host name's first label is its device), an IP address, a SHA-256 or a host name, and one level deep from the object a string names in the same product (a group member's address object); free text never yields one. The lakehouse is the product `databricks-lakehouse`: one object per landed file (`files/...`, its content hash, size, state and rows), per row and copy of `bronze.events` (`bronze_events/<catalog>:<id>/<copy>`, with the row's entity ids) and per Silver row; not the fixed hunting views, and not tokens or statement results, so a read leaves the digest unchanged. Limits: 5,000 objects per product (then `truncated`, which a check treats as an error), 16 entity ids per object, strings read to a depth of 8; a key outside the id alphabet or longer than 128 characters becomes `#` and 16 hex digits of its hash.

**Planters** (`vibesoar_mockworld.planting`): `register(name, fn)` with `fn(suite, sources, start)`, synchronous or async. The story catalog registers its stories either directly or through the entry point group `vibesoar_mockworld.planters` (`install(register)`), which the app loads once at start-up. Shipped: the test planter `selftest` (one Defender XDR alert at `start`).

## Security and operations

- Every route except `/healthz` and `/readyz` needs a token, decided by the path and the tenant (LR-6): `<connector id>/api-token` for a product on PROD; on a TEST tenant only that tenant's own token for that product (PROD's connector tokens and other tenants' tokens are 401 there); the admin or the scenario token for `/_world/*`. Connector and scenario tokens are read from `VIBESOAR_DEV_SECRETS_FILE`, the admin token from `VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE`, on each request, and compared in constant time; unknown paths are 404 before any check, and a repeated or invalid `X-Mock-World-Tenant` is 400. No OpenAPI or docs routes.
- `/healthz` is always `{"status": "ok"}`; `/readyz` is 503 until the admin token is configured in its own file (`admin_token_missing`), and while an admin token is still in the connectors' file (`admin_token_misplaced`). Neither carries world data.
- Bodies need a `Content-Length` up to `max_body_bytes` (1 MiB); pages are capped at `page_size` (≤ 500); query answers at 200 items (the mocks' limit). The client side adds the SDK's response size and depth limits.
- Logs are structlog JSON: product, method, status, duration and tenant only. No paths with parameters, query strings, payloads or tokens.
- It listens on `127.0.0.1` by default. Compose binds `0.0.0.0` inside the container and publishes `127.0.0.1:8010` only.

| Variable | Default | |
|---|---|---|
| `VIBESOAR_MOCK_WORLD_HOST` / `_PORT` | `127.0.0.1` / `8010` | |
| `VIBESOAR_DEV_SECRETS_FILE` | `secrets/dev-secrets.json` | the connector tokens and the scenario token (or `VIBESOAR_MOCK_WORLD_DEV_SECRETS_FILE`) |
| `VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE` | `secrets/mock-world-admin.json` | the admin token, nothing else; compose: the volume `mock-world-admin`, mounted only into `mock-world` and `worker` |
| `VIBESOAR_MOCK_WORLD_BASELINE` | `demo` | PROD at start and on reset: `demo` (SEC-INC-48213 replayed at its seeded time) or `inventory` |
| `VIBESOAR_MOCK_WORLD_SIGNALS` | `live` | PROD's sources generate a bank's rhythm, or `off` |
| `VIBESOAR_MOCK_WORLD_NATIVE` | `[]` | PROD's native products at start and after a reset without them, as JSON (`'["defender-xdr"]'`, CN-031) |
| `VIBESOAR_MOCK_WORLD_MAX_TENANTS` / `_TENANT_TTL_SECONDS` | `16` / `3600` | |
| `VIBESOAR_MOCK_WORLD_PAGE_SIZE` / `_MAX_BODY_BYTES` | `500` / `1048576` | |
| `VIBESOAR_MOCK_WORLD_LAKEHOUSE_INGEST_SECONDS` / `_RETENTION_DAYS` | `300` / `365` | the ingest job's schedule; the retention job's horizon |
| `VIBESOAR_MOCK_WORLD_LAKEHOUSE_MAX_FILE_BYTES` / `_MAX_VOLUME_BYTES` | 16 MiB / 128 MiB | one `PUT`; all files of a tenant |
| `VIBESOAR_MOCK_WORLD_LAKEHOUSE_CHUNK_ROWS` | `1000` | rows per result chunk |

## Tests

`apps/mockworld/tests/world`:

- `test_connector_suite.py` runs the test functions of `packages/connectors-mock/tests` (actions, queries, failures, protocol, CMDB, fictional data) with the fixtures `suite`, `replayed`, `registry` and `cmdb` parametrized over `inprocess` and `http`: 80 tests each way, the same assertions.
- `test_sources.py`: each of the eight sources returns over HTTP exactly what it returns in process (ten hours of a weekday, paged).
- `test_auth.py`: every route but the probes is 401 without a token; no connector token opens `/_world/*`; each product takes only its own token.
- `test_tenants.py` (LR-6): a PROD connector token does not open a TEST tenant; tenant tokens open only their tenant and product; the scenario token reaches only its own TEST tenants; the admin token is not in the connectors' file.
- `test_errors.py` (LR-11): refusals over HTTP keep status and code, never the product's words. The six reused tests that match product text run in process only (`test_connector_suite.PRODUCT_TEXT`).
- `test_degrade.py`: a real server on 127.0.0.1, stopped and started: sections degrade, registration still works, the host breaker keeps calls fast, and the sections recover.
- `test_digest.py` (CN-022): the digest and the faults answer the scenario token on its own TEST tenants only (403 for PROD, the admin token and every connector token; 404 for another's tenant); the digest carries no value; a read leaves it unchanged; each fault fails one answer of one product with the right error family, never on PROD.
- `test_native.py` (CN-031): Graph's alerts without the annotation, each id once, stable next links, unsupported options refused; in a native tenant `defender-xdr` version 1 and version 2 read equal events through the broker KNOTS uses, and a tenant that is not native answers as before; machines by name, a reimaged machine answering a name twice, the isolation by id on the same mock; who may switch a tenant.
- `test_taxii_routes.py` (AN-031): the TAXII servers through the guard: the dev secrets, tokens bound to tenant and product, faults as TAXII errors, fresh content on reset and deletion, the body limit.
- `test_admin.py`, `test_limits.py`, `test_cli.py`, `test_compose.py`.

`apps/mockworld/tests/lakehouse_model` (LY-030), on the shared fixture with rows built by `vibesoar_layers.export` itself:

- `test_routes.py`: an unregistered statement is 400 without an echo; `EXTERNAL_LINKS` and other formats are refused; another tenant's volume is unreachable; another product's token is refused; each principal has its grants only; the token route, the token lifetime and the secret read on each request; whitespace normalisation, typed parameters, chunks on the same path, asynchronous statements, truncation; the Files API and its caps.
- `test_ingest.py`: the job on the world clock; reconciliation equals the seal; replay reads back every hash; idempotent by file; a file off the schema fails whole; Silver without Gold columns; **the fault switch**: exactly one row altered and caught by the reconciliation, a dropped file caught by the count, a delay, an outage; retention; the switch and the jobs over HTTP with each credential.
- `test_model.py`: the table is the export schema; every registered statement is one `SELECT` over its declared tables with its declared parameters only; the reconciliation hash is the seal's root; least-privilege grants; the hunt templates and their fictional history; the digest of the new tables (a read leaves it unchanged, the fault changes one object, no value); the principals' dev secrets; no value in any log line.

`apps/worker/tests/demo/test_http_enrichment.py` runs the enrichment pipeline against the database over HTTP: seven sections `ok`, then with the world killed seven `degraded` and the ticket unchanged.
