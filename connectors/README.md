# Connectors

> **Since NB-060** the products are read and acted on through the Bronze and Act notebooks of [`capabilities/`](../capabilities/README.md). This folder stays until NB-090 as the shipped baseline that KNOTS activates at the first start: the base of the `notebooks` source (`health` and `describe`, ND7) and what the rollback `VIBESOAR_CONNECTOR_SOURCE=content` reads (runbook section 18).

Connector definitions: how KNOTS calls each product, as content ([ADR 0018](../docs/adr/0018-connectors-and-actions-as-versioned-content.md), issue CN-013). One folder per product, `connectors/<id>/`, with the folder rules of `vibesoar_connector_sdk.content` ([README](../packages/connector-sdk/src/vibesoar_connector_sdk/content/README.md)):

```
connectors/<id>/
  connector.yaml           # manifest, auth, source and connector blocks, requests, limits
  actions/<action>.py      # optional: a sandboxed script for one action (CN-023)
  actions/test_<action>.py # its test
  fixtures/*.json          # synthetic product responses for the replay tests
  scenarios/*.yaml         # effects against a TEST tenant of the mock world
```

The folder name is the connector id. Nothing else may be in a folder (no sub-folders, no other files, no symbolic links); `read_directory(Path("connectors/<id>"))` reads one and `.compile()` compiles it.

## The baseline (version 1)

The 17 products of the mock world's wire profiles (`vibesoar_connectors_mock/remote/wire.py`), without the code connectors `cyberark`, `entra-pim` (tier 0, K3) and `portal` (KNOTS itself). Each definition reproduces today's `RemoteConnector` for its profile: the base paths, the resources, the envelopes, the tenant header `X-Mock-World-Tenant` from the instance, the bearer token in slot `api-token` (the instance maps it to `<id>/api-token`), `since` and `top` with next-link paging (same path, keys `since`, `until`, `skip`, `top` only), the `@knots.event` and `@knots.entity` mappings, `POST /query/{kind}` with `@knots.truncated`, and `POST /actions/{id}` with `parametersType`, the native dry run at `/dryRun` and the `Idempotency-Key` header. They carry 23 actions and 27 query kinds.

| Definition | Product | Blocks (base path) | Actions | Queries |
| --- | --- | --- | --- | --- |
| `active-directory` | Microsoft Active Directory | connector `/ldap/v1` | 4 | 3 |
| `anyrun` | ANY.RUN Interactive Sandbox | connector `/anyrun/v1` | 1 | 1 |
| `citrix` | Citrix Virtual Apps and Desktops | connector `/cvad/manage` | 1 | 1 |
| `defender-endpoint` | Microsoft Defender for Endpoint | connector `/mde/api` | 4 | 5 |
| `defender-office` | Microsoft Defender for Office 365 | source `/o365/api/v1.0/activity/feed`, connector `/mdo/api` | 2 | 3 |
| `defender-xdr` | Microsoft Defender XDR | source `/graph/defender-xdr/v1.0/security` | 0 | 0 |
| `dlp-gateway` | DLP gateway | source `/dlp/api/v1` | 0 | 0 |
| `entra-id` | Microsoft Entra ID | connector `/graph/entra-id/v1.0` | 5 | 3 |
| `entra-id-protection` | Microsoft Entra ID Protection | source `/graph/entra-id-protection/v1.0/identityProtection` | 0 | 0 |
| `fortianalyzer` | FortiAnalyzer | source `/fortianalyzer/api/v2` | 0 | 0 |
| `fortigate` | Fortinet FortiGate | connector `/fortigate/api/v2` | 3 | 4 |
| `fortinac` | Fortinet FortiNAC | connector `/fortinac/api/v2` | 2 | 1 |
| `report-phishing` | "Report phishing" mailbox | source `/report-phishing/api/v1` | 0 | 0 |
| `sentinel` | Microsoft Sentinel | source `/sentinel/v1` | 0 | 0 |
| `servicenow-cmdb` | ServiceNow CMDB | connector `/servicenow/api/now` | 0 | 3 |
| `tenable` | Tenable Vulnerability Management | connector `/tenable` | 1 | 2 |
| `threat-intel` | Threat Intelligence Platform | connector `/ti/api/v1` | 0 | 1 |

- **Blocks.** A signal source (`SOURCE_PROFILES`) has a `source` block: health, events and inventory at its base path. An action and context product (`CONNECTOR_PROFILES`) has a `connector` block: health, actions, queries, and its own events and inventory at its base path (VS-020 detection, the inventory sync, UEBA and the firewall read them). `defender-office` is both, at two base paths, so its definition has both blocks; register it once per role (`DeclarativeConnector(..., role=ConnectorRole.SOURCE)` in the sources' registry, `role=ConnectorRole.CONNECTOR` in the connectors').
- **Request names** are the resource paths in snake case (`auditLogs/signIns` is `audit_logs_sign_ins`), plus `health`, `query` and `action`.
- **Purity proof (K6).** `query` (a `POST` read) and `action` (native dry run) need the purity proof before they count; the broker refuses them otherwise (`read_not_proven`). The loader passes their names as `proven` for the baseline (CN-014), as `test_content_equivalence.py` does.

The files were written once from `wire.py` and the mocks' `describe()` by `scripts/connector_baseline.py write` and formatted with Prettier. From now on they are content: a change is a new version through the life cycle (CN-020, CN-021), never a re-run of the script. `uv run python scripts/connector_baseline.py check` compiles every definition and compares it with its profile.

## Scenarios and fixtures (CN-024)

Every definition ships author scenarios in the bank's words (`scenarios/*.yaml`, format `knots.connector_scenario`), each with its `why` in the `description`: a positive and a negative one for every definition with actions, one per source. The source definitions also ship one synthetic page of their events request (`fixtures/<request>.json`, with a `why`), which the replay tests map instead of the mock world's answer. `make connectors-test` runs them with the generated checks; the sync and the deploy to TEST run them for every version (CN-020, CN-022).

| Definition | Scenarios | Fixtures |
| --- | --- | --- |
| `active-directory` | `disable-stolen-account`, `unknown-account-refused` | |
| `anyrun` | `detonate-attachment`, `unknown-sample` | |
| `citrix` | `log-off-stolen-session`, `unknown-user-refused` | |
| `defender-endpoint` | `contain-second-laptop`, `unknown-device-refused` | |
| `defender-office` | `purge-phishing-wave`, `unknown-message-refused`, `url-click-alert` (source) | `subscriptions_content` |
| `defender-xdr` | `credential-theft-alert`, `cursor-past-the-alert` | `alerts_v2` |
| `dlp-gateway` | `blocked-upload`, `cursor-past-the-incident` | `incidents` |
| `entra-id` | `revoke-stolen-sessions`, `unknown-user-refused` | |
| `entra-id-protection` | `risky-sign-in`, `cursor-past-the-detection` | `risk_detections` |
| `fortianalyzer` | `ips-alert`, `cursor-past-the-alert` | `logview_alerts` |
| `fortigate` | `block-c2-at-the-perimeter`, `rule-88-off-until-fsso`, `unknown-policy-refused` | |
| `fortinac` | `quarantine-laptop`, `unknown-host-refused` | |
| `report-phishing` | `reported-mail`, `cursor-past-the-report` | `messages` |
| `sentinel` | `sign-in-anomaly`, `cursor-past-the-alert` | `security_alert` |
| `servicenow-cmdb` | `service-context`, `unknown-host-refused` | |
| `tenable` | `rescan-after-patch`, `unknown-asset-refused` | |
| `threat-intel` | `c2-indicator` | |

Like the definitions, they are content from now on: a changed or removed scenario is a new version (a removed one is refused, `scenario_removed`). Until NB-060 the demo reset committed `connectors/` as it ships (`scripts/demo_connectors.py`), so the commit was the baseline's own content; since NB-060 it commits `capabilities/` only.

## The equivalence proof

`packages/connectors-mock/tests/remote/test_content_equivalence.py` sends every call twice, through `RemoteConnector` and through `DeclarativeConnector` on these definitions, and records every request:

- against the mock world in process, for every definition and role: `describe`, `health`, `fetch_events` and `fetch_inventory` (page size 500, and 7 so the mock world's next links are followed), every query kind with its example params and every action with its example params, dry and real;
- against a scripted product, the cases of `test_clients.py`: tenant, token and paging, the next-link checks, invalid answers, the action body, and retries.

The two recordings are equal byte for byte (method, raw path and query, every header with its value, the body), the answers are equal, and the recording in the golden format (case, method, path, sorted query, header names, body SHA-256) equals [`golden/wire-2026-11.jsonl`](../packages/connectors-mock/tests/remote/golden/wire-2026-11.jsonl) byte for byte. The CI job `connectors:content-equivalence` also runs the worker's and the API's connector suites with `VIBESOAR_CONNECTOR_SOURCE=content-baseline` (CN-014's loader).

**Where the content implementation is stricter** (refused before sending, never a different byte; each one tested):

- query params that are not valid for the query kind's params model (`params_refused`); today they are sent and the mock world answers 4xx;
- action params of another model than the kind's (`params_refused`);
- a `fetch_events` cursor without a time zone (`input_refused`); every caller passes an aware time;
- an invalid answer (envelope, record, next link, `@knots.truncated`) fails as today with an `InvalidConnectorResponseError`, but the message names the broker's code (`envelope_invalid`, `record_invalid`, `next_link_refused`) instead of today's text;
- a next link that is absolute on the same origin is accepted by the broker and refused by today's client; the mock world only sends relative links.

Today's `RemoteConnector` checks the tenant id (`wire.valid_tenant`); the broker sends the instance attribute as it is, so the instance resolver (CN-014, K9) checks it.

## Data

Synthetic only: the definitions hold no address, domain, person or credential. A test checks every key, value and comment for documentation addresses and `.example` domains only.

## Optional definitions (LY-032)

`databricks-lakehouse` (Azure Databricks, the SQL Statement Execution API) ships here but is **not part of the baseline** (`vibesoar_contracts.connector_content.OPTIONAL_CONNECTORS`): it is never activated at first start and the demo reset does not commit it. It reaches PROD only through the life cycle, and every version needs the owner team because it holds named statements (hunt and baseline templates, ADR 0018 K5, LY-T10). Its requests are `hunt` (templates `sign_ins_of_user`, `proxy_hits_to_ip`) and `peer_baseline`, each a `POST` read with `statements`, paged by `statement_chunks`, with OAuth M2M (the instance's client is the hunter principal `sp-knots-hunter`). Fixtures: one statement answer each (`fixtures/hunt.json`, `fixtures/peer_baseline.json`). Scenarios: `sign-ins-of-a-user`, `no-free-sql`. The statement format and its template check are in the content README; the hunt route is `vibesoar_api.lakehouse_hunts`.

`exabeam` (Exabeam New-Scale, FT-021) is optional too: the external UEBA product whose risk score is a second, named score next to KNOTS Simple UEBA's. A product KNOTS only reads: a connector block with its own `events` read and `health`, no actions, no queries. `search_alerts` is a `POST` read of the Threat Center's alert search (alerts grouped by `User`, the fields the score and its rules need, oldest first, `limit` = the page size; paging `none`: the API has none), `health` Exabeam's application health status (`status_ok`: a `200` is healthy). OAuth client credentials with a JSON grant (the instance's `grantEncoding: json`, as Exabeam documents its token route). Fixture: `fixtures/search_alerts.json`. Scenario: `user-alerts-with-their-rules`. Its wire log is `golden/wire-exabeam-2026-11.jsonl`.

`taxii-cti` (AN-032, ADR 0030 CT1) is optional too: the product-neutral CTI connector, any TAXII 2.1 server (a national CERT feed, an ISAC, OpenCTI, the mock world). It only reads: `feed` (the read collection's objects of the types KNOTS reads, `match[type]`, paging `taxii`: `added_after` from the cursor, `limit` and the opaque `next` are the broker's, only `more` ends the loop; the TAXII media type `application/taxii+json;version=2.1`), `objects` (the query kind `cti.objects`, one collection by `collectionId`) and `health` (the API root). Bearer through the slot `api-token` (OpenCTI's service accounts; `basic` for other servers). The base path is the server's API root and the path names the read collection: the mock world's standard server as it ships; a bank's own server is a new version of the definition (OpenCTI: `/taxii2/root` and its collection id), approved by the owner team. Scenarios: `the-national-certs-feed`, `read-a-collection`. From AN-034 it also answers `object` (the query kind `cti.object`: one object of a collection by its id, `match[id]`, the read-back of a sighting); scenario `read-one-object`. Its wire log is `packages/connector-sdk/tests/stix/golden/wire-taxii-cti-2026-11.jsonl` (AN-031's `wire-taxii-cti-2026-11.jsonl` in `packages/connectors-mock/tests/remote/golden/` is the mock's side). Detection's notebooks and the indicator book: `packages/connector-sdk/src/vibesoar_connector_sdk/stix/README.md`.

`taxii-cti-publish` (AN-034, ADR 0030 CT6) is optional too: the push collection's own low-privilege writer of a TAXII 2.1 server, separate from `taxii-cti`'s reading account (its instance holds `taxii-cti-publish/api-token`). `publish` implements `cti.publish_objects`: the envelope POSTed in the TAXII media type, dry run `preview`, `idempotency: none` (TAXII has no key header; the sighting's UUIDv5 id and version keep one object on the server), one write for the one collection (CG12); its answer is the TAXII status (`taxii_status`: the run's result is the status's id, state and counts only). `status` answers the query kind `cti.status`, the status by its id with the poster's identity. Only the worker's publish step `cti-sightings` calls it, through the content runtime, after the run's own checks; it never becomes a notebook (`scripts/capabilities_baseline.py`, `NO_NOTEBOOKS`), so no Act notebook can post in that step's place. Scenarios: `report-a-sighting`, `the-writer-stays-in-its-collection`; fixtures `health`, `publish`, `status`.
