# Lakehouse hunts (`vibesoar_api.lakehouse_hunts`)

LY-032, ADR 0019 section 8, LAYERS L15. Databricks as an **integrated product**: an incident responder or an L2 analyst asks the bank's lakehouse a **named hunt template** for one entity over a window, from an incident (`SEC-INC`) or a threat hunt (`SEC-HUN`). No route takes SQL. The answer is entity ids, a time and a count per row; every hunt is kept on the work item, audited and noted in its activity.

| Operation | Route | Answer |
| --- | --- | --- |
| `listLakehouseHuntTemplates` | `GET /tickets/{ticketId}/lakehouse-hunts/templates` | the templates the lakehouse connectors offer: `templateId`, `connectorId`, `connectorVersion`, `entityKind` (never the statement) |
| `runLakehouseHunt` | `POST /tickets/{ticketId}/lakehouse-hunts` | `201 LakehouseHuntResult`; `409`, `429`, `503` |
| `listLakehouseHunts` | `GET /tickets/{ticketId}/lakehouse-hunts` | the newest 50 hunts of the work item |

Contracts: `vibesoar_contracts.lakehouse_hunts` (`LakehouseHuntRequest`: `templateId`, optional `connectorId`, `params` = `entityId`, `since`, `until`, at most 366 days). Table: `lakehouse_hunts` (migration 0023), append-only for `app_rw`, forced row level security by work item.

## Who, where, in which order (deny by default, no oracle)

1. **The role** first, the same answer for every ticket id: `incident_responder` or `analyst_l2` among the roles the caller works in now. Everyone else gets `403` (`no_rule`).
2. **The work item**, readable in the full view and unmasked (a `cid` item needs the need-to-know): `404` otherwise.
3. **A hunt item**: an incident or a threat hunt. Other work items list no template and no hunt; a hunt on them is `409 not_a_hunt_work_item`.
4. **The connector**: the one named, or the one connector of this process that answers `lakehouse.hunt` (`409 template_not_offered`, `409 connector_ambiguous`).
5. **The template**: a named statement of that connector's **active definition version**, read from `connector_versions` and verified again (`verify_compiled`: hash, canonical form, guardrails with the statement check) before it is offered (`409 template_not_offered`). The entity must be of the template's `entityKind` (`409 entity_kind_mismatch`).
6. **The call** through the connector's runner (timeouts, breaker, redaction). The broker renders the template's fixed text and its named, typed parameters; a value never becomes SQL. An outage, a timeout or a product refusal is `503 connector_unavailable`; an answer that fails the query kind's result model (CG8, LY-T9) is `503 result_invalid`. Nothing is kept then.
7. **Kept**: each row validated again (`kinds.lakehouse.hunt_row`), at most 200 (more set `truncated`), one `lakehouse_hunts` row and one outbox event `lakehouse.hunt_run` (aggregate `ticket`): one audit record and one system note ("R. Keller ran the lakehouse hunt sign_ins_of_user (12 rows) via Lakehouse"). The event carries the hunt id, the template id, the connector and its version, the entity id, the window, the row count and `truncated`, never a row. Committed before the answer leaves; answers are `Cache-Control: no-store`.

Rate limits per user and minute: 10 hunts, 120 reads (NFR-11).

## Wiring

`runtime.add_connector_factory(factory)` registers a connector that answers `hunt` (the deployment's wiring; without one every hunt is `409 template_not_offered` and the list is empty: fail closed). Tests call `runtime.configure(registry)` and `runtime.configure_templates(source)`.

```python
from vibesoar_api.lakehouse_hunts import runtime

runtime.add_connector_factory(lambda: active_connector("databricks-lakehouse"))
```

## The definition `connectors/databricks-lakehouse/`

Since NB-060 the queries go through the requests notebook `capabilities/ueba/bronze-databricks-lakehouse-requests.ipynb` (the same requests, byte for byte: `golden/wire-lakehouse-2026-11.jsonl`); this definition stays its base and the rollback (`content`) until NB-090.

ADR 0018 content over the SQL Statement Execution API of the bank's workspace (`POST /api/2.0/sql/statements`, `INLINE` and `JSON_ARRAY` only; never `EXTERNAL_LINKS`), OAuth M2M with the hunter principal (`sp-knots-hunter`, `SELECT` on the hunting views only, LY-033's grants).

| Query kind | Request | Templates |
| --- | --- | --- |
| `lakehouse.hunt` | `hunt` | `sign_ins_of_user` (entity `user`, view `sec_lake.hunting.sign_ins`), `proxy_hits_to_ip` (entity `ip`, view `sec_lake.hunting.proxy_hits`) |
| `ueba.peer_baseline` | `peer_baseline` | `peer_baseline` (one peer group, view `sec_lake.hunting.peer_activity`): members, samples, p50, p90, p99 per metric |

- **Statements** (`requests.<name>.statements.<template>`, `plan.StatementTemplate`): fixed `text`, declared `views`, an optional `entityKind`, and `parameters` (name, SQL type of a closed set, a value template from the kind's params). The broker writes the chosen template's text and parameters into the body (`statement`, `parameters`); content can set neither. `params.templateId` picks the template; a request with one statement needs none.
- **The template check** (`vibesoar_connector_sdk.content.statements`, run by the sync, the compiler and every loading process): exactly one `SELECT`; no `;`; no comment; no string, quoted identifier or number (except a percentile's fraction); only named parameters, each declared and each used; every `FROM` and `JOIN` a declared view and every declared view read; only allowed functions (aggregates, percentiles, `date_trunc`, `coalesce` ...). Each refusal names the statement's path and a reason code (`statement_separator`, `statement_literal`, `statement_view_not_declared` ...).
- **Paging** `statement_chunks`: the first answer must be `SUCCEEDED`; rows are keyed by the manifest's column names; each next chunk is fetched by `GET <request path>/<statement id>/result/chunks/<n>` and the link must name exactly that (relative or same origin, no query, CG3); `manifest.truncated` is `truncated`.
- **Every template change needs the owner** (K5, LY-T10): the structural diff marks every line of a request with statements as owner approval.
- **Result models** (`kinds.lakehouse`): a hunt row may hold entity-id columns (`*_id`), time columns (`at`, `first_seen`, `last_seen`) and exactly one count, nothing else; a peer baseline row exactly its counts. A template that selects anything else fails every row.

The statements are exactly the ones the mock world's Databricks model registers (`vibesoar_connectors_mock.databricks.statement_text`), proven in `packages/connector-sdk/tests/broker/test_statement_chunks.py`. Scenarios: `sign-ins-of-a-user` (both hunts and the baseline are reads that change nothing) and `no-free-sql` (an unknown template, the wrong entity kind and a `statement` parameter are refused before anything is sent). Fixtures: one statement answer each for `hunt` and `peer_baseline`.

## UEBA

`vibesoar_worker.ueba.collect`: with `UebaSources.peer_baseline` naming a connector that answers `ueba.peer_baseline`, `Collector.peer_baselines(group_ids, now)` reads 180 days of the peers' counts and percentiles per group (`PeerBaselines`, `source` = the connector id). Without it nothing is asked and nothing changes.

## Tests

`apps/api/tests/lakehouse_hunts/` against a scratch database and the mock world's lakehouse in process (`vibesoar_mockworld.lakehouse_fixture`): roles (403 before anything is read), unreadable and `cid` items (404), other work items (409 and empty lists), the templates, a hunt kept with its rows, one audit record and one system note without a row value, newest first, refusals of templates and entity kinds, **no route of the contract takes a statement** and SQL in a hunt body is `422` before anything reaches the lakehouse, an outage (503, nothing kept), the rate limit.
