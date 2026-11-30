# Platform › Capabilities (`vibesoar_api.capabilities`)

NB-017, [ADR 0021](../../../../../docs/adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md) section 8. The list of capabilities, one page per capability (data contract with freshness, the Bronze, Silver and Gold pipeline, Decide and Act), how the broker reaches a source (platform admins only), and the legacy mapping of flow and connector ids to notebooks for the redirects of NB-070. Read only: no route mutates, so none writes an audit record or an activity entry. Paths, operation ids and models come from the contract (tag `capabilities`, `vibesoar_contracts.notebooks`).

## Routes

| Route | Operation | Who |
| --- | --- | --- |
| `GET /capabilities` | `listCapabilities` | `capability.read`: `platform_admin`, `soc_lead`, `auditor` |
| `GET /capabilities/{capabilityId}` | `getCapability` | `capability.read`; each section as below |
| `GET /capabilities/{capabilityId}/sources/{sourceId}/connection` | `getSourceConnection` | `capability.connection_read` **and** the role `platform_admin` |
| `GET /notebooks/legacy?flowId=` or `?connectorId=&actionId=&version=` | `resolveLegacyNotebook` | `flow.read` for a flow id, `connector.read` for a connector id |

Everybody else gets 403 `no_rule`. An unknown capability is 422 (the path is the `Capability` enum). Reads are rate limited per person (`VIBESOAR_CAPABILITIES_READS_PER_MINUTE`, 120).

## Access never widens

Each part of the page is in the answer only for a caller who could read every page it replaces (`access.py`); otherwise it is `null`. Asked of the active policy (`vibesoar_policy.engine.can`), so a changed access configuration changes the page with it.

| Part | Needs | Replaces |
| --- | --- | --- |
| `contract`, `freshness`, `summary.freshness` | `flow.read` | today's capabilities page (SM-021) |
| `pipeline` | `connector.read`, `flow.read`, `layers.read` | Connectors, Flows, Layers |
| a Bronze card's `health`, `lastItemAt`, `lagSeconds`; source health in `summary.health` and `summary.degradedSourceIds` | also `source_stats.read` | Sources (`getSourceStats`) |
| a stopped source in `summary.degradedSourceIds`, `stopped` | `connector.read` | Connectors |
| `decide` | `flow.read` | `listDecisionPoints` |
| a `canary` state | also `canary.read` | the canary overview |
| `act` | `connector.read` | the connector's action pages |
| the summary's notebook counts | flow notebooks with `flow.read`, connector notebooks with `connector.read` | Flows, Connectors |

What the demo roles get:

- `platform_admin`: everything, and the Connection.
- `soc_lead`: everything but the Connection.
- `auditor`: the page with every section, but no source health, last item or lag (auditors have no Sources page), so `summary.health` is from freshness and stops only; no Connection.
- everybody else: 403.

`tests/capabilities/test_access.py` checks this for every combination of the realm's roles (`infra/keycloak/import/vibesoar-realm.json`, 256 combinations), with the expectations asked of the policy directly, and checks that no answer holds a secret reference.

## The owner team (FT-011)

`owner.py`, `CapabilityPage.owner` ([ADR 0024](../../../../../docs/adr/0024-capability-owner-teams.md) O8), for every reader of the page (`capability.read`; no further read is asked, the owner is no business data): ids, versions and times only.

- **One resolver.** The owner in force is the gate's: `vibesoar_api.notebooks.owners.gated_activations` (the capability's `promote`, `upgrade` and `baseline` activations of request notebooks, newest first) and `owners.owner_at` (the `capability.yaml` at that commit, the shipped one for a baseline or nothing activated, M1 for a file without the field), the two halves of `owners.in_force`. Never a second reading of the file.
- **In force**: the newest gated activation's owner, shown with the activation that put it there (the oldest of the newest run of activations with that owner): `kind` null for the shipped release, else the notebook, version, commit, time, promoter (`activatedBy`, `knots` for a baseline) and the owner approvals of that version (`approvals`, `connector_version`, approved). `team: null` when the file cannot be read (the gate refuses `owner_team_missing`); `known: false` for a group outside O2 (`owner_team_unknown`).
- **Pending** (O5): the head of the content branch (`ContentRepository.head`, `owners.declared_at`) declares another `ownerGroupId`. A repository that cannot be read gives no pending owner and never fails the page.
- **History**: each change of the owner in force, newest first, from the newest 500 gated activations (`SCANNED`), at most 20 (`MAX_OWNER_HISTORY`); `historyTruncated` when either cut.
- **Names** are the assignment groups' (`assignment_groups.name`); the configured owner group (`VIBESOAR_CONFIG_OWNER_GROUP`) is no assignment group and has none.

The route reads the content repository (`VIBESOAR_FLOWS_REPOSITORY`), the shipped folder (`VIBESOAR_NOTEBOOKS_BASELINE_DIR`) and the configured owner group (`VIBESOAR_CONNECTOR_CONTENT_OWNER_GROUP`) as the notebook routes do.

## Before the cut-over

There are no notebooks in the database until NB-060. The page answers from what exists today:

- **Contract**: code (`vibesoar_contracts.capability_data`), `DatasetSchema` per Gold dataset.
- **Freshness**: `max(observed_at)` per Gold dataset in `gold_records`, under the caller's row security; no record means `unknown`. `summary.freshness` is the worst dataset: late (by age over target), then unknown, then the oldest within its target.
- **Bronze cards**: the capability's home sources (`CapabilityContract.home_sources`) in contract order, then the sources of other capabilities whose Silver it reads (NB2; those show only their home and their notebooks). Volume per UTC day for the last 7 days (today `partial`) from `bronze_counters`, small counts of the sensitive sources shown as 0 as on the Sources page; health, last item (rounded to the hour) and lag from `signal_stats()` through `vibesoar_api.signals.stats`; `lagTargetSeconds` is the capability's shortest Gold freshness target; the stop from the connector life cycle.
- **Silver cards**: every flow that maps to a Silver notebook of the capability, with Bronze items, records emitted and rejected over the last 24 hours (`bronze_stats()`); the portal has no Bronze, so its counts are `null`.
- **Gold card**: the Gold notebook if a flow maps to one (none before NB-040: `null`), records written per dataset over 24 hours (`gold_records`), the KNOTS code that reads the capability's Gold, and the Decide notebooks.
- **Decide**: the capability's decision points (`listDecisionPoints`) with the notebook the flow maps to, its canary state and the 24-hour counts from `decisions` (`inputs` all non-test decisions, `decided`, `fallbacks`).
- **Act**: the actions of the home sources' definitions (PROD's, else the newest compiled version's), with the effective risk class, dry-run mode, blast-radius ceiling and timeout within their kind.
- **Notebooks**: a `NotebookRef` is the notebook the legacy mapping names, with the TEST and PROD version numbers of the flow or connector definition it continues (ND13). A notebook nothing maps to (no flow, no definition, the Gold notebook before NB-040) is `null` or not listed, never an error.
- **Switch**: the latest `capability_switches` row; none is `legacy`.

`stepProviders` and `headCommitSha` stay empty until the notebook sync (NB-015) records them.

## The legacy mapping

`legacy.py`, pure rules; `resolve.py` checks the rows exist:

| Old id | Notebook |
| --- | --- |
| a flow that has moved (`flows.capability_id`, `notebook_stem`) | that notebook |
| a decision flow of point `p` | `<p's capability>/decide-<p with _ as ->` (`simple-detection` → `detection/decide-detection-rules`) |
| a normalise flow of source `s` | `<s's home>/silver-<s>`; `portal` → `detection/silver-portal` (ND14) |
| an enrich flow | `<its source's home>/enrich-<name>`; `cmdb-service-context` → `ticketing/enrich-service-context` (ND14) |
| a connector `s` | `<home>/bronze-<s>` if it reads events or inventory, else `<home>/bronze-<s>-requests` (`databricks-lakehouse`) |
| a connector `s` with action `a` | `<home>/act-<s>-<a with . and _ as ->` (ND15) |

The home is the contract's (`tenable` is Ticketing's though its definition says `detection`). Ingest, correlate and route flows, code connectors (`cyberark`, `entra-pim`, `portal`) and unknown ids are 404. A `version` is passed through (same number, ND13) after checking that the flow or connector has it; an action must be implemented by a version of the definition. Every id is validated with `LegacyMapping` (the contract's `NotebookId` pattern) before it is returned or used in a card; an id that does not fit is no mapping (404).

## The Connection

`connection.py`. The instance from the API's resolver (`vibesoar_api.connector_runtime.instances`, ADR 0018 K9): `baseUrl` is the instance's base URL (no rendered request path), `tls` whether it is `https`, `egress` the `host:port` entries the broker connects to (the base URL and an OAuth token URL), `slots` the definition's `auth.slot` with `configured` = the instance maps it. Never the secret and never the reference it maps to; the secrets provider is not asked. A base URL the contract refuses (a user, a query, a fragment) is `null` with no egress. `instanceId` is the instance's tenant. A stopped source is `enabled: false, stopped: true`. 404 for a source that is not a home source of the capability, a code connector, or a source without a definition.

## Modules

| Module | What |
| --- | --- |
| `routes.py` | the four routes and the read rate limit |
| `access.py` | who sees which part (`Reads`, `SECTION_ACTIONS`) |
| `service.py` | the list and the page from today's rows |
| `owner.py` | the owner team section (FT-011) |
| `legacy.py`, `resolve.py` | the legacy mapping and `resolveLegacyNotebook` |
| `connection.py` | `getSourceConnection` |

## Tests

`apps/api/tests/capabilities/` (one throwaway database, each test rolled back): every capability answers on an empty database; Detection, UEBA and Orchestration from today's rows (shipped definitions as baseline, flows, counters, decisions, Gold records); the property test over every role combination; the Connection (admins only, no secret reference, TLS, a URL with credentials, a stopped source); the legacy mapping of every shipped flow and definition (17 intake, 12 requests and 23 Act notebooks as section 1.3) with the patterns checked, and `resolveLegacyNotebook` with its refusals. The owner team (`test_owner.py`): the shipped release, a baseline, a promoted change of owner (a later rollback never moves it), a pending owner, a missing, an unknown and an M1 owner, an unreadable repository, and the readers, each checked against `owners.in_force`; `test_owner_runs.py` the history without a database.
