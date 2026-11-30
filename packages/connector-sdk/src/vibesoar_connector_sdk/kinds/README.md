# Action and query kinds (`vibesoar_connector_sdk.kinds`)

The contract of every action and every query, in code (ADR 0018 section 3, decision K2). A connector definition (content, CN-011) can only implement a kind listed here; it can raise the risk class and lower the blast radius and the timeout, never the other way round (CG10). Kinds marked `tier0` (`pam.*`, `pim.*`) are implemented by code connectors only (K3, CG19).

CN-010 moved today's 29 actions and 31 query kinds out of the product mocks verbatim: the params models, their validators and `targets()`, the titles, risk classes, blast-radius limits and timeouts. The mocks import their models from here and build their specs from the kinds, so nothing a caller sees changed. The proof is the golden snapshot `packages/connector-sdk/tests/golden/actions-2026-11.json`, written from the code before the move: `catalog.definitions()` of the full mock suite (as `GET /actions` serves it) and every mock's `describe()` with the JSON Schema of each query kind's params. `tests/kinds/test_kinds_golden.py` renders the same JSON from today's code and compares it byte for byte with the file's canonical form (the file is that JSON as Prettier lays it out; re-dumping it gives the canonical form back exactly).

## Layout

| Module | Kinds | Today's product |
| --- | --- | --- |
| `base.py` | `ActionKind`, `QueryKind`, `QueryParams`, `ResultItem`, `KindViolationError` | |
| `endpoint.py` | `endpoint.isolate`, `release_isolation`, `live_response`, `block_ioc`; queries `device`, `device_timeline`, `alerts`, `machine_actions`, `indicators` | Defender for Endpoint |
| `mail.py` | `mail.purge`, `block_sender`; `message`, `messages_by_sender`, `messages_by_recipient` | Defender for Office 365 |
| `firewall.py` | `firewall.push_object`, `update_policy`, `block_ip`; `policy`, `policies_matching`, `traffic_log`, `address_objects` | FortiGate |
| `nac.py` | `nac.quarantine`, `release`; `host` | FortiNAC |
| `directory.py` | `directory.reset_password`, `disable_account`, `add_group_member`, `remove_group_member`; `user`, `user_groups`, `group_members` | Active Directory |
| `entra.py` | `entra.revoke_sessions`, `require_mfa_reregistration`, `confirm_compromised`, `add_group_member`, `remove_group_member`; `user`, `risky_user`, `sign_ins` | Entra ID |
| `pim.py` (tier 0) | `pim.activate_role`, `deactivate_role`; `eligible_roles`, `active_assignments` | Entra PIM |
| `pam.py` (tier 0) | `pam.checkout_account`, `checkin_account`, `start_recorded_session`, `terminate_session`; `accounts`, `sessions` | CyberArk |
| `vuln.py` | `vuln.start_scan`; `asset_vulnerabilities`, `scan` | Tenable |
| `sandbox.py` | `sandbox.submit_file`; `analysis` | ANY.RUN |
| `citrix.py` | `citrix.logoff_session`; `sessions` | Citrix |
| `intel.py` | `indicator` | threat intelligence |
| `cti.py` (AN-030) | `cti.publish_objects` (an envelope of 1 to 100 STIX 2.1 objects to one collection; risk floor `medium`, blast radius 1, dry run `preview` only; never a marking-definition object, never an object marked AMBER+STRICT or RED, unique ids, nothing over 1 MiB; `targets()` is the collection as `share:taxii.<collection id>`), `cti.objects` (collection id, `addedAfter`, `limit` up to 500, the opaque `next`, `matchType`; items `StixObjectItem` with `type` and `id`, every other property passed through; under `taxii` paging `addedAfter` is the pager's first `added_after`, AN-034), `cti.object` (AN-034: collection id and `objectId`, a STIX id, sent as `match[id]`; items `StixObjectItem`), `cti.status` (AN-034: `statusId`, one path segment; one item `StatusItem`: `statusId`, `status`, `totalCount`, `successCount`, `failureCount`, `pendingCount`, never an object id or a message; `maxItems` 1) | any TAXII 2.1 server through the definition `taxii-cti` (ADR 0030 CT1), no code mock |
| `cmdb.py` | `services`, `service_instances`, `hosts` | ServiceNow CMDB |
| `lakehouse.py` | `lakehouse.hunt` (a template id, one entity id and a window; rows of entity ids, times and one count, nothing else), `ueba.peer_baseline` (one peer group and a window of days; counts and percentiles per metric) | the bank's lakehouse (LY-032), implemented by named statements of a definition only, no code mock |

`ACTION_KINDS` and `QUERY_KINDS` (in `__init__.py`) are the registries. An action kind's id is the action id. A query kind's id is `<namespace>.<name>` (`endpoint.device_timeline`), because the name a connector answers is not unique on its own: Active Directory and Entra ID both answer `user`, CyberArk and Citrix both answer `sessions`.

## An action kind

| Field | Today's value |
| --- | --- |
| `id`, `capability`, `title` | as the mock declared them |
| `params_model` | the mock's params model, moved verbatim |
| `risk_floor` | today's risk class |
| `blast_radius_ceiling` | today's limit (`None`: no ceiling) |
| `dry_run_modes`, `requires_dry_run` | `native` and `preview`; every action today supports a dry run, so every implementation must keep one |
| `writes_per_target` | 1 (every action today is one request per run) |
| `timeout_ceiling_seconds` | today's timeout (30 s, `endpoint.live_response` 120 s, `sandbox.submit_file` 300 s) |
| `tier0` | exactly the `pam` and `pim` namespaces |

```python
from vibesoar_connector_sdk.kinds import action_kind, endpoint

spec = endpoint.ISOLATE.spec("defender-endpoint")  # today's ActionSpec
stricter = action_kind("endpoint.isolate").spec("defender-endpoint", blast_radius_limit=2)
contract = endpoint.ISOLATE.contract()  # ActionKindContract, for the connector page
```

`kind.spec(connector_id, *, risk_class=None, blast_radius_limit=None, timeout_seconds=None, implementation=None, params_model=None)` raises `KindViolationError` with a `KindRefusal` reason (`risk_below_floor`, `blast_radius_above_ceiling`, `timeout_above_ceiling`, `tier0_not_code`, `params_model_mismatch`); the message names the kind and the reason, never a value. `implementation=None` means a code connector. `kind.check_implementation(implementation)` is the same tier-0 check alone, for the compiler.

`params_model` lets a code connector refine `targets()` in a subclass whose JSON Schema equals the kind's. CyberArk is the one case: which device an account belongs to only the vault knows, so `pam.CheckoutParams` counts no target and the mock's `CheckoutParams` adds the device.

## A query kind

`namespace`, `name` (what `query(kind, ...)` and `queryKinds` carry), `params_model`, `max_items` (the `truncated` rule: 200 items, more are cut), `tier0`, and `result_model` where KNOTS code reads the answer: the enrichment sections, the firewall gateway, JIT, UEBA and the inventory sync. A result model lists the fields those consumers read with the types they expect and lets every other field through (`extra="allow"`); the consumers keep their own, stricter validation. Every answer of the demo world validates against its model (`tests/kinds/test_kinds.py`). The definition-only kinds (`lakehouse.*`, `ueba.peer_baseline`, `cti.*`) have no code mock; the golden file's `definitionKinds` section holds the CTI kinds as data (`cti.publish_objects`, `cti.objects` and, from AN-034, `cti.object` and `cti.status`), and `tests/kinds/test_kinds_golden.py` proves the rest of the file is CN-010's byte for byte (its SHA-256). Nothing validates against them yet; the broker does from CN-012 on (CG8).

## Moved verbatim, demo rules included

Some validators carry demo rules and were moved as they were, so nothing changed: `firewall.PushObjectParams` accepts only `.example` FQDNs, and `firewall.UpdatePolicyParams.targets()` and `RuleQuery` name the demo firewall `fw-zh-01`. Changing them is a kind change in a release (ADR 0018 section 5, "Releases bring new kinds").

## The compiled request model (`vibesoar_connector_sdk.plan`)

The frozen types the compiler (CN-011) produces and the broker (CN-012) consumes: `Effect`, `Method`, `Template` (literal parts and placeholders with a `Filter` from a closed set), `RequestSpec`, `Envelope`, `Paging` with `PagingStrategy` (`none`, `next_link`, `skip_top`, `statement_chunks`, `taxii`), `RecordMapping` (JSON pointers, constants, `from`/`drop`), `IdempotencyCarriage`, `DryRunMode`, the action implementations (`RequestImplementation`, `ForEachImplementation`, `ScriptImplementation` with `uses`), `SourcePlan`, `ConnectorPlan`, `AuthSpec`, `Limits` and `CompiledDefinition`. Types and structural validation only: allowed placeholder roots, `segment` in paths, declared requests and params, next links, native dry runs, the limits as ceilings. The guardrail suite (CN-011) checks the rest.

### The `taxii` strategy (AN-030, ADR 0030 CT1)

A `taxii` request is a `GET` read with `mediaType: taxii` (`plan.MediaType`: the request sends and expects `application/taxii+json;version=2.1`; `json` stays out of the canonical form, so no existing definition changes its hash) whose envelope is TAXII's (`objects`, `next`) and whose query leaves `added_after`, `limit` and `next` to the broker (`TAXII_QUERY_KEYS`). The loop is pure code in `plan.py`, so every caller pages the same way:

```python
pager = TaxiiPager(
    added_after=cursor, limit=compiled.limits.page_size, max_pages=compiled.limits.max_pages
)
request = pager.first()
while request is not None:
    body, content_type, date_added_last = send(request.query())  # the broker's transport
    page = read_taxii_page(
        body, content_type=content_type, date_added_last=date_added_last, limit=request.limit
    )
    items.extend(page.objects)
    request = pager.after(page)
cursor = pager.cursor  # the newest X-TAXII-Date-Added-Last, never earlier than the start
```

- `read_taxii_page` refuses another media type or `version` (`charset` is accepted), a broken envelope, a page longer than `limit` or 500, and an unreadable `X-TAXII-Date-Added-Last`, each as `TaxiiPagingError` with a `TaxiiPagingRefusal` code.
- Only `more` ends the loop: a page shorter than `limit` with `more: true` goes on, and an empty page with `more: false` after a full page with `more: true` ends it (OpenCTI).
- `next` is sent back unchanged with the same `added_after`. Without a `next`, the next request starts after the page's `X-TAXII-Date-Added-Last`; with neither, or with the same `next` twice, it is `paging_stalled`. More than `max_pages` pages is `too_many_pages`.
- `added_after` is exclusive and rendered as `taxii_time()` (UTC, microseconds, `Z`).

`AuthScheme.BASIC` (RFC 7617, the slot's secret is `<user-id>:<password>`) joins `bearer`, which OpenCTI's service accounts use. The broker's side of both (sending the TAXII media type, keeping `X-TAXII-Date-Added-*`, the loop in `BrokerSession.collect`, a `BasicAuth`) is outside this folder: see the contract change of AN-030.
