# vibesoar-connectors-mock

In-memory stand-ins for the products KNOTS integrates in the demo, a scenario engine that replays the `SEC-INC-48213` timeline into them, and failure injection for resilience tests. Every mock implements the SDK `Connector` protocol exactly (see `packages/connector-sdk/README.md`), so the worker, enrichment and the tests use them through the same `ConnectorRegistry` and runners as real connectors. No mock opens a network connection (NFR-01, NFR-02); all data is fictional (`.example` domains, documentation IP ranges, documentation MAC addresses, made-up people).

```python
from vibesoar_connectors_mock import build_suite, run_scenario, FailureMode

suite = build_suite()  # every mock, demo baseline loaded
registry = ConnectorRegistry()
await suite.register(registry)  # or registry.register(suite.tenable)
result = await run_scenario("sec-inc-48213", suite=suite)
```

## Mocks

| Connector id | Product | Actions | Query kinds |
|---|---|---|---|
| `defender-endpoint` | Microsoft Defender for Endpoint | `endpoint.isolate` (high, blast 5), `endpoint.release_isolation`, `endpoint.live_response`, `endpoint.block_ioc` | `device`, `device_timeline`, `alerts`, `machine_actions`, `indicators` |
| `defender-office` | Microsoft Defender for Office 365 | `mail.purge` (blast 50), `mail.block_sender` | `message`, `messages_by_sender`, `messages_by_recipient` |
| `fortigate` | Fortinet FortiGate (`fw-zh-01`) | `firewall.push_object` (a network's target is its address, `ip:192.0.2.128`), `firewall.update_policy` (sources, destinations, services, status of one policy), `firewall.block_ip` (refuses internal ranges) | `policy`, `policies_matching`, `traffic_log`, `address_objects` |
| `fortinac` | Fortinet FortiNAC | `nac.quarantine`, `nac.release` | `host` |
| `active-directory` | Microsoft Active Directory | `directory.reset_password`, `directory.disable_account`, `directory.add_group_member`, `directory.remove_group_member` | `user`, `user_groups`, `group_members` |
| `entra-id` | Microsoft Entra ID | `entra.revoke_sessions`, `entra.require_mfa_reregistration`, `entra.confirm_compromised`, `entra.add_group_member`, `entra.remove_group_member` | `user`, `risky_user`, `sign_ins` |
| `entra-pim` | Microsoft Entra PIM | `pim.activate_role` (checks eligibility, max duration, records the ticket; optional `directoryScopeId` `/devices/<machineId>`, echoed in the assignment, `/` when omitted), `pim.deactivate_role` (optional `directoryScopeId`) | `eligible_roles`, `active_assignments` |
| `cyberark` | CyberArk PAM | `pam.checkout_account` (exclusive, never returns a password), `pam.checkin_account`, `pam.start_recorded_session` (returns `recordingRef`), `pam.terminate_session` | `accounts`, `sessions` |
| `tenable` | Tenable Vulnerability Management | `vuln.start_scan` | `asset_vulnerabilities`, `scan` |
| `anyrun` | ANY.RUN sandbox | `sandbox.submit_file` | `analysis` |
| `threat-intel` | Threat intelligence platform | none (read only) | `indicator` |
| `citrix` | Citrix Virtual Apps and Desktops | `citrix.logoff_session` | `sessions` |
| `servicenow-cmdb` | ServiceNow CMDB (KN-012) | none (read only) | `services`, `service_instances`, `hosts` (paged with `offset`/`limit`, at most 200) |

`servicenow-cmdb` (`servicenow_cmdb.py`) holds 17 services (`AA-<4 digits>`, ServiceNow fields such as `busines_criticality` and `owned_by`), 48 service instances (`AT-<4 digits>`; the PROD instance of `AA-<n>` is `AT-<n+1>`, TEST `AT-<n+2>`, DEV `AT-<n+3>`) and 121 hosts in Zurich, Geneva and the Luxembourg subsidiary. `LAPTOP-ZH-0412` belongs to Client Workplace PROD (`AT-1043`, owner Nadia Ammann), `FS-ZH01` to Finance File Services PROD (`AT-1108`, owner R. Huber). Clients use 192.0.2.0/24, servers 198.51.100.0/24. `move_host` and `set_owner` edit the CMDB for tests and the simulator.

Behaviour shared by all mocks (`base.MockConnector`):

- Payloads use the product's field names (`computerDnsName`, `isolationState`, `policyid`, `sAMAccountName`, `signInSessionsValidFromDateTime`, ...). Firewall rules carry `provenance` (`requestTicketId`, owners, reason), group memberships carry `grantedByRequestId`.
- Query parameters are validated with Pydantic; a bad parameter is `PermanentConnectorError("HTTP 400 ...")`, an unknown entity or query kind `HTTP 404`.
- `execute` honours `dry_run` (changes nothing, describes what would happen) and the idempotency key: the same key and params return the first result without acting again; the same key with other params is `HTTP 409`.
- Results and payloads are copies; callers cannot mutate mock state.
- If built with a `SecretsProvider`, each call fetches `<connector-id>/api-token` like a real connector would. The value is never stored or returned.
- `snapshot()` returns the mutable state, so tests can prove a dry run changed nothing.
- `examples.EXAMPLE_ACTION_PARAMS` and `examples.EXAMPLE_QUERIES` hold valid params for every action and query; useful as demo defaults.

## Failure injection

```python
suite.tenable.inject_failure(FailureMode.SERVER_ERROR)  # every call, until cleared
suite.entra_id.inject_failure(FailureMode.RATE_LIMIT, times=2, retry_after_seconds=10)
suite.defender_endpoint.inject_failure(FailureMode.TIMEOUT, operations=frozenset({"execute"}))
suite.tenable.clear_failure()
```

| Mode | Raised | SDK effect |
|---|---|---|
| `timeout` | hangs `hang_seconds` (default 60), then `ConnectorTimeoutError` | the runner's timeout usually fires first; retried |
| `server_error` | `ConnectorUnavailableError("HTTP 500 ...")` | retried, counts against the breaker |
| `rate_limit` | `RateLimitedError` with `retry_after_seconds` | retried |
| `unreachable` | `ConnectorUnavailableError("connection refused")` | as 500; use it to switch a mock off |

`operations` limits the failure to some of `health`, `fetch_events`, `fetch_inventory`, `query`, `execute`. `describe` never fails, so registration always works.

## Declared rate limits (NB-094)

`rate_limits.py`: the mocks enforce the limits the capability folders declare (`capability.yaml` `sources.<id>.rateLimits`) as a real tenant does. `declared_limits()` maps each budget to the mock's reads (the events and inventory requests of the role's block in `connectors/<id>/connector.yaml`, and the query kinds); `enforce_declared_limits(mocks, role=...)` gives each mock its `RateLimiter`. A read over a window raises `RateLimitedError` with the whole seconds until it fits (the mock world answers `429` with `Retry-After`); the refused call is not counted.

```python
enforce_declared_limits(suite.all(), role="connector", clock=clock)  # tests: their own clock
```

`build_suite()` and `build_sources()` enforce them only with `VIBESOAR_MOCK_WORLD_RATE_LIMITS=declared` (directories `VIBESOAR_NOTEBOOKS_BASELINE_DIR`, `VIBESOAR_CONNECTOR_BASELINE_DIR`, by default the repository's); unset or `off`, every call is answered, as the in-process tests expect.

## Secret stores (FT-060)

`vibesoar_connectors_mock.secret_stores` holds the stores the external secrets providers of the SDK (`vibesoar_connector_sdk.secret_stores`) are tested against. They are plain ASGI apps (no web framework): tests drive them with `httpx.ASGITransport`, and `PrefixRouter({"/entra": ..., "/keyvault": ...})` mounts them side by side. They hold everything in memory, take a clock that tests drive, and log nothing.

| Mock | API (modelled on the public documentation) | Faults |
|---|---|---|
| `FakeVault` | Vault / OpenBao: `GET /v1/sys/health`, `POST /v1/auth/approle/login`, `POST /v1/auth/token/renew-self` (lease capped by `token_max_ttl`), `GET` and `POST /v1/<mount>/data/<path>` (KV v2, versions, soft delete). Policies are path globs with capabilities (`VaultPolicy("secret/data/knots/*")`); `403 {"errors": ["permission denied"]}` without a valid token or capability | `sealed` (503), `server_error`, `rate_limit` (429), `hang` |
| `FakeEntraTokenIssuer` | Entra ID `POST /{tenant}/oauth2/v2.0/token`, client credentials, scope `https://vault.azure.net/.default` only; `invalid_request`, `unsupported_grant_type`, `unauthorized_client`, `invalid_client` (401), `invalid_scope` with `AADSTS` descriptions | `expire_tokens()` |
| `FakeKeyVault` | Key Vault `GET /secrets/{name}[/{version}]` and `PUT /secrets/{name}` with `api-version`; `401 Unauthorized` with `WWW-Authenticate`, `403 Forbidden` / `AccessDenied` (no `get` or `set` in the access policy) or `SecretDisabled`, `404 SecretNotFound`, `400 BadParameter` | `throttled` (429), `server_error`, `hang` |

```python
vault = FakeVault(clock=clock)
role_id, secret_id = vault.add_approle("knots-worker", (VaultPolicy("secret/data/knots/*"),))
vault.put("knots/fortigate", {"api-token": "fake-..."})
transport = httpx.ASGITransport(app=vault.app)
```

`python -m vibesoar_connectors_mock.secret_stores.seed vault --from secrets/dev-secrets.json --addr <url> --token-file <file>` (or `key-vault --vault-url <url> --access-token-file <file>`) writes the development tokens into a store over its own API: one KV v2 version per connector path, or one Key Vault secret per reference. It works against the mock, OpenBao and HashiCorp Vault alike and prints counts only. Serving the mocks in the demo stack (or OpenBao instead) is FT-060's second step, after stop point 3.

## Scenario simulator

```sh
uv run vs-sim list
uv run vs-sim scenario sec-inc-48213                    # instant replay, JSON on stdout
uv run vs-sim scenario sec-inc-48213 --speed 60         # 60x real time (21 minutes in 21 s)
uv run vs-sim scenario sec-inc-48213 --out result.json --start 2026-10-27T07:31:00+00:00
uv run vs-sim scenario sec-inc-48213 --fail tenable=server_error --fail citrix=timeout
```

The `sec-inc-48213` timeline (offsets from the start):

| Offset | Connector | Step |
|---|---|---|
| 00:00 | defender-office | Phishing mail with `Rechnung_2026-10.zip` delivered to jmeier (00:40 also to msteiner) |
| 06:10 | defender-endpoint | ZIP opened with vulnerable 7-Zip 24.07 (CVE-2025-0411), EXE extracted without Mark-of-the-Web |
| 06:25 / 06:40 | defender-endpoint | Credential stealer starts, reads the browser credential store |
| 07:05 / 07:06 | fortigate, defender-endpoint | Laptop to proxy (rule #12), proxy to C2 `203.0.113.47` (rule #40) |
| 07:30 | fortigate | SMB from LAPTOP-ZH-0412 to FS-ZH01 allowed by rule #88 (`FW-REQ-31402`) |
| 08:00 | defender-endpoint | Defender alert `da638662145103912345_1827364591` (high) |
| 08:45 | defender-endpoint | Defender automatically isolates LAPTOP-ZH-0412 |
| 09:30 | anyrun | Sandbox verdict for the ZIP: malicious |
| 21:00 | entra-id | Risky sign-in attempt for jmeier from `203.0.113.88` |

Without `--start`, the replay is dated so that it ends now; no event lies in the future. `--speed 0` (default) replays instantly, otherwise the engine sleeps `gap / speed` between steps.

After the replay the engine registers the mocks in a fresh `ConnectorRegistry` and reads everything back through the SDK runners (`health`, `fetch_events(start)`, `fetch_inventory`). The result (`ScenarioResult`, camelCase JSON) contains the Defender `alert`, the events per connector, the merged `entities` (contract `Entity`, with all `sources`), the scenario's `edges` (contract `Edge`), the connector statuses and the list of `degraded` connectors. A failing mock only degrades its own output. The exit code is 1 if the Defender alert is missing.

The simulator does not create tickets: VS-020 polls `defender-endpoint` and turns the alert into `SEC-INC-48213`. The JSON output is what a seed or an integration test can upsert into the entity graph. A suite replays a scenario once; replaying into the same suite again is refused (duplicate event IDs).

## The demo seed's world

`build_demo_suite(secrets=...)` builds all twelve mocks and applies every seeded scenario at its seeded time (`SEEDED_STARTS`: SEC-INC-48213 began at 2026-10-27 07:31 UTC, so the alert is at 07:39, the seed's `discoveredAt`). The API (`vibesoar_api.demo`) and the worker (`vibesoar_worker.demo`) use it in mock mode, so both hold the same state for the seeded incident: mails in both mailboxes, the flows on rules #12, #40 and #88, the isolated laptop, the sandbox verdict and the risky sign-in. `SEEDED_ALERTS` maps the seeded Defender alert to `SEC-INC-48213`; detection treats it as a duplicate while that ticket exists. A worker test checks the timeline against the seed.

## Story hooks (LV-011)

The story catalog (`packages/demo-stories`) plants every demo incident into the mocks through simulation hooks. Each one only adds (the baseline is never changed), is idempotent (it returns `False` when the object is already there, so stories that share a host or a person add it once) and keeps state per instance, so two suites never share data:

| Mock | Hooks |
|---|---|
| `defender-endpoint` | `add_machine(device, machine_id=, name=, ip=, os_platform=, group=, user=, domain=, tags=, exposure=)`; `raise_alert(..., publish=False)` puts an alert in the machine's list without publishing it (KNOTS ingests it through Defender XDR, so the VS-020 poll does not open a second case); `auto_isolate(..., event_id=)` |
| `fortinac` | `add_host(device, name=, ip=, mac=, switch=, port=, vlan=, user=, zone_id=, ...)`; a new VLAN's zone goes to the instance's `zones_by_vlan` |
| `tenable` | `add_asset(device, asset)`, `add_finding(device, finding)` (the same plugin once); assets and findings are per instance now (`ASSETS`, `FINDINGS` stay the baseline) |
| `fortigate` | `add_address(name, subnet, comment)`, `add_policy(policy_id, name=, ..., provenance=, zone_id=, status=, hit_count=)`; services `RDP` and `DNS` are known for matching |
| `active-directory` | `add_user(login, display_name, department, title, office=)`, `add_group`, `add_membership(login, group, request)` (`None`: orphaned), `add_share(...)` with an ACL; users and groups are per instance (`users`, `groups`) |
| `entra-id` | `add_user(login, display_name, department, title)`; users per instance |
| `defender-office` | `add_message(event_id, message_id, at, message, location=, entity_ids=)`: any mail in the product's shape |
| `anyrun` | `add_report(event_id, sha256, at, report, entity_ids)` |



```sh
uv run vs-sim dev-secrets                                 # or: make dev-secrets (part of make setup)
uv run vs-sim dev-secrets --file /run/vibesoar/secrets/dev-secrets.json
```

Each mock asks its secrets provider for `<connector id>/api-token` on every call. The command adds a random token (`secrets.token_urlsafe(32)`) for each mock that has none to the git-ignored development file (default `$VIBESOAR_DEV_SECRETS_FILE` or `secrets/dev-secrets.json`), keeps all other entries, writes atomically with mode 0600 (directory 0700) and never prints a value. The tokens are local only and protect nothing but the mocks. The same command adds KNOTS's own local keys once (`LOCAL_KEY_REFS`; AN-026: `insider/subject-key`, the HMAC key of an insider case's subject, which the API reads through its `file` provider): random per stack, never rotated by a rerun, never printed. The compose init service `dev-secrets` runs it on every stack, the homelab's included, so each stack draws its own key.

## Over HTTP: `remote` (LV-010)

The same mocks are served over HTTP by the `mock-world` service (`apps/mockworld`), and `vibesoar_connectors_mock.remote` holds its admin client and how its products are reached. Importing `vibesoar_connectors_mock` does not import `remote`; the in-process mocks stay free of network code.

**Since the cut-over (ADR 0018 section 9, step 6; CN-021)** KNOTS calls the content products through their connector definitions only: the hand-written client half (`RemoteConnector`'s paging, envelopes and record decoding for every product) is deleted, and the golden wire log (`tests/remote/golden/`, recorded against the old client, which `tests/remote/reference_client.py` keeps verbatim for the equivalence module) stays as the record that nothing changed. KNOTS's processes load the active versions from the database (`vibesoar_worker.connectors`, `vibesoar_api.connector_runtime`).

```python
from vibesoar_connectors_mock.remote import (
    WorldAdmin,
    InjectEvent,
    connect_suite,
    connect_sources,
    world_transport,
)

transport = world_transport("http://127.0.0.1:8010", secrets)  # egress: exactly this host
suite = connect_suite(transport)  # the thirteen products (tenant "prod")
sources = connect_sources(transport)  # the eight signal sources; register them separately
```

- `connect_suite` and `connect_sources` build each content product from its **shipped baseline definition** (`VIBESOAR_CONNECTOR_BASELINE_DIR`, default `connectors/` of the repository, which stays as the base of the notebooks until NB-090; `BaselineUnavailableError` without it) as a `DeclarativeConnector` on the given transport (`content_connector`), and the products that stay code (K3) as `RemoteConnector`. They serve the mock world's own admin (TEST tenants, flow scenarios) and tests; they never read the database. `connect_code` gives the code connectors alone.
- `RemoteConnector` is the code client of `cyberark`, `entra-pim` and `portal` only (it refuses any other product). `describe()` is answered locally from the mock class, so registration works while the world is down; only the calls degrade (NFR-12). Every client authenticates with `<connector id>/api-token`, like the in-process mock, and sends the tenant in `X-Mock-World-Tenant`.
- `world_transport` is egress-checked for exactly the mock world's host (CG2), so a definition's broker can run on it.
- `WorldAdmin(url, admin_secrets, connector_secrets=None)` drives the admin API with `mock-world/admin-token` (from its own file, `ADMIN_SECRETS_FILE`, never the connectors'): `create_tenant`, `tenants`, `delete_tenant`, `inject`, `plant`, `planters`, `reset`. `create_tenant` keeps the tenant's own product tokens from the answer in the client (`TenantSecrets`, in memory) and returns a `TenantInfo` without them; `suite(tenant)` / `sources(tenant)` read that tenant with them. Reading PROD needs `connector_secrets` (the connector tokens); a tenant this client did not create is a `ValueError`. `for_scenarios()` gives the same client with `mock-world/scenario-token`, which creates TEST tenants and reaches only those, never PROD (LR-6). Mutations are never retried.
- With `VIBESOAR_DEMO_CONNECTORS=http` (`make dev` and compose) the worker and the API reach the products through their connector loaders (the active versions); `mock` keeps the in-process suite.

## Exabeam New-Scale (FT-021)

`vibesoar_connectors_mock.exabeam` is the external UEBA product whose risk score KNOTS shows as a second, named score next to KNOTS Simple UEBA's (never blended). It models a bank's Exabeam tenant as Exabeam's public API reference documents it (developers.exabeam.com, OpenAPI 3.0.1 of each operation; `docs/api-keys` for tokens and rate limits), in Exabeam's own shapes:

| Route (under `/exabeam` in the mock world) | Exabeam operation | What the mock does |
| --- | --- | --- |
| `POST /auth/v1/token` (and `/tenants/<tenant>/auth/v1/token`) | `get-access-token` | a JSON grant (`client_id`, `client_secret`, `grant_type: client_credentials`), a bearer token for 4 hours; `400`/`401` as `{error, error_description}` |
| `POST /threat-center/v1/search/alerts` | `threat-center-search-alerts` | `SearchDetails` (`filter`, `fields`, `startTime`, `endTime` required, `limit` default 3000, `orderBy`); `SearchResultDetails` (`rows`, `totalRows`, times) |
| `GET /threat-center/v1/alerts/{alertId}` | `threat-center-get-alert-by-id` | one `AlertDto` with its `rules` (the anomalies behind `riskScore`) |
| `GET /threat-center/v1/threat-timeline/alerts/{id}` | `threat-center-get-threat-timeline-by-alert-id` | `offset`/`limit` paging with `paging.next` |
| `GET /health-consumption/v1/health/appStatus` | `health-consumption-app-status` | daily uptime per application, up to yesterday |

- **Rate limits** as published: the authentication API 50 requests in 5 minutes, the public APIs 100 in 1 minute, each per client source address; over a window `429` with `Retry-After`.
- **Where the reference is silent** the mock is strict and says so in its docstring: the filter grammar (`<field>:<value>` terms joined by ` AND `; the reference's one example is `caseId:null`), the window (by `creationTimestamp`), `totalRows` (the rows returned), times with an offset (`Z`).
- **Data**: the demo people only. jmeier's Multiple Anomalies of SEC-INC-48213 (61: a failed sign-in from `203.0.113.88`, the first connection to `update-check.example` through the proxy, the stealer on her own laptop), rhuber's abnormal file share access (35), msteiner's first access to the firewall (12), and an alert grouped by the laptop, which is nobody's user score.
- **In the mock world** (`apps/mockworld`): the guard hands `/exabeam/*` to `ExabeamService.handle` (its own token route and bearer checks per tenant, the TEST tenant's own API key secret, faults, injection of alerts for canaries). The connector definition is `connectors/exabeam/`, the notebooks `capabilities/ueba/bronze-exabeam.ipynb` and `silver-exabeam.ipynb`; the wire log is `tests/remote/golden/wire-exabeam-2026-11.jsonl` (`tests/remote/test_exabeam_wire.py`), CN-013's stays frozen.

## Tests

`packages/connectors-mock/tests` covers the protocol and registration of all mocks, every action (dry run changes nothing, real run changes state, idempotency, conflicts), every query, invalid params, failure injection with the runner and circuit breaker, the scenario and CLI (including the installed `vs-sim` script), that no socket is opened outside localhost during the full scenario, and that all data is fictional.

## Demo people (aligned with the VS-041 seed)

`demo.USERS` follows `vibesoar_db.seed.demo`, which wins on conflicts: Jana Meier (`jmeier`, Finance ZH, Accountant) is the victim, with AD groups `gg-zh-office-users`, `gg-zh-finance` and `gg-fs-zh01-finance-rw` granted by `ACC-REQ-27760`, `ACC-REQ-29815` and `ACC-REQ-30551`. R. Keller (`rkeller`) is SOC L2, A. Vogel (`avogel`) SOC L1, M. Steiner (`msteiner`) Network Security and R. Huber (`rhuber`) Finance ZH, business owner of the Finance share and of rule #88 (technical owner group `network-security`, created by `FW-REQ-31402`).
