# vibesoar-connector-sdk

The contract between KNOTS and every integrated product (Defender, FortiGate, AD, Entra ID, CyberArk, Tenable, ...): the connector interface, the action catalog, the approval gate, the secrets provider and the circuit breaker. Pure Python, no database and no queue, so the API, the worker and the mock connectors (VS-017) can all use it. The DB-backed action engine that executes runs lives in the worker, see [Action engine](#action-engine-worker).

```python
from vibesoar_connector_sdk import Connector, ActionSpec, ActionParams, ConnectorRegistry
```

## Implementing a connector

A connector is any class with these six async methods (`vibesoar_connector_sdk.Connector`, a `runtime_checkable` `Protocol`; no base class needed):

| Method | Returns | Purpose |
|---|---|---|
| `describe()` | `ConnectorDescription` | `id` (slug, for example `defender-endpoint`), `product`, `capabilities`, the `actions` it offers (`ActionSpec` list) and the `query_kinds` it answers |
| `health()` | `HealthReport` | Cheap liveness check: `state` (`ok`, `degraded`, `down`) and an optional `message` |
| `fetch_events(since)` | `list[ConnectorEvent]` | Alerts and events at or after `since` (time zone aware). `id` unique per connector, `entityIds` as `<kind>:<key>` |
| `fetch_inventory()` | `list[InventoryItem]` | Entities the product knows, for the entity graph |
| `query(kind, params)` | `QueryResult` | Read-only lookup, for example `device_timeline` with `{"deviceId": "device:laptop-zh-0412"}` |
| `execute(action_id, params, *, dry_run, idempotency_key)` | `ExecutionResult` | Run one catalog action, see below |

Rules for `execute`:

- `params` is an instance of the action's `params_model`, already validated. Narrow it with `isinstance`.
- With `dry_run=True`, change nothing and describe what would happen. The result must echo `dryRun` correctly; a connector that answers `dryRun=false` to a dry run is rejected.
- Pass `idempotency_key` on to the product where it supports one, so a repeated call after a worker crash does not act twice.
- Return `targets` (entity IDs touched) and free-form JSON `data`. Never put credentials in either.

Errors (in `vibesoar_connector_sdk.errors`):

| Raise | When | Effect |
|---|---|---|
| `ConnectorUnavailableError` | product down, 5xx, network error | retried with backoff, counts against the circuit breaker |
| `ConnectorTimeoutError` | you gave up waiting (the runner also enforces timeouts) | retried, counts |
| `RateLimitedError(msg, retry_after_seconds=...)` | 429 | retried, counts |
| `PermanentConnectorError` | the product refused (4xx, unknown device) | run fails, no retry, does **not** count against the breaker |
| anything else | a bug | treated as unavailable; only the exception type name is kept, never its message |

Credentials: take a `SecretsProvider` in your constructor and call `await secrets.get("<connector>/<name>")` when you need one. Never read environment variables or files for credentials yourself, never store them in the database (the `secrets_ref` table holds references only).

## Action catalog

```python
class IsolateParams(ActionParams):  # camelCase JSON, unknown fields rejected
    device_ids: list[EntityId] = Field(min_length=1)

    def targets(self) -> list[str]:  # counted against blast_radius_limit
        return list(self.device_ids)


ISOLATE = ActionSpec(
    id="endpoint.isolate",
    connector_id="defender-endpoint",
    capability=Capability.DETECTION,
    title="Isolate device",
    risk_class=RiskClass.HIGH,
    params_model=IsolateParams,
    supports_dry_run=True,
    blast_radius_limit=5,
    timeout_seconds=30,
)
```

- `spec.definition()` is the `vibesoar_contracts.actions.ActionDefinition` served by `GET /actions` (`paramsSchema` is the JSON Schema of the params model).
- `ActionCatalog` keeps action IDs unique across connectors. `spec.parse_params(raw)` raises `InvalidParamsError` with locations and messages only, never the rejected values.
- Use `NoParams` for actions without parameters.
- The specs of today's products are built from their **action kinds** (`vibesoar_connector_sdk.kinds`, ADR 0018): `ActionSpec.from_kind(kind, connector_id, *, risk_class=None, blast_radius_limit=None, timeout_seconds=None, implementation=None)` refuses a risk below the kind's floor, a blast radius or a timeout above its ceilings, and a content implementation of a tier-0 kind. See [`kinds/README.md`](src/vibesoar_connector_sdk/kinds/README.md), which also describes the compiled request model (`vibesoar_connector_sdk.plan`).

## Approval gate (NFR-05, NFR-16)

`plan_run(catalog, rule, ActionRunCreate)` validates a request and returns a `RunPlan` whose `initial_status` is `queued` or `waiting_for_approval`. It raises `UnknownActionError`, `InvalidParamsError` or `DryRunNotSupportedError`.

The rule is pluggable (`ApprovalRule` protocol: `requirement(spec, params, *, dry_run) -> ApprovalRequirement`). The local default `RiskClassApprovalRule` applies until the policy package (VS-011) supplies the bank's rules:

| Risk class | Approvals |
|---|---|
| `low`, `medium` | 0 |
| `high` | 1 |
| `critical` | 2 (different people) |
| unknown | 1 (fail closed) |

More distinct targets than `blast_radius_limit` need at least one approval. Dry runs never need approval.

## Secrets (NFR-08)

- `SecretsProvider` protocol: `async get(reference) -> SecretStr` and a `redactor`.
- `DevFileSecretsProvider(path)` reads `{"reference": "value"}` from `secrets/dev-secrets.json` (git-ignored; the worker reads `VIBESOAR_DEV_SECRETS_FILE`). It re-reads on each lookup, so rotation needs no restart. Errors name the reference only, never the file content.
- External providers (FT-060, `vibesoar_connector_sdk.secret_stores`), with the same interface:
  - `VaultKvSecretsProvider`: the Vault KV v2 HTTP API with AppRole (HashiCorp Vault, OpenBao). `<a>/<b>` is the key `<b>` of the KV secret `<prefix>/<a>` (`GET /v1/secret/data/knots/fortigate`, key `api-token`). The token is renewed after two thirds of its lease, a refused renewal or a `403` logs in again once.
  - `AzureKeyVaultSecretsProvider`: Key Vault `GET {vault}/secrets/<a>--<b>?api-version=7.4` with an Entra ID client credentials token (scope `https://vault.azure.net/.default`), refreshed five minutes before it expires and once on `401`.
  - Both: the bootstrap credential (role id and secret id, or the client secret) read from files on every login; a cache with a maximum age (`RemotePolicy.cache_seconds`, default 60 s, at most 900 s), so a new version is picked up without a restart; timeouts on every request; plain `http` only to local hosts; no proxy from the environment, no redirects; every answer validated with Pydantic; every value, credential and token registered with the redactor.
  - Errors: not found is `SecretNotFoundError`; `SecretAccessDeniedError` (login refused, `403`) is also a `PermanentConnectorError`; `SecretsProviderUnavailableError` (timeout, `5xx`, `429`, invalid answer) is also a `ConnectorUnavailableError`, so the runner retries it and a context section degrades. Both are `SecretNotFoundError`, so every caller that degrades on a missing secret degrades the same way. Messages carry the provider, the step, the status and at most a bounded error code.
  - `SecretsProviderConfig.from_env(os.environ)` and `build_secrets_provider(config, dev_secrets_file=...)`: the choice by `VIBESOAR_SECRETS_PROVIDER=file|vault|azure-key-vault` (default `file`, the file provider as before). The worker calls it through `vibesoar_worker.secrets_provider.connector_secrets(dev_secrets_file)`. Settings and operations: `docs/runbook.md` section 8.4. Mocks to test against: `vibesoar_connectors_mock.secret_stores`.
- Every value a provider hands out is registered with its `SecretRedactor`. The runner and the action engine redact results, query items, health messages, error messages and log fields with it, so even a connector that echoes its token cannot leak it into the database, logs or API responses. SDK errors are raised `from None`, so a traceback never prints the original message either.

## Runner, circuit breaker and context sections (NFR-12)

- `ConnectorRegistry.register(connector)` calls `describe()`, validates it and adds the actions to `registry.catalog`. `registry.runner(id)` and `registry.runner_for_action(action_id)` return the `ConnectorRunner`.
- Always call connectors through the runner: it applies the timeout (10 s, or `ActionSpec.timeout_seconds`), the circuit breaker, re-validates every returned model (`revalidate_instances="always"`, so `model_construct` cannot bypass it) and redacts.
- Lists (`fetch_events`, `fetch_inventory`) are validated per item: a malformed item is rejected and counted (`runner.rejected_count(operation)`, `runner.last_rejection` with locations and messages only) and the rest of the list is returned. A rejected item does not trip the circuit breaker, because the product answered; an answer that is not a list still raises `InvalidConnectorResponseError`. Detection (VS-020) adds the count to `PollReport.rejected`.
- `CircuitBreaker` per connector: opens after 5 consecutive failures, fails fast with `CircuitOpenError` without calling the product, lets one trial through after 30 s. `runner.status()` and `registry.statuses()` return `vibesoar_contracts.platform.ConnectorStatus` for `GET /connectors`: `circuit_open` while open, `degraded` after failures or in half-open, `down` if the last health check failed, else `ok`. Breaker state is per process.
- `fetch_context_section(kind, runner, fetch)` fills one `ContextSection`. Any failure gives a `degraded` section with a redacted message instead of an exception, so one connector outage never fails the other sections (used by enrichment, VS-021).

## HTTP transport (LV-010)

`vibesoar_connector_sdk.http.HttpTransport` is what a connector that talks HTTP uses, one per product host (share it between the connectors behind that host):

```python
transport = HttpTransport("https://edr.bank.example", secrets, service="edr")
body = await transport.request(
    "GET", "/api/machines", token_ref="edr/api-token", params={"top": "100"}
)
machines = parse_response(
    MachineList, body, service="edr"
)  # Pydantic, InvalidConnectorResponseError on mismatch
```

- **Auth**: the bearer token is fetched from the `SecretsProvider` (`token_ref`) on every request; the transport never stores it, and no message carries a URL, query string, header or token.
- **Timeouts** per attempt (`HttpPolicy.timeout_seconds`, 5 s, below the runner's 10 s) and for connecting (2 s).
- **Retries** (2, exponential backoff from 0.2 s) for 429, 500, 502, 503, 504 and network errors, only when the request is idempotent: `GET`, `DELETE`, or a request with `idempotency_key` (sent as `Idempotency-Key`, the same on every attempt). `Retry-After` is honoured up to 5 s; a longer one fails at once as `RateLimitedError`, so the action engine reschedules.
- **Host breaker**: counts only failures to reach the host (connection refused, connect timeout), so one failing or hanging product behind a shared host never opens the circuit for the others; that is the runner's per-connector breaker's job.
- **Limits**: 4 MiB per response (declared and streamed), JSON nesting depth 32, no redirects, no proxy from the environment.
- **Errors**: 4xx is `PermanentConnectorError`, 429 `RateLimitedError`, 504 `ConnectorTimeoutError`, other 5xx and network errors `ConnectorUnavailableError`, a bad body `InvalidConnectorResponseError`. The message is `<service>: HTTP <status>` plus, when the product's `{"error": {"code"}}` matches `^[A-Za-z0-9_.-]{1,64}$` (`ERROR_CODE_PATTERN`), ` (<code>)`. The product's error **message is never read** (LR-11): it may echo values, URLs or identifiers.
- **Health messages** (`ConnectorRunner.health`): the sanitized error for `down`, or the product's own message, always through the redactor, on one line and at most 300 characters.
- **TLS** (NFR-09, LR-10): `check_base_url` accepts plain `http` only for `localhost`, loopback literals (`127.0.0.1`, `::1`) and the service names in `HttpPolicy.plain_http_hosts` (default `{"mock-world"}`, the compose service; configure another one per transport). Numeric, hex and octal labels (`http://134744072`, `http://0x08080808`, `http://0177.0.0.1`), shortened IPv4 (`127.1`) and a trailing dot are refused; everything else needs `https`.
- **Trust** (AN-037, `vibesoar_connector_sdk.ca_bundle`): every transport, pinned or not, checks certificates against certifi's bundle plus the deployment's `VIBESOAR_CONNECTOR_CA_FILE` (a PEM bundle of the bank's CA certificates, `connector_ssl_context()`), never `SSL_CERT_FILE`, `SSL_CERT_DIR` or `REQUESTS_CA_BUNDLE`; hostname check and TLS 1.2 or later as before. The API's and the worker's settings read and check the file at start (`configure_connector_ca`) and refuse to start on a bad one with a reason code (`ConnectorCaRefusal`: unreadable, too large, a private key, malformed, no certificate, not a CA, not valid now); a process that never configured it reads the variable on its first transport with the same checks. Tests call `reset_connector_ca()`. AN-052: `write_child_ca(directory)` writes the checked certificates (PEM only) into a child process's private directory and answers the child's `VIBESOAR_CONNECTOR_CA_FILE` naming that copy (the worker's scenario children), so a child trusts exactly the parent's checked set; `connector_ca_readiness()` gives `/readyz` the fingerprints and the reason code when the configured file fails its checks now (never raises, never the path). The operator's side: `docs/runbook.md` section 15.

The mock world's clients (`vibesoar_connectors_mock.remote`) are built on it.

## Testing helpers

`vibesoar_connector_sdk.testing.FakeConnector` is a programmable in-memory connector (`fail_with`, `fail_times`, `delay_seconds`, `leak_secret`) that records every call. It offers one action per risk class (`<area>.collect_logs`, `.isolate_device` with blast radius 5, `.disable_account`, `.wipe_device`). It is not a product mock; those are in `vibesoar_connectors_mock`.

## Action engine (worker)

`apps/worker/src/vibesoar_worker/actions/` executes runs through Procrastinate.

```
request ─► waiting_for_approval ─approve(s)─► queued ─► running ─► succeeded
              └─reject─► rejected              ▲          ├─► failed (permanent, or last attempt)
request (no approval needed) ──────────────────┘          └─ transient error ─► queued (retry)
```

- `ActionService.request_run(ticket_id, ActionRunCreate, requested_by=...)` runs `plan_run`, inserts `action_runs` with `ON CONFLICT (idempotency_key) DO NOTHING`, creates one `approvals` row per required step and writes an `action_run.requested` outbox event. The same key again returns the existing run (`created=False`); the same key with a different action, ticket, requester, params or dry-run flag raises `IdempotencyConflictError`.
- `ActionService.decide(run_id, approver_id=..., decision=...)` records one approval step. The requester can never approve, and one person cannot approve two steps (`FourEyesViolationError`). The last approval queues the run; a rejection ends it.
- Task `vibesoar.actions.execute_run` (queue `actions`, payload `{"run_id": "<uuid>"}`, validated) claims the run with a single `UPDATE … WHERE status = 'queued'`, so however often a job is delivered the connector is called at most once per run. Transient errors retry up to 4 times with exponential backoff (2, 4, 8, 16 s), then the run fails. Deferral uses the queueing lock `action-run:<id>`, so at most one job waits per run.
- Every state change writes one outbox event (`action_run.requested`, `.approval_recorded`, `.approved`, `.rejected`, `.succeeded`, `.failed`) with `ticketId`, `actionId`, `status`, `dryRun` and `targets`, for the activity and audit writers, plus `verb`, `object` (the action title, "a dry run of …", the approval step) and `via` (the connector id) so the activity note reads "A. Vogel requested approval for Isolate device via Defender Endpoint".
- Wiring: `vibesoar_worker.actions.runtime.add_connector_factory(lambda secrets: MyConnector(secrets))` registers a connector for the worker process; the service is built lazily on the first job. Tests call `runtime.configure(service)`.
