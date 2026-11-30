# The broker and the declarative connector (`vibesoar_connector_sdk.broker`)

ADR 0018 section 4, issue CN-012. A connector definition (content, compiled by CN-011 into `plan.CompiledDefinition`) can ask for nothing but its own **named requests**. The broker (code) turns each into one HTTP call for one connector instance and enforces the guardrails CG1 to CG7 and CG12 to CG14 on every call. `DeclarativeConnector` implements the `Connector` protocol on a definition and its broker. Nothing uses either yet: CN-014's loader builds them, CN-021 does the cut-over. No byte that a connector sends today has changed.

## Modules

| Module | What |
| --- | --- |
| `broker.py` | `RequestBroker` (one per instance), `BrokerSession` (one read or one action run), `write_budget`, `run_marks` |
| `egress.py` | `EgressPolicy`: the deployment's allowlist and the denied ranges (CG2, K10) |
| `instance.py` | `ConnectorInstance`, `OAuthClient`: where a product runs (configuration, never content) |
| `auth.py` | the closed set of schemes: `bearer`, `api_key_header`, `oauth2_client_credentials`, `basic` (CG1) |
| `render.py` | template rendering with the closed filter set, the path, header and input checks (CG3, CG4) |
| `paging.py` | envelopes and the paging strategies `none`, `next_link`, `skip_top`, `statement_chunks` (CG3, CG5, CG8) |
| `mapping.py` | the mapping engine: JSON pointers, constants, `{ from, drop }` (CG8) |
| `declarative.py` | `DeclarativeConnector` |
| `channel.py` | `BrokerChannel`, the server side of a sandboxed script's channel (CG15, CN-023) |
| `seal.py` | `Sealer`, the `SealSink` protocol and the sealed set: every fetched item sealed before anything is returned (ND3, NB-012) |
| `refusals.py` | `BrokerRefusal` (the closed catalog of codes), `BrokerRefusedError`, `BrokerResponseError` |

## How to build one

```python
from vibesoar_connector_sdk.broker import (
    ConnectorInstance,
    DeclarativeConnector,
    EgressPolicy,
    RequestBroker,
)
from vibesoar_connector_sdk.http import HttpTransport

egress = EgressPolicy.from_env()  # refuses to build in production without an allowlist
instance = ConnectorInstance(
    connector_id="defender-xdr",
    base_url="http://mock-world:8010",
    attributes={"tenant": "prod"},
    secret_refs={"api-token": "defender-xdr/api-token"},
)
transport = HttpTransport(instance.base_url, secrets, service="mock-world", egress=egress)
broker = RequestBroker(instance, compiled, secrets, transport, proven=frozenset({"query"}))
connector = DeclarativeConnector(compiled, broker)  # register it like any connector
```

- `transport` must carry an egress guard (`egress=`); a transport without one, or built for another base URL, is refused (`egress_denied`). Without an injected test transport, `HttpTransport(egress=...)` pins every connection (below).
- `proven` names the requests whose purity proof passed for this version: every non-`GET` read and every request a `native` dry run uses (CG7, K6). The proof is CN-022's. The shipped baseline needs it for its `POST /query/{kind}` and `POST /actions/{id}` requests (K6), so CN-014 passes those names for the baseline.
- `read_only=True` is a shadow's or a candidate's broker (CN-021): it never sends a write.
- `role=` picks `source`, `connector` or `both` for a definition with both blocks (`defender-office` is registered twice today, once per registry). `describe` offers actions and queries for `connector` and `both`. `fetch_events` and `fetch_inventory` read the `source` block for `source`, the `connector` block for `connector` (an action product's own events and inventory at its base path), and for `both` the `source` block first.
- `run_marks(testing=True)` around the runner's call marks a canary or scenario run; the broker then refuses every write (CG14). The `Connector` protocol has no parameter for it, and the runner stays unchanged.

## The checks, each with its code

| Check | Guardrail | Code |
| --- | --- | --- |
| The instance is stopped (K18) | | `instance_stopped` |
| The base URL, the token URL or a resolved address is not allowed | CG2 | `egress_denied` |
| The slot is not mapped, or the provider has no such reference | CG1 | `secret_unavailable` |
| The request is not declared, or not in a script's `uses` | | `unknown_request` |
| The operation, action or query is not in the definition | | `not_offered` |
| An unknown or tier-0 kind, a widened risk class, blast radius or timeout, a list read without an envelope, a script outside the sandbox | CG10, CG18, CG19 | `definition_unsupported` |
| A rendered path leaves the base path, or carries `..`, `.`, `//`, `\`, `%2e`, `%2f`, `%5c`, `%25`, `@`, `?`, `#`, a scheme, a control character or a non-ASCII character | CG3 | `path_refused` |
| A header outside `X-…` (never `X-Forwarded-*`), `Accept` and `Content-Type` from their allowlist; a value with a control character; a content header that names the idempotency header | CG4 | `header_refused` |
| A placeholder without a value of its type, a filter that does not apply, a script param that is not declared or fails its type, pattern or length | CG4 | `input_refused` |
| Params that are not the kind's model (actions) or do not validate against it (queries) | CG10 | `params_refused` |
| A write in a read (`health`, `fetch_*`, `query`), a dry run, a preview or a read-only broker | CG7 | `write_in_read_mode` |
| A non-`GET` read, or a `native` dry run, without the purity proof | CG7 | `read_not_proven` |
| The write after `len(set(targets)) × writesPerTarget` in one run | CG12 | `write_budget_exceeded` |
| A write in a run marked `testing` | CG14 | `testing_dry_run_only` |
| A next link to another origin or path, or with a key outside `keep` | CG3 | `next_link_refused` |
| More pages than `limits.maxPages` | CG5 | `too_many_pages` |
| The answer is not the declared envelope | CG8 | `envelope_invalid` |
| A record that does not map, or an item that fails the query kind's result model | CG8 | `record_invalid` |

`BrokerRefusedError` (a `PermanentConnectorError`: nothing was sent, the breaker is not touched) carries the request-side codes; `BrokerResponseError` (an `InvalidConnectorResponseError`) the answer-side ones. Both carry `.code`; their messages name the connector, the request and the code, never a value.

## Egress and pinning (CG2)

- `VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`: comma-separated host names, `.suffix` entries (any name below, at least two labels) and CIDRs. Required unless `VIBESOAR_ENVIRONMENT` is set to something other than `production`; unset is production. Outside production without it, the demo default is `mock-world`, `localhost`, `127.0.0.0/8` and `::1/128`.
- `VIBESOAR_CONNECTOR_EGRESS_DENIED`: the CIDRs of the KNOTS service networks (the database, Keycloak, the API).
- Built-in denied ranges: loopback, link-local (including `169.254.169.254`), unspecified, multicast, reserved, IPv6 unique local (including `fd00:ec2::254`). A listed CIDR overrides them; an IPv4-mapped IPv6 address is checked as its IPv4 address.
- The base URL's host (and the OAuth token URL's) must be a listed name, below a listed suffix, or an address literal inside a listed network. `check_base_url` still requires TLS outside loopback and `plain_http_hosts`.
- **Pinning** (`http.PinnedTransport`, `PinnedNetworkBackend`): for every new connection the host is checked, resolved once, **every** address is checked (one denied address denies the host), the socket is opened to a checked address and never to the name, and the peer address is checked again after the connect. TLS still verifies the certificate against the host name. No redirects, no proxy from the environment.

## The auth schemes (CG1)

Content names a scheme and a slot; the instance maps the slot to a secret reference; the scheme resolves it through the `SecretsProvider` on every attempt and attaches it through the transport's new auth hook (`http.RequestAuth`). The value never reaches content, a script, the channel, a log or an error.

- `bearer`: `Authorization: Bearer <value>`, byte for byte today's header.
- `basic` (AN-030, TAXII 2.1's suggested scheme): the slot's value is `<user-id>:<password>`, sent as `Authorization: Basic <base64>`; a value without a colon, an empty user-id or a control character is `secret_unavailable`.
- `api_key_header`: `<X-header>: <value>`; never in a URL, never a non-`X-` header.
- `oauth2_client_credentials`: the slot is the client secret; the token is fetched from the instance's token URL (`client_secret_post`, as a form, or as a JSON object where the instance's `OAuthClient.grant_encoding` is `json`: Exabeam documents only that, FT-021; on the allowlist, pinned, no redirects, at most 64 KiB), kept as a `SecretStr` in memory only, registered with the redactor, renewed 30 s before it expires and dropped on a 401.

Every answer is redacted before a mapping, a script or the caller sees it, and every error message is redacted and raised **outside** the handler, so the product's own error (which may echo the token in its error code) is not kept as the exception's context either. No broker object shows a credential or a reference in its `repr`.

## Paging and mapping

- `none`: one request. `next_link`: the link must be relative to the base URL, or absolute on the same origin (scheme, host, port), on the first request's path, with only the `keep` keys; only its checked query is sent, the path stays the broker's. `skip_top`: the skip parameter advances by the page size until a page is short. `limits.pageSize` is `page.size`; `limits.maxPages` stops the loop.
- `statement_chunks` (LY-032, a SQL Statement Execution API): the request holds **named statements** (`RequestSpec.statements`); the broker writes the chosen one's fixed text and its parameters (`{"name", "value", "type"}`, each value rendered as text from the inputs) into the body as `statement` and `parameters`, which content can never set. `params.templateId` picks the statement (`not_offered` for another name); a statement with an `entityKind` refuses an `entityId` of another kind (`input_refused`). The first answer must be `SUCCEEDED` with a manifest of lowercase column names; its rows (`result.data_array`) become records keyed by those names (`envelope_invalid` otherwise). Each next chunk is fetched by `GET <request path>/<statement id>/result/chunks/<n>`: the answer's link must name exactly that path (relative, origin-absolute or on the same origin, no query, no fragment; `next_link_refused`), and the broker sends its own path, never the link. `manifest.truncated` is `truncated`; `limits.maxPages` stops the loop.
- `taxii` (AN-030, ADR 0030 CT1): a `GET` with `mediaType: taxii`. The broker sends `Accept: application/taxii+json;version=2.1`, keeps only `X-TAXII-Date-Added-First` and `-Last` of the answer, and refuses a success answer of another type or `version` (`envelope_invalid`, detail `media_type_refused`; `charset` is accepted). `plan.TaxiiPager` drives the loop: `added_after` from the inputs' `cursor_since`, `limit` from `limits.pageSize`, the opaque `next` sent back unchanged; only `more` ends it; a broken page or a stalled loop is `envelope_invalid` with the TAXII refusal as its detail, more than `maxPages` is `too_many_pages`. `Collected.cursor` is the newest `X-TAXII-Date-Added-Last`. The query may carry `match[<field>]` filters. An error's code is read from a TAXII error object or plain `application/json` (`error_code`), never its text.
- Records are mapped by JSON pointers (RFC 6901), constants and `{ from, drop }` subtrees (drops relative to the subtree), then validated as `ConnectorEvent` or `InventoryItem`. A record that does not map fails the call with `record_invalid` and the field name: today's remote client fails the same way, so a wrong mapping is visible and never drops events silently. Per-item rejection with counts stays in the runner.
- Queries validate the params against the query kind's params model and send them as given, validate every item against the kind's result model, take `truncated` from the envelope's pointer, and cut at the kind's `maxItems` (200).

## The TAXII status (AN-034, ADR 0030 CT6)

`response: { model: taxii_status }` is a TAXII 2.1 status resource (section 4.3.1), validated as `vibesoar_contracts.cti.TaxiiStatus` and reduced to its summary (`kinds.cti.status_summary`): `statusId`, `status`, `totalCount`, `successCount`, `failureCount`, `pendingCount`. Never an object id of `successes`, `failures` or `pendings`, never a message, which may echo values. An answer that is not a valid status, or whose id is not one path segment, is `envelope_invalid`. It stands in exactly two positions (the compiler's `taxii_status_not_allowed` elsewhere, CG10; the load check refuses any other with `definition_unsupported`):

- **the write request of `cti.publish_objects`** (one request, not `forEach`, not a script's): `execute` answers `ExecutionResult(data=<the summary>)`. A dry run (`preview`) renders and sends nothing; a `testing` run is refused (`testing_dry_run_only`), as every write is. The answer's status code is not exposed (200 and 202 are both success);
- **the `GET` of the query `cti.status`**: `query` answers one item, the summary. It is the only read of one object without a list envelope; every other list read without an envelope stays `definition_unsupported`. It is read by `query` only: `query_sealed` refuses it (`definition_unsupported`), since a status is KNOTS's own POST's, not product data.

**A TAXII read's start.** Under `taxii` paging, `query` and `query_sealed` give the pager the kind's `addedAfter` param as its first `added_after` (`cti.objects`): validated by the kind as a time with a zone and never before 1970-01-01 (`input_refused`). No other param reaches the pager, the request's own query may not set `added_after`, `limit` or `next` (`plan.TAXII_QUERY_KEYS`), and `limits.pageSize`, `maxPages` and the kind's `maxItems` still apply. Under any other paging the param is not sent. A query without it reads from the start, as before.

## Actions and the write budget

`execute` runs one request, or one per item (`forEach: params.<list>`). A `native` dry run sends the write with the run's flag written by the broker at the request's dry-run pointer (only with the proof); a `preview` dry run renders every write, checks it and sends none. The idempotency key goes where the definition says (header or body pointer); requests with a key, and reads, are retried; a write with `idempotency: none` never is (CG6, CG13). A script action runs only through the `ScriptRunner` the process passes (`DeclarativeConnector(..., scripts=...)`; the worker's `vibesoar_worker.connectors.scripts.SandboxScriptRunner`, CN-023), with the run's `BrokerSession` (read mode in a dry run and a `testing` run, the write budget) and the action's timeout (the implementation's, else the kind's ceiling). Without one, as in the API (K4), `execute` refuses it (`definition_unsupported`).

**The write budget** is `len(set(params.targets())) × writesPerTarget` per run. **Zero targets, zero writes:** a run whose params name no target can read and preview but never write. Today only the tier-0 kinds `pam.checkout_account`, `pam.checkin_account` and `pam.terminate_session` name none, and no definition may implement them (CG19). A future kind without targets needs a release that gives it targets or keeps it in code.

## Sealing (ND3, NB-012)

ADR 0021 section 3: the broker seals every item it fetched before a notebook (or any other caller) sees it, so a notebook can neither drop nor rewrite an item. **Optional:** without a `Sealer` every path above runs exactly as before, byte for byte on the wire (the golden wire log), and nothing in today's runtime passes one.

```python
from vibesoar_connector_sdk.broker import DeclarativeConnector, Sealer
from vibesoar_layers.sealing import BronzeSealWriter  # the sink over the Bronze store
from vibesoar_worker.detection.store import signal_id

sink = BronzeSealWriter(system_sessions(engine), item_id=signal_id, settings=load_settings())
sealer = Sealer(sink, connector_version=version)  # one per process and connector version
connector = DeclarativeConnector(compiled, broker, sealer=sealer)

read = await connector.fetch_events_sealed(since)  # SealedRead: .value, .sealed, .pages
read = await sealer.collect(  # any declared request, as a kernel's knots.fetch will
    broker.reader(),
    "alerts",
    Inputs(cursor_since=since),
    base_path=plan_base_path,
    step=BronzeStep.INTAKE,
    build=sealer.events(plan.record),
)
```

- **When:** `collect` pages as before (`BrokerSession.collect`: the same requests, checks and ceilings). Then every record goes through the transport checks, **all** items of the call go to the sink in one call, and only after the sink confirmed every item are they returned. A call that fails before its last page seals and returns nothing.
- **The transport checks** are the intake's, per item: the record mapping and `ConnectorEvent` or `InventoryItem` validation (`transport_schema`), a payload deeper than 24 levels (`too_deep`), a payload over 64 KiB (`oversize`; `Sealer(max_item_bytes=...)` lowers it, never above 64 KiB). A reject is sealed as metadata only (hash, true size, reason) and **never delivered**. With a sealer, a record that does not map is such a reject, not a failed call (`record_invalid` without one, as before).
- **What is sealed:** for events the event's payload (as the intake's Bronze), for inventory the whole item, for a query (or a requests notebook's fetch, `sealer.raw(kind)`) the record as it came. An item without a transport id is keyed by its hash.
- **Steps:** `fetch_events_sealed` and `fetch_inventory_sealed` seal with `intake`, `query_sealed` with `request`; a shadow's candidate read passes `step=BronzeStep.SHADOW`. `health` and `execute` are never sealed (ND7, ND9). With a sealer, `fetch_events`, `fetch_inventory` and `query` go through the sealed variants and return their `value`.
- **Fail closed:** a sink that raises, or that returns fewer, more or other receipts than it got (a reject not confirmed as `rejected`, a hash that is not 64 hex characters, a naive time), fails the call with `SealFailedError` (`code = seal_failed`, a `PermanentConnectorError`: the product answered, the breaker is not touched). Nothing is delivered and nothing is retried. A sealed variant called without a sealer fails the same way before anything is sent.
- **The sealed set** (`SealedSet`) is the call's value for the caller: per item the Bronze id, the `received_at` of the row that holds the seal, the hash, the true size, the state (`stored`, `metadata_only`, `budget`, `rejected`, `duplicate`), the reject reason, the event's `occurredAt` and whether it was delivered. `delivered()` is in the order of `value`; `ids()` (what a requests notebook may cite, ND8), `rejects()` (counts by reason), `newest()` (the newest `occurredAt` delivered: the limit of `knots.advance`, ND5), `limited(n)` (a query cut at `maxItems`). Its `repr` names the source, request, step and count only.
- **Logs:** one line per sealed call, `broker_seal connector=<id> request=<name> step=<step> items=<n> rejected=<n> outcome=<ok|failed> duration_ms=<n> code=<-|seal_failed> error=<type|->`. Never a value.

## The script channel (server side)

`BrokerChannel(session, implementation, params, base_path=...)` takes a `ChannelCall` (`{"call": "request", "name": ..., "params": {...}}`, strings only), accepts only the script's `uses` and the request's declared params, sends through the run's session (so a script has the declarative guardrails exactly), and answers a `ChannelAnswer` with the redacted first page (`items`, `body`, `next`) or a code. It never raises. `wait` and `result` are CN-023's.

## Logs

One line per call on the logger `vibesoar.connector.broker`: `connector_request connector=<id> request=<name> effect=<read|write> outcome=<ok|refused|failed> duration_ms=<n> code=<code|->`. Never a rendered path, a query, a header value, a body or an answer. The tests fail on any marker value in a log line (`tests/broker/conftest.py`).

## Notes for the next issues

- **NB-013, NB-014, NB-021 (sealing):** build one `BronzeSealWriter` per process (it caches partitions) and one `Sealer` per connector version; a kernel's `knots.fetch(name, **params)` is `sealer.collect(broker.reader(), name, Inputs(params=...), base_path=..., step=..., build=...)` with `sealer.events(record)` / `sealer.inventory(record)` for an intake request with a record mapping (ND2) and `sealer.raw(kind)` otherwise. Hand the kernel `read.value` (read only) and keep `read.sealed`: the intake delivers the sealed set's delivered items, never what the notebook returns, and refuses `cursor_ahead` beyond `read.sealed.newest()`. A `SealFailedError` fails the tick: nothing delivered, the cursor stays.

- **CN-011:** the codes above are the broker's run-time catalog; the compiler's static refusals can reuse them where they mean the same thing. The broker re-checks at load (`DeclarativeConnector` fails closed with `definition_unsupported`) what the compiler should refuse first: unknown or tier-0 kinds, widened risk, blast radius or timeout, dry-run modes the kind lacks, list reads without an envelope, `health` without `health_report`, an action response other than `execution_result` or none, a query name that is ambiguous across areas (`user`, `sessions`) without a matching action area.
- **CN-013:** `tests/broker/test_declarative.py` already compares the wire (method, path, sorted query, header names, body hash) of today's `RemoteConnector` and a declarative `defender-xdr` and `defender-endpoint` for `fetch_events` with paging, `health`, `execute` (dry and real) and `query`. `plan.ConnectorPlan` has `events` and `inventory` (CN-013): today's connector profiles also serve `fetch_events` and `fetch_inventory` at their own base path, and `defender-office` has a second base path as a source.
- **CN-014:** pass the baseline's non-`GET` reads and native dry-run requests as `proven`; set `run_marks(testing=...)` around the runner's `execute` in the action service.
- **CN-021:** a shadow's candidate broker is `read_only=True`; the plan shadow uses `RequestBroker.render(...)`, which never sends.
