# ADR 0018: Connectors and actions as versioned content

- Status: accepted (2026-11-02, the user accepted every open decision as recommended); K15 amended 2026-11-03 (BD-001, see "Amendment" below); K7 amended 2026-11-20 (AN-048, the user's decision "audited waiver", see "Amendment (2026-11-20)" below)
- Partly superseded by: ADR 0021 (accepted 2026-11-05, `docs/adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md`). Sections 1, 2 and 4 (the declarative definition as the unit of content) and the alternative "Sandboxed code for everything, reads included" give way to Bronze, requests and Act notebooks once `docs/history/notebooks/NOTEBOOKS_BACKLOG.md` switches them on (NB-060). The broker's transport, egress and ceilings, the action and query kinds of section 3, the guardrails and the owner approval K5 stay
- Date: 2026-11-02
- Decided in: `docs/history/gaps/GAPS_BACKLOG.md`, GP-014 (design only); the user's open decisions are at the end
- To be implemented in: `docs/history/connectors/CONNECTORS_BACKLOG.md` (CN-001 to CN-040)
- Builds on: ADR 0011 (flows in git, the sandbox, four-eyes promotion), ADR 0014 (the mock world over HTTP, TEST tenants), ADR 0015 (scenario tests, shadow runs, canaries, rollback), ADR 0016 (decision flows), ADR 0017 (configuration as versioned content: the `connectors` domain CF-053 and the `response` domain CF-055), ADR 0005 (JIT calls the PAM from the API), ADR 0006 (signed audit checkpoints)
- Changes nothing yet. Once accepted, it amends:
  - `packages/connector-sdk/README.md`, "Implementing a connector": a product is integrated by a connector definition (content), and a Python connector is kept only for what section 1 lists as code;
  - ADR 0017, section 7: the `connectors` domain (CF-053) holds connector **instances** (base URL, tenant, secret references, step providers); connector **definitions** follow this ADR. Its guardrail list gains G18 (section 6 below).

## Amendment (2026-11-03, BD-001): a mandatory justification instead of a change work item

As ADR 0017 C7 (same date): change management is external to KNOTS, and a platform admin reads no work item. K15 now reads: **deploy to TEST and promotion require a justification** (plain text, trimmed, 20 to 2000 characters, no control characters; `connector_versions.justification`, migration 0022). The deployer's is stored on the version, the promoter gives their own in `ConnectorPromote`; it is never rendered as HTML, never logged, and carried in the audit record of every step from deploy-test on (the step's own at deploy-test and promotion, the version's after that, the emergency stop and resume included) and in the evidence bundle. The gate check `change_item` is now `justification` (refusal `justification_missing`); nothing else in the gate and no guardrail changes. **No work item is read, created or noted**: each step, the emergency stop and resume included, writes exactly one audit record and no activity entry, which answers the global "one activity entry" rule for this admin life cycle. The stop stays visible through its banner and its audit record.

The sections below are updated to match.

## Amendment (2026-11-20, AN-048): an audited waiver of the read shadow for a version that changes its endpoint

**Why.** The read shadow (K7, section 5 step 5; for notebooks ADR 0021 section 6) reads the candidate on the PROD instance, next to PROD's version. A Bronze version that changes its **endpoint**, the instance base URL or the API root it reads from, can never fill it: on one endpoint one of the two versions is always refused. AN-039 found this for the root-relative `taxii-cti` notebooks (AN-038) and so for the runbook's "a TAXII server of the bank's own". The user decided on 2026-11-20: **an audited waiver**.

**When a waiver may apply.** Only all of these together; anything else is refused (deny by default):

- the version is a Bronze intake or Bronze requests notebook (its read or request shadow). **Never** the plan (write) shadow of an Act notebook, a flow kind's record or decision shadow, or any other check;
- it is in TEST, deployed with its justification, and PROD runs a version it is compared with (a first promotion has no shadow to waive);
- its **endpoint pair** differs from PROD's: the API root (the base path of the compiled block it reads from) or the instance (the endpoint of the source's instance in the `connectors` version in TEST, else PROD's) changed. Each side is hashed (SHA-256 of a canonical form); the values stay in the configuration and the definitions. An unchanged endpoint is refused (`endpoint_unchanged`): its shadow can run;
- the version passes every other check of its gate. The waiver replaces only a shadow that could not fill or not be reviewed (`shadow_insufficient`, `shadow_not_reviewed`, `shadow_missing_unconfirmed`).

**Who decides: four eyes (NFR-05), the existing rules reused.** A platform admin with `notebook.deploy` requests it with a **reason** (Markdown, 20 to 2000 characters) and the PROD version and endpoint pair they saw. A second person decides (approve or reject, with a note) who passes exactly the promotion's four-eyes check (`notebook.promote`, a platform admin, not the author, a contributor or the deployer: admins never approve their own change) and is **not the requester**. The promoter is never the waiver's requester either (`own_waiver_request`). No second set of four-eyes rules exists: `vibesoar_policy.notebooks` composes the gate's own check.

**The binding.** A waiver binds to the version row, its deployment to TEST, the PROD version it was compared with and the endpoint pair (both hashes). If PROD changes, the version is deployed again, or the pair changes (a `connectors` version in TEST moves the instance) before the promotion, the waiver no longer counts: the gate refuses `shadow_waiver_stale` and names it. At most one open or approved waiver per binding; a decision is final; nothing is deleted (migration 0061, `notebook_shadow_waivers`). An approval ends the version's running shadow rows (`aborted`): the worker stops reading the candidate where it is refused anyway.

**The record.** As BD-001 says for this life cycle (a version is no work item, a platform admin reads none), the request and the decision each write **one audit record and no activity entry**: `notebook.shadow_waiver_requested`, `notebook.shadow_waiver_decided`. The records carry the ids, the endpoint hashes and the SHA-256 of the reason and the note, never their text. The version's history of the waiver on its page is drawn from the waiver records. The reason and the note are rendered sanitised (markdown-it with HTML disabled, nh3, DOMPurify in the browser, NFR-11) and never logged. The gate and the evidence bundle show the shadow check as **"read shadow waived"** with the reason and both people, never as "passed"; the evidence lists every waiver request and decision of the version.

Routes: `GET`, `POST /capabilities/{capabilityId}/notebooks/{notebookStem}/versions/{version}/shadow-waivers` and `POST .../shadow-waivers/{waiverId}/decision`.

## Context

On 2026-11-02 the user read the Defender XDR flow (`flows/defender-xdr/flow.ipynb`) and could not find the code that fetches the Defender data. That code is not in the flow, and this is by design: a flow has no network, no secrets and no actions (ADR 0011). The fetch is in the connector, spread over five places:

1. **The wire profile.** `packages/connectors-mock/src/vibesoar_connectors_mock/remote/wire.py` holds `_source("defender-xdr", "/graph/defender-xdr/v1.0/security", Resource("alerts_v2", ODATA))`. That is the base path, the resource, and the envelope (`value`, `@odata.nextLink`).
2. **The client.** `fetch_events` in `remote/client.py` (`RemoteConnector`) pages with `top` and the next link (`_pages`, and `_next`, which keeps the link on the same path). It then decodes each record with `decode_event`.
3. **The transport.** `HttpTransport.request` in `packages/connector-sdk/src/vibesoar_connector_sdk/http.py` adds the bearer token from the secrets provider, the timeouts, the retries, the size and depth limits and the error mapping.
4. **The poll.** `apps/worker/src/vibesoar_worker/signals/runtime.py` builds the sources (`connect_sources`). `intake.py` polls each one every 5 s from its cursor, with its own timeout and breaker, and validates every item.
5. **The flow.** The batch goes to the flow through `apps/worker/src/vibesoar_worker/flows/normaliser.py` (`FlowNormaliser`).

The user considers the fetch code and the action scripts **user content, like flows**. They want both in the UI, with the same life cycle as flows, and chose "design first".

**What the user may have seen as "action scripts".** The Python methods in `vibesoar_connectors_mock/defender_endpoint.py`, such as `IsolateParams` and the isolate route, belong to the **simulated product**: the mock world plays Defender. KNOTS' own side of an action is much smaller:

- the catalog entry (`ActionSpec`, `catalog.py`);
- the approval gate (`gate.py` and `vibesoar_policy.four_eyes`);
- the action engine (`apps/worker/src/vibesoar_worker/actions/service.py`);
- one `POST {base}/actions/{actionId}` in `RemoteConnector.execute`.

Against a real product, that last step becomes product-specific requests. It is the part a bank would write and change. This ADR makes it content.

**Why this is harder than flows.** Flows are safe as content because they have no network, no secrets and no actions. Connectors need all three. The security team of a bank will accept connector content only if all of these hold:

- credentials never become reachable from content;
- egress goes only to the configured product instance;
- every action keeps its guardrails: risk class, dry run, blast radius, four-eyes, idempotency, and dry runs only for canaries and `testing` items;
- the change has the controls of ADR 0011, 0015 and 0017, which FINMA Circular 2023/1 (ICT change and ICT risk, outsourcing) and DORA (Art. 9 ICT security, Art. 28 third-party ICT risk) expect.

Findings from reading the code. Each one shapes the design:

1. **The remote clients only work with the mock world.** The mock world adds an annotation to every record, `@knots.event` (id, kind, time, entity ids) or `@knots.entity` (`wire.py`). `decode_event` only splits that annotation off; it maps nothing. A real Defender XDR sends no annotation. A definition for a real product must therefore map the vendor's fields to the event id, kind and time. The definition format needs that mapping from the start, and the baseline maps the annotation, so nothing changes.
2. **`describe()` is answered by the Python mock class** (`client.py`, `_describe`), because an `ActionSpec` carries a Python params model (`params_model: type[ActionParams]`) that no document can carry. The **contract** of an action must therefore be split from its **implementation**. The contract is the params model and its validators (for example `BlockIocParams._value_matches_type`), `targets()`, the risk class, the blast radius and dry-run support.
3. **Every action today is one request, and the product does the work.** The request is `POST {base}/actions/{id}` with `dryRun` in the body and an `Idempotency-Key`, and the mock world implements the dry run and the de-duplication (`base.MockConnector.execute`). Real products often need more:
   - several calls, such as a lookup before the act (Defender isolates by machine id, not host name), or an address object before the group change on a firewall;
   - polling until an asynchronous product action finishes;
   - no native dry run at all.
4. **The transport and the runner already hold most guardrails in code**, and they are the right place for a broker:
   - `http.py`: `check_base_url`, no redirects, `trust_env=False`, size and depth limits, retries only when idempotent, the product's error text never read (LR-10, LR-11);
   - `runner.py`: timeouts, the breaker, revalidation, per-item rejection and redaction.

   One gap matters once content exists. `HttpTransport.request(token_ref=...)` lets the **caller** choose the secret reference. Today the caller is trusted code; content must never be the caller.
5. **Connectors are used in both processes.**
   - The API uses them for the catalog and health (`actions_api`), for JIT access through CyberArk, Entra PIM and Defender (`access`, ADR 0005, finding F-API-CREDS), for the firewall module's FortiGate queries (`firewall/gateway.py`) and for the topology probe.
   - The worker uses them for the action engine, VS-020 detection, enrichment (`enrichment/sections.py`), the inventory sync, UEBA and the signal intake.
6. **Connector instances are environment settings.** They are `VIBESOAR_DEMO_CONNECTORS` and `VIBESOAR_MOCK_WORLD_URL`. Secret references follow a naming convention (`wire.token_ref`: `<connector id>/api-token`). The `secrets_ref` table exists, but no code reads it.
7. **Response playbooks are already declarative content in all but name.**
   - They are YAML with a safe loader and placeholders only, and `library.check(catalog)` checks them against the catalog (`apps/worker/src/vibesoar_worker/playbooks/`).
   - They and the automation rules (`flows/automations.py`, `BUILTIN_RULES`) depend on action ids and risk classes.
   - A connector change can therefore break a PROD playbook, or raise the risk of a switched-on automation.
8. **The mock world can already give every test its own world.** TEST tenants with their own tokens exist (ADR 0014, LR-6), and so do the scenario child process with Landlock (`flows/confine.py`) and example params for every action and query (`examples.EXAMPLE_ACTION_PARAMS`, `EXAMPLE_QUERIES`). A connector's TEST stage can be built from these.

## Decision

### 1. What a connector and an action consist of, and what becomes content

| Part | What it does | Lives today | Becomes | Why |
| --- | --- | --- | --- | --- |
| Connector protocol | `describe`, `health`, `fetch_events`, `fetch_inventory`, `query`, `execute` | `connector-sdk/connector.py` | **code** | the interface every consumer calls |
| Description | id, product, capabilities, actions, query kinds | the mock classes, answered locally (`remote/client.py`, `_describe`) | **content** (the definition's manifest), checked against the kinds | what a bank reviews: which products, which actions |
| Transport | TLS check, no redirects, no proxy from the environment, timeouts, retries only when idempotent, the `Retry-After` cap, the host breaker, response size and JSON depth limits, error mapping without product text | `connector-sdk/http.py` | **code**, wrapped by the broker (section 4) | NFR-02, NFR-09, NFR-11, NFR-12; LR-10, LR-11 |
| Authentication | bearer token from the secrets provider on every request | `http.py` (`_once`); the reference by convention (`wire.token_ref`) | **code**: a scheme from a closed set, with the value attached by the broker. Content names a **slot**, and the instance maps it to a secret reference | NFR-08 |
| Secrets | provider and redactor | `connector-sdk/secrets.py`; `secrets_ref` (not read) | **code**; the references are instance configuration | NFR-08 |
| Instance | base URL, tenant, enabled | env (`VIBESOAR_DEMO_CONNECTORS`, `VIBESOAR_MOCK_WORLD_URL`), `wire.PROD_TENANT` | **configuration**, domain `connectors` of ADR 0017 (CF-053). The base URL must be on the deployment's egress allowlist | the egress and SSRF boundary must not be content |
| Wire profile | base path, resources, envelopes | `remote/wire.py` (`CONNECTOR_PROFILES`, `SOURCE_PROFILES`, `Envelope`) | **content**: named requests, with envelopes as data | product-specific; changes with the vendor's API versions |
| Paging | `top`, the next link, the same-path check, page parameters, `MAX_PAGES` | `remote/client.py` (`_pages`, `_next`) | **code**: a closed set of strategies with their checks. Content picks a strategy and names its keys. The ceilings are code | egress and denial of service |
| Record decoding | the annotation is split off and the rest becomes `ConnectorEvent` or `InventoryItem` | `wire.py` (`decode_event`, `decode_entity`) | **content**: a mapping by JSON pointers and constants. **Code**: the mapping engine and the model validation | real products send no annotation (finding 1) |
| Health | `GET {base}/health` | `client.health` | **content**: one named request. **Code**: sanitising the message (runner) | |
| Queries | `POST {base}/query/{kind}`, envelope, `truncated` | `client.query` | **content**: one request per query kind. **Code**: the result contract of every kind KNOTS code consumes (enrichment sections, firewall, JIT) | consumers in code must not break silently |
| Action contract | params model and validators, `targets()`, capability, risk class, dry run, blast radius, timeout | `ActionSpec` in the mock classes (`_spec`), `catalog.py` | **code**: an **action kind** (section 3) | finding 2; NFR-16 |
| Action implementation | the product calls | `client.execute` (one `POST`) | **content**: a request, or a sandboxed **script** | finding 3 |
| Dry run | done by the product | the mocks (`base.execute`) | **content** declares `native` or `preview`. **Code** enforces read-only mode and proves `native` (CG7) | NFR-16 |
| Idempotency | the key from the engine, the header, the single `queued → running` claim | `actions/service.py`, `http.py` | **code**. Content says where the product takes the key (header, body field or none) | NFR-12 |
| Runner | call timeout, breaker, revalidation, per-item rejection, redaction | `runner.py`, `circuit.py` | **code** | NFR-11, NFR-12 |
| Approval gate | approvals by risk class and blast radius | `gate.py`, `vibesoar_policy.four_eyes` | **code**, above the floors of the `rbac` domain (ADR 0017) | NFR-05, NFR-16 |
| Action engine | request, decide, claim, retry, outbox events | `apps/worker/src/vibesoar_worker/actions/` | **code** | |
| Signal intake | cursor, per-item validation, size, depth, time window, `MAX_BATCH`, per-source timeout and breaker, canary classification | `apps/worker/src/vibesoar_worker/signals/intake.py` | **code** | ADR 0013; LT-C1 |
| Normalisation | product shape to `SignalRecord` | `flows/` (content) with Python fallbacks | unchanged (content, ADR 0011) | |
| Wiring | connector factories per process | `vibesoar_worker.demo`, `signals/runtime.py`, `actions/runtime.py`, `vibesoar_api.demo` | **code**: a loader of the active versions (CN-014, CN-021) | |
| Playbooks, automation rules | steps over actions; trigger to playbook | `playbooks/library/*.yaml`, `flows/automations.py` | **content**, domain `response` (CF-055); unchanged here | ADR 0017 |
| Orchestration connector | approval gates, child tasks | `playbooks/builtin.py` (`vibesoar-orchestration`) | **stays code** | it writes KNOTS' own work items |
| Tier-0 products | CyberArk, Entra PIM, the JIT path | `cyberark.py`, `entra_pim.py`, `vibesoar_api.access` | **stay code** in version 1 (open decision K3) | ADR 0005; a privileged session is not a place for new content |
| Staff portal source | the portal's reports | `portal` profile | **stays code** | it is KNOTS itself, not a product |
| Product mocks and the mock world | the simulated products, tenants, admin API | `connectors-mock/*.py`, `apps/mockworld` | **stay code**: test fixtures and demo infrastructure. The mock world gains digests (CN-022) and a native mode (CN-031) | what the user may have seen as "action scripts" |

So **17 product definitions** become content: the 20 products of `wire.py` without `cyberark`, `entra-pim` and `portal`. They carry 23 actions and 27 query kinds. `defender-office` is a connector and a source, so its definition has both blocks.

### 2. The model: definitions, kinds and instances

Three things, each with one home:

| Thing | What | Home | Changed by |
| --- | --- | --- | --- |
| **Action and query kinds** | the contract: params model and validators, `targets()`, capability, risk floor, blast-radius ceiling, dry-run requirement, writes per target, the result model of a query | code, `vibesoar_connector_sdk.kinds` | developers, in a release |
| **Connector definition** | how one product is called: manifest, auth scheme and slot, named requests, mappings, actions (request or script), queries, limits below the ceilings, tests and scenarios | content, `connectors/<id>/` in the content repository | platform admins, through the life cycle of section 5 |
| **Connector instance** | where one product runs: base URL (and auth URL), tenant, slot to secret reference, enabled, step providers | configuration, domain `connectors` of ADR 0017 (CF-053); until then derived from env (open decision K9) | platform admins, through ADR 0017's life cycle |

A **definition** is a folder in the content repository, the one flows and configuration already use (`VIBESOAR_FLOWS_REPOSITORY`, demo `var/flows-repo`):

```
connectors/<id>/
  connector.yaml           # manifest, auth, requests, source/connector blocks, limits
  actions/<action>.py      # optional: a script for one action (section 4)
  actions/test_<action>.py # the script's test, 100 % line coverage, replayed responses
  fixtures/*.json          # synthetic product responses for the replay tests
  scenarios/*.yaml         # effects against a TEST tenant of the mock world (section 5)
```

#### Declarative definition or sandboxed code: which part takes which

| Criterion | Declarative definition | Sandboxed script |
| --- | --- | --- |
| What it can reach | only its own named requests, through the broker | the same: only the named requests its definition declares, through the same broker |
| What it can send | only its inputs: kind params, cursor, page, instance attributes, constants (CG4) | the same, plus values it read from its own instance in this run |
| Review | a structural diff: requests added, removed or changed, each with its method, path template and effect, plus mappings, actions and limits | the same structural diff, plus a code review of the logic |
| Tests | replay tests, the purity check of every read and native dry run, scenarios, all generated from the kinds' examples | the same, plus a unit test at 100 % line coverage |
| Shadow | read shadow and action plan shadow (section 5) | none for actions; scenario evidence instead |
| Cost per call | microseconds, in the calling process | a sandboxed process per run (about a second to start, ADR 0011) |
| Fits | polls every 5 s, thousands of items, enrichment queries | one action run |
| Expressiveness | one request per call, or one per item of a list param; mapping by JSON pointer | sequences, lookups, polling, branches |
| Typical failure | a wrong mapping: rejected items, and the shadow shows `missing` or `changed` | a logic bug, held by the write budget, the timeout and the scenarios |

**The split:**

- **Reads are declarative only.** That covers `health`, `fetch_events`, `fetch_inventory` and `query`. They run at volume, every 5 s. Every product today is a single paged request (finding 3). A declarative read can send nothing but its own inputs, so it is no channel for data from elsewhere. If a product needs a new paging or fan-out strategy, a release adds it to the closed set in code.
- **Actions are declarative by default.** A **script** is used only for an action that needs several calls, a lookup, polling or branches. A script never reaches the network itself: it asks the broker for the named requests of its definition, as a flow asks the SDK for its batch.
- **Code keeps everything else:**
  - the transport, the auth schemes, the paging strategies, the mapping engine and the template filters;
  - the limits;
  - the kinds;
  - the engine, the gate and the intake;
  - the broker.

### 3. The action contract stays code: kinds

Each of today's 29 actions becomes an **action kind** in `vibesoar_connector_sdk.kinds`, and each of the 31 query kinds a **query kind**. The 6 actions and 4 query kinds of CyberArk and Entra PIM are marked `tier0` (K3). Their params models move out of the mock classes **verbatim** (CN-010). The kinds are an allowlist, like the actions and scopes of ADR 0017 (G14).

| An action kind holds (code) | A definition's implementation holds (content) |
| --- | --- |
| `id` (`endpoint.isolate`), capability | which request or script implements it |
| the params model with its validators (`IsolateParams`: 1 to 100 device ids, `Full` or `Selective`, a comment) | how the params map to the product's request |
| `targets()` (the entity ids counted for the blast radius) | how a target maps to the product's object (`entity_key`, a lookup) |
| the **risk floor** (today's risk class) | the effective risk class: the floor or **higher** |
| the **blast-radius ceiling** (today's limit, for example 5) | the effective limit: the ceiling or **lower** |
| `requiresDryRun` and the allowed dry-run modes | `dryRun: native` or `preview` (CG7) |
| `writesPerTarget` (the write budget, CG12) and the timeout ceiling | the timeout, at most the ceiling |
| `tier0` (the kind may only be implemented by a code connector, K3) | — |

A query kind holds its params model, its result item model where KNOTS code consumes the result, and a `truncated` rule. Every result item is validated against it (CG8).

**Approvals bind to the kind and its params, never to an implementation.** The approver decides "isolate `device:laptop-zh-0412`, Full". That stays true whichever implementation runs it. A run records the definition version at request (`planned_connector_version`) and at execution (`connector_version`). If the risk class was raised in between, the run needs the stricter requirement of the two, as in ADR 0017 for approvals in flight.

Action ids stay unique per deployment (`ActionCatalog`). Two products offering the same kind (two EDRs) are a later step that needs step providers per instance (CF-053).

### 4. The definition format and the broker

#### Defender XDR, version 1: today, unchanged

`connectors/defender-xdr/connector.yaml`. Every value is today's `wire.py` profile and `RemoteConnector` behaviour:

```yaml
# KNOTS connector definition, schema 1. Unknown keys are refused; templates are
# literal text with {{ placeholders }} through code filters, never expressions.
# Version 1 reproduces vibesoar_connectors_mock.remote, profile "defender-xdr".
schemaVersion: 1
id: defender-xdr
product: Microsoft Defender XDR
capabilities: [detection]
auth:
  scheme: bearer # closed set in code: bearer, oauth2_client_credentials, api_key_header
  slot: api-token # a name only; the instance maps it to a secret reference (CG1)
headers:
  X-Mock-World-Tenant: "{{ instance.tenant }}" # instance attributes, never secrets (CG4)
source: # read by the signal intake every 5 s (vibesoar_worker.signals)
  basePath: /graph/defender-xdr/v1.0/security # below the instance's base URL (CG3)
  health: { request: health }
  events:
    request: alerts
    record: # JSON pointers into one record; the result is validated as ConnectorEvent (CG8)
      id: /@knots.event/id
      kind: /@knots.event/kind
      occurredAt: /@knots.event/occurredAt
      entityIds: /@knots.event/entityIds
      payload: { from: "", drop: [/@knots.event] }
requests:
  health:
    effect: read
    method: GET
    path: /health
    response: { model: health_report }
  alerts:
    effect: read
    method: GET
    path: /alerts_v2
    query: { since: "{{ cursor.since | iso8601 }}", top: "{{ page.size }}" }
    response: { envelope: { list: value, next: "@odata.nextLink" } }
    paging: { strategy: next_link, keep: [since, until, skip, top] } # same path only (CG3)
limits: { pageSize: 500, maxPages: 200 } # the code ceilings; content may only lower them (CG5)
```

The flow page links to this connector (section 7), and the connector page shows the request as "`GET <instance>/graph/defender-xdr/v1.0/security/alerts_v2?since=<cursor>&top=500`, next-link paging, 4 fields mapped". That is the answer to the user's question.

#### Defender XDR, version 2: the real Graph shape (the demo's first read change, K16)

```yaml
  events:
    request: alerts
    record:
      id: /id
      kind: { const: alert }
      occurredAt: /createdDateTime
      entityIds: { const: [] } # the defender-xdr flow derives the entities from the evidence
      payload: { from: "" }
requests:
  alerts:
    effect: read
    method: GET
    path: /alerts_v2
    query:
      $filter: "createdDateTime ge {{ cursor.since | odata_datetime }}"
      $orderby: createdDateTime asc
      $top: "{{ page.size }}"
    response: { envelope: { list: value, next: "@odata.nextLink" } }
    paging: { strategy: next_link, keep: [$filter, $orderby, $top, $skiptoken] }
```

#### Defender for Endpoint: declarative actions (version 1) and a script (version 2)

Version 1, abridged. Every action is today's single request:

```yaml
connector:
  basePath: /mde/api
  actions: # each implements an action kind of vibesoar_connector_sdk.kinds (CG10)
    endpoint.isolate: { request: action }
    endpoint.release_isolation: { request: action }
    endpoint.live_response: { request: action }
    endpoint.block_ioc: { request: action }
  queries:
    device: { request: query }
    device_timeline: { request: query }
    # ... alerts, machine_actions, indicators
requests:
  action:
    effect: write
    method: POST
    path: "/actions/{{ action.id | segment }}"
    body:
      parameters: "{{ params | json }}"
      parametersType: "{{ action.paramsType }}" # from the kind, as today
    dryRun: { native: /dryRun } # the broker writes the run's flag here; proven in TEST (CG7, K6)
    idempotency: { header: Idempotency-Key } # the engine's key, attached by the broker (CG13)
    response: { model: execution_result }
  query:
    effect: read # a POST: it must pass the purity check before it counts as a read (CG7)
    method: POST
    path: "/query/{{ query.kind | segment }}"
    body: "{{ params | json }}"
    response: { envelope: { list: value, next: "@odata.nextLink" }, truncated: /@knots.truncated }
```

Version 2 (K16) implements `endpoint.isolate` as a real Defender for Endpoint would need it: look the machine up by name, then isolate it by id. The definition declares the two requests the script may use:

```yaml
connector:
  actions:
    endpoint.isolate:
      script: actions/endpoint_isolate.py # sandboxed (CG15)
      uses: [machines_by_name, machine_isolate] # the only requests it can ask the broker for
      riskClass: high # the kind's floor; higher is allowed, lower is refused (CG10)
requests:
  machines_by_name:
    effect: read
    method: GET
    path: /machines
    params: { name: hostname } # a param type from code; the value is checked before rendering
    query: { $filter: "computerDnsName eq {{ name | odata_string }}", $top: "2" }
    response: { envelope: { list: value, next: "@odata.nextLink" } }
  machine_isolate:
    effect: write
    method: POST
    path: "/machines/{{ machineId | segment }}/isolate"
    params: { machineId: { pattern: "^[0-9a-f]{40}$" } }
    body: { Comment: "{{ comment }}", IsolationType: "{{ isolationType }}" }
    idempotency: none # the product has none: one call per run (the claim), never retried
```

```python
"""endpoint.isolate for Defender for Endpoint: find each machine by name, then isolate it."""

from knots.connector import ActionContext, Refused


def run(ctx: ActionContext) -> None:
    done = []
    for device in ctx.params["deviceIds"]:  # validated by the kind's params model (code)
        found = ctx.request("machines_by_name", name=ctx.entity_key(device))
        if len(found.items) != 1:
            raise Refused("device_not_unique")  # a reason code from the catalog, never a value
        if not ctx.dry_run:  # in a dry run the broker would refuse the write anyway (CG7)
            ctx.request(
                "machine_isolate",
                machineId=found.items[0]["id"],
                comment=ctx.params["comment"],
                isolationType=ctx.params["isolationType"],
            )
        done.append(device)
    ctx.result(targets=done, message="would isolate" if ctx.dry_run else "isolated")
```

The script SDK (`knots.connector`) has the following calls, and nothing else:

- `ctx.params` and `ctx.dry_run`;
- `ctx.request(name, **params)`, which returns `items`, the `body` and `next`;
- `ctx.entity_key(entity_id)`;
- `ctx.wait(seconds)`, bounded by the action's timeout;
- `ctx.result(targets, message, data)`;
- `Refused(code)`, which becomes a permanent error;
- `Unavailable(code)`, which is retried.

A script cannot log, cannot see the base URL, the tenant, a header or a token, and cannot call another connector, create a work item or approve. Calling other connectors with approvals between the steps is what a playbook does.

#### The template language

- **Placeholders:**
  - `params.*` (the kind's validated params);
  - `item` (in `forEach`);
  - `cursor.since`;
  - `page.size`;
  - `action.id` and `action.paramsType`;
  - `query.kind`;
  - `instance.*` (the instance's non-secret attributes);
  - in a script's request, the request's own declared `params`.
- **Filters (code, closed set):** `segment` (one percent-encoded path segment), `query`, `json`, `iso8601`, `odata_datetime`, `odata_string` (quoted and escaped), `entity_key`. A placeholder in a path must pass `segment`. In a query or header it gets the matching encoding by default.
- **Mappings:** JSON pointers, `{ const: ... }` and `{ from, drop }`. Nothing is evaluated. An unknown placeholder, filter, request or key is a schema error with its path.
- **`forEach: params.<list>`:** one request per item. Their count is part of the write budget (CG12).

#### The broker (code, `vibesoar_connector_sdk.broker`)

One `RequestBroker` per **instance**. It is the only object that holds the instance's base URL and its secret references. It turns a named request into one call of `HttpTransport` and enforces CG1 to CG14 on every call:

- it renders the request;
- it checks the path, the headers and the mode (read or write);
- it counts the write budget;
- it resolves the auth slot through the secrets provider and attaches the value;
- it redacts the response before content sees it;
- it logs only codes.

`DeclarativeConnector` implements the `Connector` protocol on a compiled definition and a broker, and replaces `RemoteConnector`. A script talks to a `BrokerChannel` over the sandbox's socket. Every call there becomes the same broker call, so declarative and script implementations have the same guardrails by construction.

### 5. One life cycle, the one of flows and configuration

**A version** is a commit that changes `connectors/<id>/`. Its record holds:

- the commit;
- the SHA-256 of the folder's files and of each script and its test;
- the **compiled definition** as canonical JSON, with its own SHA-256;
- a summary: requests by effect, actions and their implementation kind, the kinds used, and whether reads or actions changed against PROD;
- the status: `draft`, `invalid`, `validated`, `in_test`, `in_prod`, `degraded` or `retired`, as in ADR 0017.

The API and the worker load the compiled value of the active version from the database and check its hash. They never read git on a call.

Each step is audited. Reports carry ids, counts, request names, schema paths, expectation ids and field names, never a value:

1. **Author.** A platform admin writes the definition on synthetic data only: the mock world, TEST tenants and the synthetic fixtures. Authors never see PROD responses, as for flows (ADR 0011). The local JupyterLab authoring container gets a template connector and `make connector-test NAME=<id>`.
2. **Sync** (`connector.sync`) registers the commit as `draft` and validates it at once:
   - the **schema**: strict, unknown keys refused, a safe loader without anchors, aliases or tags, at most 256 KiB per definition and 64 KiB per script;
   - the **compile**;
   - the **contract check** against the kinds: every action and query implements a known kind, the risk class is at or above the floor, the blast radius at or below the ceiling, and the dry-run mode is allowed;
   - the **guardrail suite** (code, section 6);
   - the **replay tests**: every request rendered against the kinds' example params and answered from `fixtures/`; every mapping applied; every script's unit test in the flow sandbox at 100 % line coverage.

   The version becomes `validated`, or `invalid` with paths and test ids.
3. **Deploy to TEST** (`connector.deploy`): any platform admin, the author included. They give the **justification** (as in ADR 0017, K15, amended by BD-001). From here on, every step's audit record carries it; no step is an activity entry.
4. **Scenario tests in a TEST tenant** (`connector.scenarios_run`). The worker runs the version in a scenario child process (`flows/confine.py`) against a fresh TEST tenant of the mock world, with the tenant's own tokens (ADR 0014, LR-6). Two kinds of check run:
   - **Generated checks, for every version, in code:**
     - every `effect: read` request and every native dry run leaves the tenant's state unchanged. This is the **purity check**, compared with digests of the mock world (CN-022);
     - every action changes only objects among its targets (**target confinement**);
     - the same idempotency key twice acts once;
     - a 4xx, 429, 5xx, timeout and malformed body each map to the right error family.
   - **The author's scenarios** (`scenarios/*.yaml`): fetch expectations (count, ids, kinds), query results, action effects.

   A definition for a product that the mock world does not model has no TEST stage and cannot be promoted in version 1 (K13).
5. **Shadow, while `in_test`:**
   - **Read shadow.** If the version changes a read, at most every 4th PROD poll of that source is also read with the candidate. The broker sends only read requests. The candidate's items are compared with PROD's by id in the worker (`same`, `changed` with field names, `new`, `missing`) and then dropped: never stored, never normalised. Only counts are kept. The product sees at most 25 % more reads while a version is in TEST (K7).
   - **Plan shadow.** For each PROD action run of a declaratively changed action, the broker also renders the candidate's requests **without sending them**. It keeps counts by request name, by part that differs (method, path template, body field names, idempotency) and by render error.
   - Scripts have no shadow. Their evidence is the unit test, the generated checks and the scenarios.
6. **Owner approval** (`connector.approve_owner`) is needed when the version adds, removes or changes an action implementation, changes an effect, raises or lowers a risk class or a blast-radius limit, or changes a script. It comes from an `approver` in the owner team (`VIBESOAR_CONFIG_OWNER_GROUP`, demo `ciso-office`, K5) who is not the author, a contributor or the deployer. A version that changes only reads needs the second admin alone.
7. **Promote to PROD** (`connector.promote`): a platform admin who is not the author, not a contributor since the PROD version and not the deployer (ADR 0011). They confirm:
   - the commit, the content hash, the compiled hash and the script hashes;
   - the shadow runs they reviewed;
   - the justification;
   - for a security fix, `restorePrevious: blocked`.

   The gate is in section 8. The previous PROD version is retired.
8. **Activation.** One row in `connector_activations` is the switch. Every API and worker process polls it, at most every 5 s. Each process loads the compiled value, checks its hash, runs the guardrail suite and the version's replay tests **in that process**, and only then swaps the definition behind the runner. A call in progress finishes on the version it started on, and an action run records its version. If a process refuses the version, it keeps the old one, writes `connector.load_refused`, and the version becomes `degraded`.
9. **Canaries** run right after a promotion or a rollback, and every 15 minutes as today:
   - the canaries of every flow whose source this definition serves (`apps/worker/src/vibesoar_worker/canary/definitions.yaml`);
   - for each action, a **dry-run canary** on a canary entity (`device:canary-ws-01`). Canaries only ever run dry (CG14).

   A failing canary marks the version `degraded`.
10. **Degraded and rollback.** A version is `degraded` when a process refused it, when a canary failed, or when a platform admin or SOC lead marks it so with a reason. Rollback (`connector.rollback`) is one click by any platform admin, as for flows and configuration, but only under all of these conditions:
    - it starts from a `degraded` version;
    - it goes to the immediately previous PROD version;
    - that version still passes **today's** guardrails, kinds and replay tests;
    - its promotion did not record `restorePrevious: blocked`.

    Anything else is a new commit through the whole life cycle.
11. **Evidence** (`connector.evidence_read`, for auditors and platform admins): one bundle per version, holding:
    - the commit and the author;
    - the structural diff;
    - the test, scenario and shadow results;
    - the approvals with their times;
    - the justification;
    - the activations and the processes that loaded the version;
    - the canaries;
    - the rollbacks.

    `connector_activations` is append-only, so "which definition fetched Defender XDR on 2026-11-15 at 10:00" is one query.

**Emergency stop.** Any platform admin or SOC lead may **disable a connector instance** at once, with a reason. Every call to it stops, and its context sections show `unavailable`. The step is audited (one record with the reason, BD-001: no work item) and shown as a banner on the sources dashboard and in the topology, so switching a source off cannot be used to blind detection unseen. Enabling it again needs a second person (K18). This is instance configuration (CF-053); until then it is a flag in `connector_activations`.

**Releases bring new kinds.** A release that adds a kind or changes a params model ships a **proposed version** of each affected definition, authored by KNOTS (`connector.upgrade_proposed`), as ADR 0017 does for configuration. The new action is unavailable until that version is promoted. `vs-connectors check` compiles every PROD definition against the new code before a deploy, so a definition that would no longer compile blocks the upgrade instead of failing at start.

### 6. Guardrails that stay in code

No definition or script can switch these off. The compiler refuses a definition that breaks one, with its path. The loader checks them again in every process, and the broker enforces them on every call. Each is **one function in code** with a test that a definition breaking it is refused.

| # | Guardrail in code | What content may do | Why it is code |
| --- | --- | --- | --- |
| CG1 | **Secrets only through the provider.** The broker resolves the instance's reference for the definition's slot through the `SecretsProvider` on every call and attaches the value at the transport. The schemes are a closed set (`bearer`, `oauth2_client_credentials` with the token cached in the broker's memory only, `api_key_header`); a key in a URL is never allowed. Every value is registered with the redactor, and every response is redacted **before** a mapping or a script sees it. The value never reaches content, a script, the channel, the database, a log, an audit record or the API | name a slot and a scheme | NFR-08: content must never be able to choose or see a credential |
| CG2 | **Egress only to the instance.** The base URL (and the OAuth token URL) is instance configuration, never content. It must match the deployment's egress allowlist (`VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`, host names and CIDRs, required in production) and pass `check_base_url` (TLS; plain `http` only for loopback and `plain_http_hosts`). Before connecting, the host is resolved, every address is checked against the denied ranges (loopback, link-local including `169.254.169.254`, the KNOTS service networks, unless the allowlist names them), and the connection is pinned to the checked address, so DNS rebinding cannot slip in between. No redirects, no proxy from the environment, one transport per instance | — | NFR-02, NFR-09; SSRF |
| CG3 | **Paths stay below the base path.** Each placeholder in a path is one percent-encoded segment (`segment`). The rendered path is normalised and must start with the block's `basePath`. These are refused: `..`, `//`, `\`, `%2e`, `%2f`, `@`, a scheme, a fragment, control characters. A next link must be relative, or absolute on the same origin, on the same path, with only the strategy's `keep` parameters (today's `_next`, generalised) | choose paths below the base path | egress inside one product |
| CG4 | **Inputs only, headers bounded.** A request can carry only its inputs: the kind's validated params, the cursor, the page, `action.*`, `query.*`, the instance's non-secret attributes and constants. A script's request carries the values the script passes, which come from its params and its own instance's responses in this run. Content may set headers that match `^X-[A-Za-z0-9-]{1,64}$`, plus `Accept` and `Content-Type` from an allowlist. Never `Authorization`, `Cookie`, `Host`, `Proxy-*`, `Forwarded`, `X-Forwarded-*` or the idempotency header, which the broker sets | template bodies, queries and the allowed headers | a definition is never a channel for data from another source or another ticket |
| CG5 | **Limits are ceilings.** Per attempt 5 s, connect 2 s, 2 retries, `Retry-After` at most 5 s, 4 MiB per response, JSON depth 32, 200 pages of at most 500 items, a runner call 10 s, an action at most its kind's timeout (600 s at most), an intake read 20 s, `MAX_BATCH` 2,000 items, 64 KiB per item | lower them | NFR-12; denial of service |
| CG6 | **Retries only when safe.** The transport retries `GET`, `DELETE` and requests that carry the idempotency key, and only for 429, 5xx and network errors (today's rule). A write with `idempotency: none` is never retried | — | a write must not happen twice |
| CG7 | **Read mode is enforced, and a read is proven.** A dry run, a preview, `health`, `fetch_events`, `fetch_inventory`, `query`, every shadow and every canary or `testing` run may send only `effect: read` requests (otherwise `write_in_read_mode`). An `effect: read` request is a `GET`, or another method **only if** the purity check proved that this request in this version changes nothing in a TEST tenant. A `native` dry run needs the same proof (K6). A broken proof makes the version `invalid` | declare effects, `native` or `preview` | NFR-16: a dry run must never write, and content must not be trusted to say so |
| CG8 | **Every item is validated.** Mapped output is validated as the SDK models (`ConnectorEvent`, `InventoryItem`, `QueryResult`, `ExecutionResult`, `revalidate_instances="always"`) and against the query kind's result model. Items are rejected one by one and counted (`runner.rejected_count`). Envelopes are checked. After that, the intake's own rules apply: size, depth, time window, `MAX_BATCH`, the normaliser and the canary classification | map fields | NFR-11; one poison item must not block a source |
| CG9 | **Timeouts and breakers per connector and per host** (runner, transport, intake). An error in content is a connector error and degrades one context section, never the work item (NFR-12) | — | resilience |
| CG10 | **The action contract.** Params model and validators, `targets()`, capability, risk floor, blast-radius ceiling, dry-run requirement, `writesPerTarget`, timeout ceiling, `tier0`. An unknown kind is refused (version 1, K2) | raise the risk class, lower the blast radius and the timeout | NFR-16; an implementation must not change what was approved |
| CG11 | **Four-eyes by risk class.** `gate.plan_run` with the bank's rule (`vibesoar_policy.four_eyes`, or the `rbac` domain of ADR 0017 above its floors); the requester never approves; one person fills one step; dry runs need none; the stricter requirement of the planned and the executing version | — | NFR-05 |
| CG12 | **Blast radius and write budget.** The targets come from the kind's `targets()`, and the limit is checked when the run is planned (`exceeds_blast_radius`). At execution, the broker counts the write requests of the run and refuses any beyond `len(targets) × writesPerTarget` (`write_budget_exceeded`), so a script cannot loop over the fleet. Target confinement is checked in TEST (section 5) | — | NFR-16 |
| CG13 | **Idempotency.** The engine's key and its single `queued → running` claim (`actions/service.py`); the broker attaches the key where the definition says; content can neither remove the claim nor set the key | say where the product takes the key | NFR-12 |
| CG14 | **Canaries and `testing` only ever dry run.** `vibesoar_policy.testing.may_run_real_action` and `automation_mode` decide before the engine. The broker refuses every write for a run marked `testing` as well | — | ADR 0015, LT-C1 |
| CG15 | **The script sandbox is the flow sandbox.** `knots.sandbox`: Landlock ABI 6, the seccomp filter (no IP sockets, no `connect`, no `execve`), an empty environment, no `/proc`, no repository, no secrets file, rlimits. The channel's only calls are `request`, `wait` and `result`. Imports are limited to `knots.connector` and an allowlist of pure standard library modules. Output is validated, and the error summary names the exception type, the line and a reason code, never a value | write the logic | ADR 0011, KT-N1: author code next to credentials only through a broker |
| CG16 | **Every run is audited, and logs carry codes.** Action run events carry `connectorId`, `connectorVersion`, `implementation` (`declarative`, `script`) and the content hash. Every step of section 5 writes one audit record. The broker logs the connector, the request name, the effect, the status, the duration and an error code; never a rendered path, a query string, a body or a response | — | NFR-06, NFR-07, NFR-15 |
| CG17 | **Who may do what.** Reads of definitions, versions, diffs, tests and run counts: `platform_admin`, `soc_lead`, `auditor` (read only). Sync, deploy, promote, rollback: `platform_admin` only. Promotion by another admin. Owner approval by a business `approver` of the owner team. A gainer of nothing: the rules of the content pipeline are code (G17 of ADR 0017) | — | NFR-04, NFR-05 |
| CG18 | **Fail closed on load.** A version that cannot be read, verified or loaded is never loaded. A connector without a loadable version is not called: its sections show `unavailable` and `/readyz` reports `connector_unavailable:<id>` without failing the whole process. No fallback to code that was not promoted, except the shipped baseline at first start (section 9) | — | NFR-12; a broken definition must never mean "call anything" |
| CG19 | **Tier 0 stays code.** Kinds marked `tier0` (`pam.*`, `pim.*`) and the JIT path of ADR 0005 can only be implemented by code connectors (K3) | — | a privileged session is the bank's most sensitive path |
| CG20 | **Cross-domain dependencies.** A promotion is refused if it removes an action that a PROD playbook uses (`action_in_use`), or if it raises the risk of an action above the `maxRiskClass` a switched-on automation rule was approved with (`automation_risk_raised`), until that rule is approved again (K14) | — | a connector change must not silently widen an automation |

**Amendment to ADR 0017 (G18).** The `connector.*` actions may be granted in the RBAC document like `flow.*`. A grant of a mutating `connector.*` action to any kind other than `admin` is refused, and the gate of connector versions is code.

### 7. Who authors and promotes, the relation to ADR 0017, and what the UI shows

**Segregation of duties** is that of flows:

- platform admins author, deploy and promote, with promotion by another admin;
- SOC leads read and may mark a version degraded;
- analysts do not change connectors;
- auditors read everything, including the evidence.

Changes to actions also need the business side: an `approver` of the owner team (K5).

**Relation to ADR 0017:**

- **`connectors` (CF-053)** becomes the **instance** domain: `config/connectors/instances.yaml`, holding instance id, definition id, base URL, auth URL, tenant and other non-secret attributes, slot → `secrets_ref` id, enabled, and step providers. Its guardrails are CG2 (egress allowlist, TLS) and "references only, never values". A new instance or a changed base URL needs owner approval. Until CF-053, `vibesoar_worker.connectors.instances` derives the instances from today's env (one mock world URL, tenant `prod`, slot `api-token` → `<id>/api-token`), so nothing changes (K9).
- **`response` (CF-055)** holds playbooks and automation rule definitions. They name action ids. CG20 joins the two domains: each domain's gate checks the other's PROD versions. A playbook stays YAML and orchestrates actions **across** products, with approvals between the steps. A script implements **one** action against **one** product. Neither replaces the other.
- **`rbac`:** the `connector.*` actions (section 9) go into the policy tables now (CN-001), and into the RBAC document once CF-011 has landed, with G18.
- **The shared machinery:** the content repository (`ContentRepository`, CF-020), the justification (C7, amended by BD-001), the activation and load reports (CF-021), break-glass and the evidence pattern. This backlog builds on them (K11).

**The UI** (Admin → Connectors, next to Flows; CN-030):

- **The connectors list:** each definition with its PROD and TEST versions, its instance (the host, for admins), "loaded by n of n processes", and the live health and intake state from the topology (GP-011).
- **A connector page:**
  - *Overview:* product, capabilities, role (source, connector or both), the flows that read it, the actions.
  - *How KNOTS calls it:* every named request as a table (method, path template, effect, paging, the mapping per field), and the YAML read only. The page shows no secret and no reference value; a slot is shown as "api-token (mapped)".
  - *Versions and diff:* a structural diff (requests, effects, mappings, actions, limits; wider in one colour, narrower in another) and the text diff.
  - *Tests:* replay, generated checks, scenarios.
  - *Shadow:* read shadow (`same`, `changed` with field names, `new`, `missing`) and plan shadow.
  - *The promotion gate* checklist with its evidence, owner approval, canaries, mark degraded, rollback, emergency stop.
  - *Evidence:* for auditors.
- **An action page:**
  - the kind's contract, shown as data from code: the params schema, the targets, the risk floor, the blast-radius ceiling, the dry-run modes;
  - the implementation: the request, or the script as read-only text with its test and coverage;
  - the effective risk class and blast radius;
  - the playbooks and automation rules that use it;
  - recent runs as counts by status and duration (for admins, from `topology_counts()`; never a target, a parameter or a work item).
- **The flow page** names its input ("Input: connector `defender-xdr` v1, `GET …/alerts_v2`, next-link paging") with a link to the connector page. This is the link the user missed.
- **Admin → Topology (GP-013):** a node's panel gets "Open connector" next to "Open flow", for the same roles. The connector id is checked with the id pattern before it becomes a link.

### 8. Concretely: routes, the gate, tables, roles

**Routes** (`apps/api/src/vibesoar_api/connector_content/`). `GET /connectors` (statuses) stays as it is. Refusals are 409 with the failing check, or 403 for four-eyes reasons:

| Route | Who | What |
| --- | --- | --- |
| `GET /connectors/definitions` | readers | definitions with PROD and TEST versions, instance, loaded state |
| `POST /connectors/definitions/sync` | `platform_admin` | register new commits as versions; validation queued |
| `GET /connectors/{id}/versions`, `.../versions/{v}` | readers | documents, compiled view, checks, status |
| `GET .../versions/{v}/diff?against=prod\|{v}` | readers | structural and text diff |
| `POST`, `GET .../versions/{v}/test-runs` | `platform_admin`; readers | replay tests, guardrail suite, script unit tests |
| `POST .../versions/{v}/deploy-test` | `platform_admin` | `validated` → `in_test`, with the justification; starts scenarios and shadow |
| `POST`, `GET .../versions/{v}/scenario-runs` | `platform_admin`; readers | generated checks and the author's scenarios in a TEST tenant |
| `GET .../versions/{v}/shadow-runs` | readers | read and plan shadow counts |
| `POST .../versions/{v}/approve-owner` | `approver` in the owner team, not the author | owner approval of an action change |
| `GET .../versions/{v}/promotion-gate` | readers | the checks with evidence |
| `POST .../versions/{v}/promote-prod` | another `platform_admin` | `ConnectorPromote`: commit, hashes, reviewed shadow ids, justification, `restorePrevious` |
| `POST .../versions/{v}/mark-degraded` | `platform_admin`, `soc_lead` | with a reason |
| `POST /connectors/{id}/rollback` | `platform_admin` | `ConnectorRollback`: confirmed from and to |
| `POST /connectors/{id}/emergency-stop`, `.../resume` | `platform_admin`, `soc_lead`; resume by another person | stop all calls to the instance at once (section 5) |
| `GET /connectors/{id}/actions/{actionId}` | readers | the kind, the implementation, the dependants, run counts |
| `GET .../versions/{v}/evidence`, `GET /connectors/{id}/as-of?at=` | `auditor`, `platform_admin` | the evidence bundle; the version in force at a time |

**The promotion gate** (`vibesoar_policy.connectors.connector_promotion_allowed`, shown like `PromotionGate`):

| Check | Passes when |
| --- | --- |
| `schema` | the version compiled (`validated`) |
| `kinds` | every action and query implements a known kind within its floor and ceilings |
| `guardrails` | the guardrail suite passed on exactly this compiled hash |
| `replay` | every replay test passed; every script's unit test passed at 100 % line coverage |
| `read_purity` | every `effect: read` request that is not a `GET`, and every native dry run, passed the purity check for this version |
| `scenarios` | the last TEST run of every generated check and every author scenario of this commit passed (ADR 0015 rule: a later failure overrides an earlier pass) |
| `shadow` | for a changed read, at least 3 reviewed read shadow polls without `missing` items, or with `missing` items the promoter confirmed; for a changed declarative action, the plan shadow of the PROD runs during TEST was reviewed (waived when none ran, or for a first promotion). For a Bronze notebook whose endpoint changed: an approved audited waiver that still binds (amendment of 2026-11-20) |
| `dependencies` | no `action_in_use`, no `automation_risk_raised` (CG20) |
| `owner_approval` | not needed for read-only changes; otherwise an owner approval of this version and hash |
| `four_eyes` | the promoter is a platform admin other than the author, any contributor since PROD and the deployer |
| `justification` | the version was deployed with a valid justification, and the promoter gives one (K15, BD-001) |

**Tables** (migration 0020, CN-001; 0019 is CONFIG's CF-001):

- `connector_versions`:
  - `id`, `connector_id`, `version` (sequence per connector);
  - `commit_sha`, `content_sha256`, `compiled` (jsonb), `compiled_sha256`, `script_hashes` (jsonb), `schema_version`;
  - `reads_changed`, `actions_changed`, `owner_approval_required`;
  - `status`;
  - `author_id`, `contributor_ids`, `deployed_by`, `promoted_by`, `promoted_at`, `restored_by`;
  - `justification`, `restore_previous`.

  The content columns are insert-only, and status changes follow a state machine (both triggers).
- `connector_checks`, `connector_test_runs`, `connector_scenario_runs`, `connector_shadow_runs` (counts, field names and request names only).
- `connector_activations` (append-only: connector, version, from version, kind `promote`, `rollback`, `baseline`, `upgrade`, `break_glass`, `stop` or `resume`, by whom, when) and `connector_loads` (process, connector, version, status, loaded at, last seen).
- `action_runs` gains `connector_version`, `planned_connector_version`, `implementation` and `content_sha256`.
- `approvals` gains the subject type `connector_version`.

**Roles and actions** (the rules in the policy tables now, with G18 in the RBAC document later; K17):

- `connector.read`: `platform_admin`, `soc_lead`, `auditor`.
- `connector.sync`, `connector.deploy`, `connector.test_run`, `connector.promote`, `connector.rollback`: `platform_admin`.
- `connector.mark_degraded`, `connector.emergency_stop`: `platform_admin`, `soc_lead`.
- `connector.approve_owner`: `approver` in the owner team.
- `connector.evidence_read`: `auditor`, `platform_admin`.

**Audit events:**

- `connector.versions_synced`, `.validated`, `.deployed_to_test`, `.tests_run`, `.scenarios_run`, `.shadow_recorded`;
- `.owner_approved`, `.promoted_to_prod`, `.loaded`, `.load_refused`, `.degraded`, `.rolled_back`;
- `.emergency_stopped`, `.resumed`;
- `.baseline_activated`, `.upgrade_proposed`, `.break_glass`, `.evidence_read`.

From deploy-test on, each one carries the justification. None is an activity entry: there is no work item (BD-001).

**Break-glass** (runbook): `vs-connectors activate --connector <id> --version <n> --reason <text>` on the host with the database owner role, and `vs-connectors stop --connector <id>`. Both write a signed audit checkpoint at once (ADR 0006), and a banner shows until a second admin acknowledges it.

### 9. Migration from today's code, without a behaviour change

1. **Kinds (CN-010).** Today's params models and the facts of all 29 `ActionSpec`s and 31 query kinds (the tier-0 ones marked) move verbatim into `vibesoar_connector_sdk.kinds`. The mocks build their specs from the kinds. A golden snapshot of `GET /actions` (`catalog.definitions()`) is written in the same commit.

   **Proof:** the snapshot is equal, and every existing test of `packages/connector-sdk`, `packages/connectors-mock`, `apps/worker/tests/actions` and `apps/worker/tests/playbooks` (260 test functions) passes unchanged.
2. **Schema, compiler and broker (CN-011, CN-012).** Both are pure code with their own tests. Nothing calls them yet.
3. **The baseline definitions (CN-013).** The 17 definitions in `connectors/` reproduce `wire.py` and `RemoteConnector`. A test compares them with `wire.py` as long as `wire.py` exists on the client side. The proof has three parts:
   - a **golden wire log**: every HTTP request the remote test suite sends is recorded for `RemoteConnector` and for `DeclarativeConnector(baseline)`, as method, path, sorted query, header names and body hash. Both logs must be **byte for byte equal**;
   - the cases of `packages/connectors-mock/tests/remote/` run through both implementations, in a new module, with the existing tests untouched;
   - the CI job `connectors:content-equivalence` runs `apps/worker/tests/{actions,playbooks,signal_intake,flow_runs,enrichment,detection,inventory}` and `apps/api/tests/{actions_api,firewall,topology}` with `VIBESOAR_CONNECTOR_SOURCE=content-baseline`.

   No test is changed or weakened.
4. **One loader (CN-014).** Every process builds its connectors through `vibesoar_worker.connectors` and `vibesoar_api.connector_runtime`, with `VIBESOAR_CONNECTOR_SOURCE=code` (the default, today's objects) or `content-baseline`. Proof: both sources pass the same tests.
5. **Version 1 in the database (CN-020, CN-021).** On first start with no activation, the shipped baseline becomes version 1 of each definition: `in_prod`, promoted by KNOTS, audited as `connector.baseline_activated` with its compiled hash. No four-eyes is needed, because its wire log is identical to the code that ran before. The demo reset commits the same files to `var/flows-repo/connectors/`, so the first change has a parent to diff against.
6. **Cut-over (CN-021, last step).** The default becomes `content`, and the client half of `remote/` (`RemoteConnector`, `connect_suite`, `connect_sources`) is deleted. `wire.py` keeps the server side of the mock world. The in-process mocks (`VIBESOAR_DEMO_CONNECTORS=mock`) stay as test fixtures. The golden wire log stays forever, as the record that the migration changed nothing.

### 10. Threats and answers

These are the proposed entries for `docs/threat-model.md`, a new section 15 "Connectors and actions as content". Section 14 is reserved for CF-040. CN-040 writes them, each with a named test. This ADR does not write them there.

| ID | STRIDE | Threat | Answer | Residual |
| --- | --- | --- | --- | --- |
| CN-T1 | I | **Exfiltration through a crafted connector**: a definition or script sends PROD data to another host, or carries data from another source out | Egress only to the instance's base URL, which is configuration on an allowlist, never content (CG2); paths below the base path, next links same origin and path (CG3); a request carries only its inputs (CG4); a script has no socket (CG15); a dry run, a shadow and a canary only read (CG7) | A script can write data it read from its own instance back into that same product (for example into a comment). Owner review of every script, and the write budget |
| CN-T2 | I, E | **Credential theft**: content reads, echoes or redirects a token | The value is resolved and attached by the broker only (CG1), never visible to content or the sandbox (no environment, no secrets file, no `/proc`); every response is redacted before content sees it; no key in a URL; the header set is bounded (CG4); the slot → reference mapping is instance configuration | A product that echoes the token in an unregistered transformed form (for example base64) would pass the redactor; the token would still stay inside the product's own answer to its own action |
| CN-T3 | E | **An action script widens its blast radius**: it loops over the fleet, or acts on other objects than its targets | Targets from code (`targets()`), the limit at plan time (CG12); the write budget at execution; target confinement in TEST; four-eyes and owner approval of every script change; risk only raised, never lowered (CG10) | A logic bomb that behaves differently against the real product than against the mock world. The script never sees the base URL or the tenant, the review, canaries |
| CN-T4 | T | **A malicious candidate** hides a change (YAML tricks, Unicode look-alikes, a huge file, a request renamed to look harmless, a write declared as a read) | Strict schema, safe loader, size caps, unknown keys refused; review on the **compiled** structural diff; every effect shown; a non-`GET` read only with the purity proof (CG7); second admin, owner approval for actions | A wrong mapping that drops events. The read shadow shows `missing`, and the sources dashboard shows a drop |
| CN-T5 | T | **Rollback to a dangerous version** (one replaced because it leaked or was too wide) | Rollback only from `degraded`, only to the immediately previous PROD version, only if it passes today's guardrails, kinds and replay tests, never past `restorePrevious: blocked` | A promoter who wrongly allows a restore. The evidence shows the choice |
| CN-T6 | I, E | **SSRF through the base URL** (cloud metadata, the database, Keycloak, an internal admin interface) | The base URL is not content; instance changes have owner approval (CF-053); the deployment allowlist; the resolved-address check against denied ranges with a pinned connection (no rebinding); TLS; no redirects; no environment proxy (CG2) | An allowlisted host that is itself an open proxy. Runbook: network egress firewall per worker |
| CN-T7 | T, D | **A dry run that writes**, or a canary that acts | Read mode in the broker (CG7); native dry runs only with the purity proof; canaries and `testing` dry only, decided twice (CG14) | The purity proof is against the mock world's model of the product. A product whose real dry-run flag differs from the model. Owner review |
| CN-T8 | T | **Idempotency bypass**: a crash or retry acts twice | The engine's claim, key and retries are code (CG6, CG13); writes without product idempotency are not retried | A product without idempotency, after a timeout whose request did reach it. The run fails and a person checks, as today |
| CN-T9 | D | **Denial of service** through content (huge pages, endless paging, slow scripts) | Ceilings in code (CG5), `MAX_PAGES`, per-source timeouts and breakers (CG9), sandbox rlimits and the action timeout; the read shadow is capped at a quarter of the polls | none known |
| CN-T10 | T, I | **A poisoned product response** (compromised product, deep JSON, oversize, injection into a mapping) | Size, depth and per-item validation (CG8); mappings evaluate nothing; responses go to flows in the sandbox | none known beyond ADR 0013 |
| CN-T11 | E, R | **One admin promotes their own connector**, or two collude to change an action | Four-eyes as for flows (CG17); owner approval by the business side for action changes; every step audited, and every run carries its version (CG16) | Collusion of two admins and the owner approver. The evidence bundle is reviewed by internal audit |
| CN-T12 | T | **Approval for one implementation, execution with another** | Approvals bind to the kind and params (code); both versions are recorded; the stricter requirement of the two applies | none known |
| CN-T13 | T | **A connector change silently changes what the SOC sees** | Read shadow (`missing`, `changed` field names); the source canaries after promotion; source dashboard counts; SOC leads read every version and may mark it degraded | A drop that matches the shadow sample by chance. Intake counts per source |
| CN-T14 | T | **A connector change breaks or widens a playbook or automation** | `action_in_use`, `automation_risk_raised` (CG20); playbooks checked against the catalog (`library.check`) | none known |
| CN-T15 | S | **Approval replay onto different content** | Approvals bind to the version id and its hashes; a new commit is a new version without approvals | none known |
| CN-T16 | I | **Leaks through logs and errors** (rendered paths with user names, IPs, query strings) | The broker logs request names and codes only (CG16); errors name the service, the status and at most the product's error code (LR-11); script errors carry type, line and a reason code | none known |
| CN-T17 | T, D | **Blinding detection** by an emergency stop or by disabling a source | Stop is audited, a banner on the sources dashboard and the topology; resume by another person; intake lag metrics alert | A stop is immediate by design. The SOC sees it at once |
| CN-T18 | T | **The git history is forged** | Hashes at sync, checked again at deploy and promote; the compiled value is what runs | KT-N7: the local mock trusts git authors. GitLab with verified pushers or signed commits before production |

## Consequences

- Fetch code and action implementations become visible and changeable, as the user asked. "Where is the code that fetches Defender data" has an answer in the UI: the flow links to its connector, and the connector page shows the request. A bank adapts a connector to a vendor API version or adds a product the mock world models without a KNOTS release, with the same controls as for flows:
  - git history and a reviewed structural diff;
  - generated tests and scenarios against a TEST tenant;
  - a shadow on real traffic;
  - two people, and the owner team for every action change;
  - canaries, a bounded rollback and evidence.
- What is fixed and what is configurable is written down as a closed list, in code, with tests (CG1 to CG20). Credentials and egress never become content.
- A definition is data a non-developer can read. Scripts are the exception for actions, at the cost of a sandboxed process per run.
- New products need a model in the mock world before their definition can be promoted (K13). This is real work per product, and the price of testing effects before PROD.
- During TEST the product sees up to 25 % more reads (read shadow). Every process polls one more activation row.
- The connector SDK gains a schema, a compiler, a broker and the kinds. The worker gains a connector loader, a scenario harness for connectors and a script runner. `make check` gains `connectors-test` and the equivalence job.
- The demo reset gets one more step, `connectors`, after `flows`.
- Developers keep the vocabulary: kinds, schemes, paging strategies, filters and guardrails. Banks keep the integrations.

## Alternatives considered

- **Keep connectors as product code** (Python plugins per product). Rejected: the user wants the integration code as content, and every vendor API change would be a release.
- **Sandboxed code for everything, reads included.** Rejected:
  - polls run every 5 s at volume, and a kernel start costs about a second;
  - every product today is one paged request, which a definition expresses;
  - code that reads at volume is the widest channel for hiding a drop.

  Reads stay declarative; new strategies come with releases.
- **Declarative only, no scripts.** Viable, and the safest. It is not the default because multi-step actions are common in real products (lookup then act, asynchronous product actions), and each new step type would need a release. Open decision K1 keeps it as the fallback.
- **Vendor SDKs (Microsoft Graph SDK, FortiOS libraries) inside the sandbox.** Rejected: they need network and credentials inside the sandbox, and they add large dependencies (NFR-10).
- **The base URL in the definition.** Rejected: it would make egress and SSRF a matter of content (CG2).
- **Hand the credential to the sandbox for one run.** Rejected: content would hold the credential, however briefly (CG1).
- **A WebAssembly sandbox for scripts.** Considered. It adds a runtime dependency, while the flow sandbox (Landlock and seccomp, KT-N1) is already proven and reviewed.
- **Import vendor OpenAPI documents as definitions.** Deferred: useful as an authoring aid that drafts the requests, but the effects, mappings and kinds still need a person.
- **Database rows edited in an admin page, without git.** Rejected for the same reasons as for flows and configuration (ADR 0011, ADR 0017).

## Open decisions for the user

Each has a recommendation, which the backlog uses as its default (`docs/history/connectors/CONNECTORS_BACKLOG.md`, decisions K1 to K18).

**Answered on 2026-11-02.** The user accepted every recommendation below as it stands. The answers are K1 to K18 of `docs/history/connectors/CONNECTORS_BACKLOG.md`, section 1:

| # | Decision | Answer |
| --- | --- | --- |
| 1 (K1) | Declarative or code | Reads declarative only; actions declarative by default, a sandboxed Python script for multi-step actions; both call only their definition's named requests through the broker |
| 2 (K2) | The action contract | Action and query kinds stay code; no custom kinds in version 1 |
| 3 (K3) | Tier 0 | `cyberark`, `entra-pim` and the JIT path stay code connectors |
| 4 (K4) | Where content runs | Definitions in the API and the worker; scripts only in the worker's sandbox |
| 5 (K5) | Who approves | A second `platform_admin` always; for any action, effect, risk class, blast radius or script change also an `approver` of `VIBESOAR_CONFIG_OWNER_GROUP` (demo `ciso-office`, `sbrunner`) |
| 6 (K6) | Native dry runs | Only with the purity proof of the version in a TEST tenant; otherwise reads only |
| 7 (K7) | Shadow | Changed reads: at least 3 reviewed read shadow polls, on at most every 4th PROD poll; declarative actions: plan shadow; scripts: no shadow |
| 8 (K8) | Where the content lives | The flows repository, folder `connectors/<id>/`, the same author mapping |
| 9 (K9) | Connector instances | ADR 0017's `connectors` domain (CF-053); until then derived from env |
| 10 (K10) | Egress | The required allowlist `VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`, the resolved-address check with a pinned connection, a network egress firewall per worker |
| 11 (K11) | Order | N0 and N1 now; N2 and later after CONFIG's CF-020 and CF-021 |
| 12 (K12) | Scripts | Python in the flow sandbox, SDK `knots.connector`, replayed responses, 100 % line coverage, a pure standard library allowlist, one script per action |
| 13 (K13) | Products the mock world does not model | Not promotable in version 1 |
| 14 (K14) | Dependencies with playbooks and automations | Refuse the promotion (`action_in_use`, `automation_risk_raised`) |
| 15 (K15) | Justification (was: change work item) | Required at deploy-test and promotion: plain text, 20 to 2000 characters; no work item (amended 2026-11-03, BD-001) |
| 16 (K16) | The first real changes | `defender-xdr` v2 (native Graph mapping) by `admin1`, promoted by `admin2`; then `endpoint.isolate` v2 as a script with owner approval by `sbrunner` |
| 17 (K17) | Rights for `connector.*` | In the policy tables now (CN-001: `engine.RULES`, `vibesoar_policy.connectors`); in the RBAC document after CF-011, with G18 |
| 18 (K18) | Emergency stop | Any `platform_admin` or `soc_lead` stops an instance at once; resuming needs a second person (enforced in the policy and by a trigger on `connector_activations`) |

1. **K1, the split.** Recommendation: reads declarative only. Actions declarative by default, with sandboxed Python scripts for multi-step actions. Both can call only the named requests of their definition, through the broker. The fallback, if you prefer the safest option, is declarative only, with new step types added by releases.
2. **K2, the action contract.** Recommendation: action and query kinds stay code (params, targets, risk floor, blast-radius ceiling, dry run, write budget), and no custom kinds in version 1. Later, custom kinds with a risk floor of `high`, a blast radius of at most 5 and a mandatory dry run.
3. **K3, tier 0.** Recommendation: CyberArk, Entra PIM and the JIT path of ADR 0005 stay code connectors in version 1.
4. **K4, where content runs.** Recommendation: definitions are interpreted by code in the API and the worker. Scripts run only in the worker's sandbox, never in the API.
5. **K5, who approves.** Recommendation: always a second platform admin. When an action, an effect, a risk class, a blast radius or a script changes, also an `approver` of the owner team (`VIBESOAR_CONFIG_OWNER_GROUP`, demo `ciso-office` with `sbrunner`). Owner teams per capability later.
6. **K6, native dry runs** (a write method with the product's own what-if flag). Recommendation: allowed only with the purity proof in a TEST tenant, and listed in the gate. Otherwise a dry run sends reads only. The baseline needs it, because the mock world's dry run is a `POST`.
7. **K7, shadow.** Recommendation: for changed reads, at least 3 reviewed read shadow polls, with the shadow on at most every 4th poll (at most 25 % more reads on the product). Plan shadow for declarative actions. No shadow for scripts, which rely on the generated checks and scenarios.
8. **K8, where the content lives.** Recommendation: the content repository of flows and configuration, folder `connectors/<id>/`, with the same author mapping. GitLab with verified pushers before production (KT-N7).
9. **K9, connector instances.** Recommendation: they are ADR 0017's `connectors` domain (CF-053), run before any bank uses content connectors outside the demo. Until then, an env-derived resolver reproduces today's single mock world instance.
10. **K10, egress.** Recommendation: a required deployment allowlist (`VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`), the resolved-address check with a pinned connection, and in the runbook a network egress firewall per worker as an independent layer.
11. **K11, order against `docs/history/config/CONFIG_BACKLOG.md`.** Recommendation: CN-001 to CN-014, the no-behaviour-change refactoring, may start once this ADR is accepted. CN-020 and later start after CONFIG's CF-020 and CF-021 are merged, to reuse the content repository, the change work item (since BD-001 the justification) and the activation pattern.
12. **K12, scripts.** Recommendation: Python in the flow sandbox, the `knots.connector` SDK, replayed responses, 100 % line coverage, stdlib allowlist, one script per action.
13. **K13, products the mock world does not model.** Recommendation: not promotable in version 1. Later, TEST instances against a vendor's sandbox tenant (CF-053 TEST instances), with read-back checks instead of digests.
14. **K14, dependencies with the response domain.** Recommendation: refuse the promotion (`action_in_use`, `automation_risk_raised`) rather than switching rules off automatically.
15. **K15, change work item.** Recommendation: required, as decision C7 of ADR 0017. **Amended 2026-11-03 (BD-001):** a mandatory justification instead, as C7.
16. **K16, the first real changes in the demo.** Recommendation: `defender-xdr` v2 (the native Graph mapping, with a native mode of the mock world). It is a read change by `admin1`, promoted by `admin2` after the read shadow, and it is the user's own example. Then `endpoint.isolate` v2 as a script (look up, then isolate), with owner approval by `sbrunner`.
17. **K17, rights for `connector.*`.** Recommendation: in the policy tables now, and in the RBAC document after CF-011, with guardrail G18 (mutating `connector.*` actions only for the `admin` kind).
18. **K18, the emergency stop.** Recommendation: any platform admin or SOC lead stops an instance at once, with a reason, a banner and an audit record (BD-001: no system note, there is no work item). Resuming needs a second person.
