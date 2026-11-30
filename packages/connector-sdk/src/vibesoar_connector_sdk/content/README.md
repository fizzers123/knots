# Connector definitions as content (`vibesoar_connector_sdk.content`)

The schema of `connector.yaml`, the safe loader, the compiler to `plan.CompiledDefinition` with its canonical hash, the static guardrail suite and the structural diff (ADR 0018 sections 4 to 6, CN-011). Pure code with its own tests. **Nothing calls it at runtime yet**: no byte any connector sends changes. The broker (CN-012) consumes the compiled value; the baseline definitions (CN-013), the loaders (CN-014) and the life cycle (CN-020, CN-021) call the functions below.

```python
from vibesoar_connector_sdk.content import (
    compile_definition,
    read_folder,
    structural_diff,
    verify_compiled,
    DefinitionRefusedError,
)

folder = read_folder("defender-xdr", files)  # {"connector.yaml": b"...", "actions/x.py": b"..."}
result = folder.compile()  # or compile_definition(yaml_bytes, scripts=..., expected_id=...)
result.compiled  # plan.CompiledDefinition
result.canonical_json, result.sha256  # what connector_versions.compiled and compiled_sha256 hold
result.script_hashes  # connectors/<id>/actions/*.py -> SHA-256 (scripts and their tests)
result.purity  # CG7: non-GET reads and native dry runs that need the purity proof
result.summary()  # ConnectorVersionSummary
folder.content_sha256  # connector_versions.content_sha256

compiled = verify_compiled(row.compiled, row.compiled_sha256)  # every process, before it loads
diff = structural_diff(prod.compiled, candidate.compiled)
diff.reads_changed, diff.actions_changed, diff.owner_approval_required  # vibesoar_policy.connectors
diff.to_contract("defender-xdr", version=2, against_version=1)  # ConnectorDiff
```

Every refusal raises `DefinitionRefusedError`. Its `refusals` are `Refusal(path, reason, guardrail)`: a schema path (`requests.alerts.path`, `connector.actions.endpoint.isolate.riskClass`), a reason code from the closed catalog `RefusalReason`, and the guardrail (`CG3`) where one is the reason. `refusal.check` is the `ConnectorCheckKind` it fails (`schema`, `compile`, `kinds`, `guardrails`) and `refusal.failure()` the `ConnectorFailure` of a `connector_checks` row. Messages and paths never carry a value: a key outside `[A-Za-z0-9_.-]` is written with `_` in its place (`query.$filter` becomes `query._filter`).

## Layout

| Module | What |
| --- | --- |
| `safe_yaml.py` | the safe loader: events only, no constructors |
| `schema.py` | `DefinitionDocument`: the document as written, strict, camelCase |
| `templates.py` | template parsing: literal parts and placeholders |
| `compiler.py` | document to `CompiledDefinition`, canonical JSON and SHA-256, `verify_compiled`, `summarize` |
| `guardrails.py` | the static guardrail suite, one function per guardrail |
| `diff.py` | the structural diff |
| `folder.py` | a definition folder: allowed files, sizes, the content hash |
| `refusals.py` | `RefusalReason`, `Refusal`, `DefinitionRefusedError`, `schema_path` |
| `statements.py` | the template check of named statements (LY-032, LY-T10) |
| `notebooks.py` | a notebook's declared requests plus its source's manifest to a `CompiledDefinition`, the notebook diff (NB-011) |
| `capability.py` | a capability folder: its files, `capability.yaml`, conflicts, homes (NB-011) |
| `layout.py` | FT-012: where a notebook lives in its capability folder, the one resolver of ids and paths, the flat test copy |

## The safe loader

The document is built from PyYAML's parser events, never by its constructors, so no object is ever made from a tag. Refused, each with the path where it occurs:

- anchors, aliases and the merge key `<<`;
- every explicit tag (`!!python/object`, `!!str`, `!custom`);
- duplicate keys, non-string keys and keys outside printable ASCII (a Unicode look-alike action id such as `endpoint.isolаte` with a Cyrillic `а`);
- plain scalars YAML 1.1 and 1.2 read differently (`yes`, `on`, `0777`, `0x1f`, `1:30`, `2026-11-02`, `.inf`, `1e3`): quote them;
- control, format (bidi overrides, zero width), private-use, unassigned and line-separator characters;
- more than one document, a document that is not a mapping, nesting deeper than 32;
- more than 256 KiB, or bytes that are not UTF-8.

The folder (`folder.py`) holds `connector.yaml`, `actions/<name>.py` and `actions/test_<name>.py`, `fixtures/*.json` and `scenarios/*.yaml`; any other file, a symbolic link or a file that is not UTF-8 is refused. At most 256 KiB for the definition, 64 KiB per script, 2 MiB in all. The content hash is the SHA-256 of one line per file, sorted by path: `<content path>\0<sha256>\n`.

## The schema

ADR 0018 section 4, schema version 1. Unknown keys are refused, and so is a key spelled as its Python name (`base_path` instead of `basePath`), which pydantic would otherwise ignore beside the real key.

```yaml
schemaVersion: 1
id: defender-endpoint # the folder's name
product: Microsoft Defender for Endpoint
capabilities: [detection] # every action kind's capability must be listed
auth: { scheme: bearer, slot: api-token } # api_key_header also names its header
headers: { X-Mock-World-Tenant: "{{ instance.tenant }}" } # on every request
source: # the signal intake
  basePath: /graph/defender-xdr/v1.0/security
  health: { request: health }
  events: { request: alerts, record: { id: /id, kind: { const: alert }, occurredAt: /createdDateTime } }
  inventory: { request: machines, record: { entityId: /x, kind: /y, displayName: /z } }
connector: # actions and queries
  basePath: /mde/api
  health: { request: health }
  actions:
    endpoint.isolate: { request: action } # one request
    endpoint.release_isolation: { request: one, forEach: params.deviceIds } # one per item
    endpoint.block_ioc: { script: actions/endpoint_block_ioc.py, uses: [lookup, block] }
    # each may set riskClass (higher), blastRadiusLimit and timeoutSeconds (lower), dryRun
  queries: { device: { request: query } }
  events: { request: alerts, record: { id: /x, kind: /y, occurredAt: /z } } # the product's own
  inventory: { request: machines, record: { entityId: /x, kind: /y, displayName: /z } }
requests:
  action:
    effect: write # read | write
    method: POST # GET POST PUT PATCH DELETE
    path: "/actions/{{ action.id | segment }}"
    query: { top: "{{ page.size }}" }
    headers: { Accept: application/json }
    body: { parameters: "{{ params | json }}" } # or one template
    params: { name: hostname } # a script's request: a type, or { type, pattern, maxLength }
    response: { model: execution_result } # or { envelope: { list, next }, truncated: /ptr }
    # model: health_report | execution_result | status_ok | taxii_status (AN-034, below)
    paging: { strategy: next_link, keep: [since, top] } # none | next_link | skip_top (skipParam, topParam)
    dryRun: { native: /dryRun } # a write's what-if field (K6)
    idempotency: { header: Idempotency-Key } # or { body: /key } or none; every write names one
limits: { pageSize: 500, maxPages: 200 }
```

Compile rules beyond the shape:

- **Templates** are literal text and `{{ ref | filter }}` placeholders, parsed, never evaluated: no expressions, statements (`{% %}`), comments (`{# #}`) or filter chains. Filters: `segment`, `query`, `json`, `iso8601`, `odata_datetime`, `odata_string`, `entity_key`.
- **Requests** are referenced by the blocks; an undeclared one is `request_not_declared`, an unreferenced one `request_unused`.
- **Records** map exactly the SDK fields (events: `id`, `kind`, `occurredAt`, optional `entityIds`, `payload`; inventory: `entityId`, `kind`, `displayName`, optional `attributes`) to a JSON pointer, `{ const }` or `{ from, drop }`.
- **Dry runs:** without `dryRun` an action is `native` when its request declares a dry-run field, otherwise `preview`. A script's dry run is always `preview`.
- **Scripts** are `actions/<action id with _>.py`, one per action, with `actions/test_<same>.py` in the folder; `uses` names declared requests only.
- **Named statements** (LY-032): `requests.<name>.statements.<template>` with `text`, `views` (`<catalog>.<schema>.<view>`), an optional `entityKind` and `parameters` (`{ type: STRING | BIGINT | INT | BOOLEAN | DATE | TIMESTAMP, value: <template> }`); such a request is a `POST` read paged by `statement_chunks` with the envelope `{ list: data_array, next: next_chunk_internal_link }` and `truncated: /manifest/truncated`, and its body may not set `statement` or `parameters`. The **template check** (`statements.py`, at compile and in the guardrail suite, CG4 and CG7) refuses, at `...statements.<template>.text`: not exactly one `SELECT` (`statement_not_one_select`, `statement_keyword_not_allowed` for `WITH`, `UNION`, `INSERT`, `DROP`, `SET`, `USE`, `CALL` ...), a `;` (`statement_separator`), a comment (`statement_comment`), a string, quoted identifier or number outside a percentile (`statement_literal`), `{{`, `${`, `?` or `%` (`statement_interpolation`), a character outside the allowlist (`statement_character_not_allowed`), a function outside the allowlist (`statement_function_not_allowed`: never `secret`, `read_files`, `http_request`), a `FROM` or `JOIN` outside the declared views or a `,` table list in a `FROM` clause, whatever it names (`statement_view_not_declared`: views are combined only with `JOIN`), anything after a view but an optional alias and the next join or clause, so never time travel (`VERSION AS OF`, `TIMESTAMP AS OF`, which would read rows retention purged, LY-T12) or `TABLESAMPLE` (`statement_keyword_not_allowed`; the `@v` suffix is refused as a character), an undeclared parameter (`statement_parameter_not_declared`); at `...views` a view never read (`statement_view_unused`), at `...parameters` a parameter never used (`statement_parameter_unused`). The structural diff lists every statement field, and every line of a request with statements needs the owner (K5). A definition without statements keeps its canonical form (the field is left out when empty).
- **`taxii_status`** (AN-034, ADR 0030 CT6): a TAXII 2.1 status resource. Only in two positions, each with `mediaType: taxii` and no paging: the write request of the action `cti.publish_objects` (one request, not `forEach`, not a script's `uses`) and the `GET` of the query `cti.status`. Anywhere else (a health, events or inventory request, another action or query kind, a script) is `taxii_status_not_allowed` (CG10, `check_taxii_status`), at the position; without the media type or with paging also at `requests.<name>.response`. What the broker makes of it: `broker/README.md`, "The TAXII status".
- **Query kinds:** a query's name is the kind's name (`device`). A name several namespaces answer (`user`: Active Directory and Entra ID; `sessions`: CyberArk and Citrix) resolves to the namespace of the definition's own actions; exactly one must remain (`resolve_query_kind`).

## The canonical form and its hash

`canonical_json(compiled)`: `model_dump(mode="json", by_alias=True)` with every field (defaults included), keys sorted, no whitespace, ASCII. `sha256` is of those bytes. Comments, key order and flow or block style in the YAML do not change it. `verify_compiled(data, sha256)` is what a process does before it loads a compiled value (CG18): the hash (`hash_mismatch`), the structure (`plan_invalid`), the canonical form (`not_canonical`) and the guardrail suite again.

## The guardrail suite

One function per static guardrail of ADR 0018 section 6, each on a `CompiledDefinition`, run by the compiler and by `verify_compiled` (`run_guardrails`, `GUARDRAILS`). The compiler checks the same rules earlier where the compiled types could not even hold the value (an unknown scheme, a page size of 5000, a `secrets.*` placeholder), with the same reason and guardrail.

| Guardrail | Function | Refusals |
| --- | --- | --- |
| CG1 secrets | `check_auth` | `auth_scheme_not_allowed` (only `bearer`, `oauth2_client_credentials`, `api_key_header`), `slot_invalid` (a name, not a reference), `auth_header_not_allowed` (an `X-*` header of its own), `credential_in_query` (`api_key`, `token`, `access_token`, `client_secret`, `sig`, ...) |
| CG3 paths | `check_paths` | `base_path_invalid`, `path_traversal` (`..`, `.`, `//`, a path not starting with `/`, a scheme), `path_encoded` (any `%`), `path_character_not_allowed` (`\`, `@`, `?`, `#`, spaces, control characters), `path_placeholder_without_segment`, `path_placeholder_not_segment` (a placeholder that is not a whole segment) |
| CG4 inputs | `check_inputs` | `placeholder_root_not_allowed`, `placeholder_not_declared`, `instance_attribute_unknown` (`tenant`, `region`, `organization` anywhere, in a header too; besides them only the closed list `INSTANCE_PATH_ATTRIBUTES`, today `readCollections`, and only as one segment of a request path with `\| segment`, AN-038), `params_field_unknown` (not a field of the kind's params), `header_not_allowed`, `header_value_not_allowed`, `request_params_outside_script`, `filter_unknown`, `filter_chain`, `control_character` |
| CG5 limits | `check_limits` | `limit_above_ceiling` (500 items per page, 200 pages, 100 requests), `timeout_above_ceiling` (600 s) |
| CG6 retries | (compiler) | `idempotency_undeclared`: every write says where the product takes the key, or `none` |
| CG7 read mode | `check_read_mode`, `purity_required` | `write_in_read_position` (health, events, inventory, a query), `dry_run_mode_not_allowed` (native without the request's field, or for a script); `purity_required` lists the non-`GET` reads and native dry runs that need the purity proof in TEST |
| CG10 contract | `check_contract`, `check_taxii_status` | `unknown_kind`, `query_kind_ambiguous`, `capability_not_declared`, `risk_below_floor`, `blast_radius_above_ceiling`, `timeout_above_ceiling`, `dry_run_mode_not_allowed`, `for_each_not_a_list`, `request_not_declared`, `taxii_status_not_allowed` (AN-034) |
| CG19 tier 0 | `check_tier0` | `tier0_not_code` (`pam.*`, `pim.*`, actions and queries), `code_connector_only` (`cyberark`, `entra-pim`, `portal`) |

**A root-relative version** (AN-038). A definition (or a capability's `basePaths`) may give the empty base path: the server's API root is then the instance's endpoint URL (`config/connectors`, `endpoint: { url: https://host:port/<api root> }`, CON2's plain path), and a request may name the instance's read collection, `/collections/{{ instance.readCollections | segment }}/objects/`. Where KNOTS reads is configuration the owner approves (a new endpoint or attribute is `wider` in the impact report); content says only how. At render the broker refuses a path attribute whose value is not one plain segment (unreserved characters, not starting with a dot: no `/`, no `%`, no control character, never `.` or `..`), `path_refused`, instead of escaping it. TEST runs such a version at the mock world's model of the product (`vibesoar_connectors_mock.taxii.ROOT_ENDPOINTS`, `vibesoar_worker.connectors.replay.broker_for`), as it replaces the host.

Placeholder roots by position (CG4):

| Position | Roots |
| --- | --- |
| a header (definition or request) | `instance.<attribute>` and literals; `Accept` and `Content-Type` a literal `application/json`, `application/json; charset=utf-8` or `application/scim+json` |
| a health request | `instance` |
| an events or inventory request | `cursor.since`, `page.size`, `instance` |
| a query's request | `params`, `page.size`, `query.kind`, `instance` |
| an action's request | `params`, `action.id`, `action.paramsType`, `instance`; with `forEach` also `item` |
| a script's request | its declared params, `action.*`, `instance` |

A request sent from several positions must satisfy each. Headers content may set: `X-*`, `Accept`, `Content-Type`; never `Authorization`, `Cookie`, `Host`, `Proxy-*`, `Forwarded`, `X-Forwarded-*`, a method override, `Idempotency-Key`, a request's idempotency header or the API key header.

## The structural diff

`structural_diff(before, after)` compares compiled values; each `ConnectorDiffLine` is `wider`, `narrower` or `both`:

| Area | Lines |
| --- | --- |
| `manifest` | product, capabilities, the blocks, their base paths and health requests, the events and inventory requests |
| `auth` | scheme, slot, header |
| `header` | each definition header |
| `request` | added, removed; effect (`read` to `write` wider), method, path template, each query key, header, body field and declared param, response, paging, idempotency, native dry-run field |
| `mapping` | each mapped field of a record |
| `action` | added, removed; implementation, request, `forEach`, script and `scriptSha256`, `uses`; the effective risk class (higher is narrower), blast radius, timeout (lower is narrower) and dry-run mode (`preview` is narrower); `requests` when anything the action sends changed (its requests, the base path, the headers, the auth) |
| `query` | added, removed, its request |
| `limit` | page size, page count (lower is narrower) |

Otherwise added is wider, removed narrower, changed both. The effective values are compared, so writing out the kind's floor or ceiling is no change.

- **Owner approval** (K5): every action line; every request line of a write or of a request an action sends; every effect change; every auth, header or connector base path line of a definition with actions.
- `reads_changed`: anything a read sends or maps changed (health, events, inventory, each query).
- `actions_changed`: an action line is listed. `owner_approval_required`: a line needs it.

A value that does not fit `ConnectorDiffValue` (quotes, `?`, `&`, `=`, `%`, more than 200 characters) is shown as `sha256:<16 hex digits>`.

## Declared requests and the capability folder (NB-011)

ADR 0021 moves the unit of content to `capabilities/<capability>/`: a source's auth, headers, base paths and limits are in `capability.yaml` (`sources.<id>`, ND1), and each Bronze intake, Bronze requests or Act notebook declares the requests it may send in `metadata.knots.requests`, in the syntax above, with the record mapping as `requests.<name>.record` (ND2). `notebooks.py` builds the definition document of schema 1 from the two and runs the schema, the compiler, the guardrail suite and the kinds check of this package **unchanged**; the result is one `CompiledDefinition` per notebook. Nothing calls it at runtime yet.

```python
from vibesoar_connector_sdk.content.capability import (
    check_homes,
    read_capability,
    read_capability_directory,
)
from vibesoar_connector_sdk.content.notebooks import (
    NotebookRefusedError,
    compile_notebook,
    notebook_diff,
    read_notebook,
)

folder = read_capability_directory(Path("capabilities/detection"))  # or read_capability(cap, files)
result = folder.compile(namespaces={"entra-id": frozenset({"entra"})})  # namespaces: optional
result.notebooks["bronze-defender-xdr"].compilation  # Compilation: canonical JSON, sha256, purity
result.notebooks["bronze-defender-xdr"].verify(data, sha256)  # verify_compiled with its kinds
result.refused  # ContentRefusal(file, path, reason, guardrail, detail, request_names)
check_homes([folder.manifest, other.manifest])  # source_homed_twice

diff = notebook_diff(prod, candidate)  # two NotebookCompilation of one notebook
diff.lines  # ConnectorDiffLine, paths metadata.knots.* and sources.<id>.*
diff.summary()  # field for field vibesoar_policy.notebooks.NotebookDiffSummary
```

**Positions.** Where a declared request sits decides its input roots (CG4) and its read mode (CG7):

| Kind | Block and base path | Positions |
| --- | --- | --- |
| `bronze_intake` | `source`, `basePaths.source` (required) | the manifest's `health` (declared here, required); the request with an event `record` is `events`, the one with an inventory `record` (`entityId`, `displayName`) `inventory`; one of each; any other request is `request_unused` |
| `bronze_requests` | `connector`, `basePaths.connector` (required) | `health` if declared; each of `queryKinds` is answered by the request of its own name, otherwise by the notebook's one other request (today's `query`), else `request_not_declared` or, with several, `invalid_value` at `metadata.knots.queryKinds[i]`; a request with a `record` is the product's own `events` or `inventory` (today's `connector.events`) |
| `act` | `connector`, `basePaths.connector` (required) | `health` if declared; **one** other request: the action's request (the broker renders the kind's params, `native` dry run where the request declares `dryRun`); **several**: the notebook's code cells are the action's script (`scriptSha256` is the code hash), its requests the `uses` (preview dry run, declared params only; the notebook's `tests/test_<stem>.py` is the script's test) |

Silver, Gold, Decide and Enrich notebooks declare no requests and compile to nothing. A product that is a source and a connector (today's `defender-office`) keeps both blocks: its intake declares the source block's reads, its requests notebook the connector block's. A connector-only product's intake (`defender-endpoint`) names `basePaths.source` (the same path as `basePaths.connector`).

**Query names of two namespaces** (`user`: `directory` and `entra`; `sessions`: `citrix` and `pam`) resolve, as today, by the source's action namespaces: those of its Act notebooks in the folder plus `namespaces` given by the caller (`kinds_for`). The narrowed `KindRegistry` is kept on the result (`kinds`), and `verify` uses it.

**Stages and refusals**, each with the file and the path the author wrote (`metadata.knots.requests.alerts_v2.path`, `sources.defender-xdr.auth.slot`, `metadata.knots.queryKinds[5]`, `metadata.knots.action`):

1. the notebook file: at most 2 MiB, nbformat 4 JSON without duplicate keys or `NaN`, at most 500 cells, text sources; `metadata.knots` with the safe loader's rules (printable ASCII keys, no control, bidi or zero-width characters, 32 levels, integers within 2^53);
2. camelCase keys only (`query_kinds`, `dry_run`, `base_paths` are `unknown_key`), then `NotebookMeta` and `CapabilityManifest` (the contract floor; where it is stricter than a guardrail, such as a slot `prod/api-token`, it refuses first with `invalid_value`);
3. the notebook's rules: the file name against the kind, the source and the action (`kind_mismatch`, ND15), the folder against the capability (`folder_rules`), a Bronze request that is not a read (`write_in_read_mode`, CG7), a Gold output outside the capability's contract (`gold_output_outside_contract`);
4. the compile of manifest plus requests: every `RefusalReason` of the compiler and the guardrail suite above, mapped back. `Refusal.check` and `failure()` work as for a definition (`ContentRefusal.check`, `.failure()`); `sync_refused()` gives `NotebookSyncRefused` for the sync's own codes.

Metadata has no place for an action's `riskClass`, `blastRadiusLimit`, `timeoutSeconds` or `forEach`: the kind's floor and ceilings always apply.

**The folder** (`capability.py`, ND14): `capability.yaml` (256 KiB), `<stem>.ipynb` (2 MiB, a known prefix), `tests/test_<stem with _>.py`, `scenarios/<stem>/<id>.yaml` and `scenarios/<stem>/payloads/<name>.json`, `fixtures/<source>/<request>.json` of a home source, and in `orchestration` only `automations/<rule>/scenarios/...`; at most 8 MiB, UTF-8, no symbolic link, no other file or folder (`folder_rules`, the precise reason in `detail`). A test or scenario of no notebook of the folder is refused too. `ownerGroupId` (ADR 0024) is the owner team the file declares (`ManifestFile.owner_group_id`), a group id or nothing: whether it is known and in force is the gate's question. A Bronze, requests or Act notebook belongs to a source of the folder's manifest; a Silver notebook may also name a code-only product (`silver-portal`). The content hash is `folder_sha256` of the files, as for a definition folder.

**An unreadable file** (AN-087, NFR-12). `read_capability_directory(directory, report_unreadable=True)` degrades per file: a file or folder the process may not read (its mode, for example 0600 for another uid) becomes an `UnreadableFile` in `CapabilityFolder.unavailable`, with its content path, its path inside the folder, the notebook it belongs to (`stem`: its notebook file, its test `tests/test_<stem with _>.py`, its scenarios; `None` for a fixture or a tier folder) and the reason `content_unreadable`, never content. Every notebook an entry concerns is left out with its test and scenarios, and the rest is checked as usual, so one unreadable notebook never takes its siblings down. `CapabilityFolder.unreadable(stem)` gives the entry that concerns a notebook (its own files, or a folder that holds one of them), `None` for another notebook's file. An unreadable `capability.yaml` or capability folder raises `FolderUnreadableError`, a `NotebookRefusedError` (`folder_rules`, detail `content_unreadable`) that also carries the entries. Without `report_unreadable` an unreadable file raises `OSError` as before, so a caller that never reads `unavailable` never loses a file without noticing (the API's baseline and kernel bridge and the worker's baseline loader pass it). Tests: `tests/content/declared_requests/test_unreadable_files.py`.

**Conflicts** (ND1): two notebooks of one source that declare one request name differently (its compiled request or its record mapping) are both refused, `request_conflict` at `metadata.knots.requests.<name>`. **Homes** (NB2): a source in two manifests is `source_homed_twice` in each.

**The structural diff** of two versions of one notebook: `structural_diff` of the compiled values with the paths mapped back, plus inputs, outputs, schedule and the code hash. An added `$filter` (or `filter`) query key is `narrower`, a removed one `wider`. An Act notebook in script form has its code hash as an `action` line at `cells`. `summary()` gives `requests_changed` (compiled request or record changed, added, removed), `effects_changed` (changed effect, or an added or removed write), `inputs_changed`, `outputs_changed`, `schedule_changed`, `code_changed` and `named_statements` (the notebook's requests hold named statements, before or after): what `vibesoar_policy.notebooks.owner_approval_required` reads.

Hashes for the version row: `NotebookFile.sha256` (the file), `.code_sha256` (the code cells), `.requests_sha256` (the declared requests as written), `SourceDeclaration.manifest_sha256` (the source's manifest as written), `Compilation.sha256` (the compiled value).

## Tests

`packages/connector-sdk/tests/content/`: ADR 0018 section 4's examples (`fixtures/defender-xdr-v1.yaml`, `-v2`, `defender-endpoint-v1.yaml`, `-v2` with the script of `endpoint.isolate`) compile; every refusal test changes one piece of text of one of them. Each guardrail has a definition that breaks it, refused with its path, and a tampered compiled value refused by `run_guardrails`.

`tests/content/declared_requests/`: the same examples as `capability.yaml` plus notebook metadata; every CN-011 guardrail refusal reproduced with the notebook's or the manifest's path (`test_notebook_guardrails.py`); every definition in `connectors/` split into its intake, requests and Act notebooks compiles to the same blocks and request specs (`test_notebook_compiler.py`); the folder rules, conflicts and homes; the diff and its parity with the policy's summary.

## Tier folders (FT-012)

`layout.py` is the one resolver of notebook ids and paths: a notebook lives in its kind's folder (`bronze/`, `silver/`, `gold/`, `decide/`, `act/`, `enrich/`, `vibesoar_contracts.notebooks.KIND_FOLDERS`), its id and file name unchanged.

```python
from vibesoar_connector_sdk.content import layout

layout.file_of("gold")  # "gold/gold.ipynb"
layout.path_of(
    Capability.DETECTION, "bronze-defender-xdr"
)  # "capabilities/detection/bronze/bronze-defender-xdr.ipynb"
layout.locate("bronze-defender-xdr.ipynb")  # RefusalReason.FLAT_LAYOUT
layout.locate("bronze-defender-xdr.ipynb", history=True)  # NotebookLocation(..., legacy=True)
layout.locate("silver/gold.ipynb")  # RefusalReason.WRONG_TIER_FOLDER
layout.candidates(Capability.DETECTION, "gold")  # the folder's path, then the flat one
layout.tier_moves(paths)  # the renames of the move
layout.flat_test_copy(stem, notebook, test, fixtures)  # what a notebook's test runs in
```

`read_capability(capability, files, history=False)` refuses a notebook at the flat path (`flat_layout`) or in another kind's folder (`wrong_tier_folder`) as `folder_rules`; `history=True` reads the commit of a version registered before the move. `CapabilityFolder.notebook_files` maps each stem to its file and `CapabilityFolder.notebook(stem)` gives its bytes.

