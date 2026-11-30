# KNOTS flow SDK (`vibesoar-knots-sdk`, import `knots`)

The only way a notebook reads its input and emits records ([ADR 0011](../../docs/adr/0011-jupyter-notebook-flows-for-the-data-flow.md), [ADR 0021](../../docs/adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md)). Platform admins write notebooks; the shipped ones are in [`capabilities/`](../../capabilities/README.md), one folder per capability.

## In a notebook

```python
import knots

for item in knots.batch():  # the input of this run
    knots.emit_signal({...}, item=item["id"])  # one record per item
```

| Call | What |
|---|---|
| `knots.batch()` | the items of this run (a source flow: connector events `id`, `kind`, `occurredAt`, `entityIds`, `payload`; the CMDB flow: work items with `deviceIds`) |
| `knots.parameters()` | the run's parameters; the cell tagged `parameters` declares them (`name = <JSON literal>` only) and the worker sets them after it, checked against each default's type |
| `knots.emit_signal(record, item=...)` | a `SignalRecord` (`externalId`, `kind`, `severity`, `title`, `observedAt`, `entityRefs`, `classification`, `category`, `techniques`) |
| `knots.emit_entity(entity)`, `knots.emit_context_section(section)` | an `Entity`, a `ContextSection` |
| `knots.skip(item, reason=None, fields=())` | no record for this item: ignored without a reason, rejected with a code (`schema`, `bad_time`, `empty_title`, `normaliser_error`; others count as `flow_rejected`) and the offending field names (keys of the item, never values) |
| `knots.lookup_hosts(ids)`, `lookup_service(id)`, `lookup_entity(id)`, `neighbours(id)` | read-only lookups in the synced inventory and the entity graph, limited to the entities the batch names (and one hop further) and to the run's classification: `internal` in TEST, `metadata.knots.maxClassification` (default `internal`) in PROD |

### Decision flows (SIMPLE S2, [ADR 0016](../../docs/adr/0016-knots-simple-capabilities-and-decision-flows.md))

`metadata.knots` names `stage` (`detect`, `score`, `assess` or `triage`) and `decisionPoint` (no `sourceId`). Each batch item is a `DecisionInput` KNOTS built: `{"id", "kind": "decision", "point", "subject", "context", "requestedAt"}`. One record per item, about its `subject`:

| Call | What |
|---|---|
| `knots.emit_score(subject, score, factors, verdict=None)` | `ScoreRecord`: 0 to 100; each factor `name`, `weight`, `value`, `points` (at most its weight; the points add up to the score), optional `messageKey`, `fields`, `needToKnow` |
| `knots.emit_assessment(subject, verdict, risk_class, findings=())` | `AssessmentRecord`; a finding is `kind`, `severity`, `messageKey`, `fields` (at most 10 flags, numbers or short texts) |
| `knots.emit_verdict(subject, verdict, findings=())` | `VerdictRecord` |
| `knots.emit_detection(rule_id, record, subject=...)` | `DetectionRecord` (`severity`, plain `title`, `entityRefs`, `techniques`), at most once per rule and item |
| `knots.lookup_rulebase(firewall_id)`, `knots.lookup_entitlements(user_id)` | the rules of a firewall (`device:<name>`) with policy and provenance; the groups and applications of a user; both only for entities the batch names, at most 500 and 200 |

Finding kinds, message keys and factor names come from the capability's catalog (registered in the worker, `vibesoar_worker.flows.decisions.DecisionSpec`), never free text; verdicts from the decision point. `knots.skip(item)` declines an item (KNOTS then decides with its default). In tests, `knots.testing.decision_item(subject, context)` builds an item, every decision record is validated strictly on emit (a broken one raises `FlowError` naming the schema fields), and `FlowResult` has `scores`, `assessments`, `verdicts`, `detections` and `decision_for(subject)`; `Lookups` has `rulebase` and `entitlements`. `knots.decisions` (platform code) is the shared validation.

Nothing else: no work item writes, no actions, no connector calls. The worker validates every record against the contract; a broken one is rejected and counted. Flows may import only the SDK, Pydantic and pure standard library modules (`knots.notebook.ALLOWED_IMPORTS`); magics and shell escapes are not Python and fail the check. `knots.normalise` has the helpers of the source flows: `normalise_items` (the per-item loop), entity ids (`user_ref` with the bank's domains, `device_ref`, `ip_ref`, ...), `title`, `plain_text`, `slug`, `Payload`, `RejectedError`.

## Notebooks of ADR 0021 (NB-010)

A notebook in `capabilities/<capability>/` names its `kind` in `metadata.knots` ([ADR 0021](../../docs/adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md), `vibesoar_contracts.notebooks.NotebookMeta`). The file prefix says the kind: `bronze-<source>` (intake), `bronze-<source>-requests`, `silver-<source>`, `gold`, `decide-`, `act-<source>-<action>`, `enrich-`.

```python
import knots

since = knots.cursor()  # the intake's cursor for this tick, or None on the first read
alerts = knots.fetch("alerts", since=since)  # a declared request, sealed before it answers
for alert in alerts:
    if alert["data"]["severity"] == "high":
        knots.fetch("evidence", alertId=alert["data"]["id"])  # fan-out, still declared
if alerts:
    knots.advance(max(a["record"]["occurredAt"] for a in alerts))  # a proposal only
```

| Call | Kind | What |
|---|---|---|
| `knots.tick()`, `knots.cursor()` | intake, requests, Gold | the tick this run serves (`number`, `operation`: `events`, `inventory`, `query` or `schedule`, `since`); the caller's cursor |
| `knots.fetch(name, **params)` | intake, requests | one declared request (`metadata.knots.requests`), named by a **string literal**. `since` binds the declared `cursor.since`; other params must be declared; `None` leaves a param unset. Returns `Fetched`: `SealedItem`s (`id`, `sha256`, `request`, `data`, `record`), read only, and `truncated` |
| `knots.advance(to)` | intake, `events` tick | proposes the cursor; the intake refuses one beyond the newest value the tick sealed (`cursor_ahead`) |
| `knots.request()` | requests | the query: `kind` and read-only `params` |
| `knots.answer(records, refs, truncated=False)` | requests | once per query; `refs` are sealed items (or their ids) of this tick, at most 64 (`answer_ref_unknown`, `answer_repeated`; no answer is `answer_missing`) |
| `knots.read(dataset, source=None)` | Silver, Gold | a declared input (`bronze.<source>` as sealed items, `silver.<name>`, `gold.<capability>.<name>`), frozen |
| `knots.emit(dataset, record, item=None)` | Silver, Gold | one record of a declared output, validated strictly against its contract; on a host that batches (NB-035) a Gold tick's records go together at the end of the tick and `emit` returns `True` once queued |
| `knots.flush()` | Silver, Gold | sends what is queued; for each record emitted since the last flush, whether KNOTS accepted it |
| `knots.gold_records(dataset, keys)`, `knots.gold_record(dataset, key)` | Gold | the capability's own stored Gold records of a declared output by key (at most 500 keys), `None` where there is none; for a Gold whose input reads `changes` (ND11a) |
| `knots.act.action()` | Act | the run's `knots.connector.ActionContext` (CN-023) |
| `knots.thaw(value)` | all | a plain, mutable copy of a frozen value |

**Read only.** What `fetch` and `read` return is frozen deeply (`knots.items`): setting, deleting or appending raises `TypeError`, whose message names the type and never a value. The broker sealed every item before the notebook saw it, so KNOTS keeps what was fetched whatever the kernel does with its copy.

**Refusals** raise `knots.NotebookRefused(code)`, a `BaseException`: `except Exception` does not hide it and the tick fails with the code. Codes: `request_undeclared`, `input_undeclared`, `output_undeclared`, `cursor_ahead`, `answer_ref_unknown`, `seal_failed`, `budget_exhausted`, `message_too_long`, `not_in_this_kind`, `no_tick`, ... (`knots.protocol.REFUSAL_CODES`). A product failure of a fetch raises `knots.connector.Unavailable` or `Refused` with the broker's code. No SDK message carries a value: ids, names, counts and codes only.

**The lint** (`Notebook.lint(stem)`, `Notebook.problems(stem)` with codes) refuses, with cell and line: a file prefix that is not the kind's (`kind_mismatch`); a `knots.fetch` (or an Act notebook's `ctx.request`) whose name is not a string literal (`request_name_not_literal`: variables, f-strings, `*args`, an alias passed on, `getattr(knots, ...)`, a star import) or not declared (`request_undeclared`); a literal dataset of `knots.read` or `knots.emit` that is not declared (`input_undeclared`, `output_undeclared`). Imports count across cells. Flows of ADR 0011 (no `kind`) lint as before.

**The channel** (`knots.protocol`): a long-lived kernel asks for its ticks with `next` and runs the notebook once per tick in a fresh namespace (`knots.kernel.serve`); `fetch`, `page`, `advance`, `answer`, `read` and `emit_record` carry the calls. Every call has a size limit (`MESSAGE_LIMITS`: 64 KiB, `answer` 1 MiB, `emit_record` 128 KiB) and a budget per tick (`TICK_BUDGETS`: 100 fetches, 1,000 pages, 10 advances, 1 answer, 32 reads, 10,000 records); both ends keep a `TickBudget`.

**Batches and own Gold (NB-035, ND11a).** A host may announce `features` in its `hello` (`HOST_FEATURES`: `emit_records`, `gold_records`). To such a host a Gold tick sends its records in `emit_records` messages (at most `MAX_EMIT_BATCH`, 1,000 records and 1 MiB each; the last one at the end of the tick, before `next`, so a failed tick sends nothing queued), and the host answers one `accepted` flag per record; `gold_records` reads stored Gold by key. To a host that announces nothing the SDK sends one `emit_record` per record, as before, and refuses `gold_records` (`not_in_this_kind`). `knots.testing` serves `gold_records` from `Flow.run(gold={dataset: [records]})`.

### Testing a notebook (`tests/test_<stem>.py`)

```python
from pathlib import Path
from knots.testing import BronzeReplay

NOTEBOOK = BronzeReplay.load(Path(__file__).parents[1] / "bronze-defender-xdr.ipynb")


def test_a_tick_fetches_since_the_cursor() -> None:
    NOTEBOOK.answer("alerts", {"value": [...]})  # else fixtures/defender-xdr/alerts.json
    result = NOTEBOOK.tick(since="2026-11-06T09:00:00+00:00")
    assert [call.name for call in result.calls] == ["alerts"]
```

- `BronzeReplay.tick(operation, since)` → `TickResult` (`calls`, `items`, `advanced`); `RequestsReplay.call(kind, params)` → `RequestResult` (`records`, `refs`, `truncated`, `calls`, `items`); `ActReplay.run(params, dry_run=..., testing=...)` → the replay broker's `Result`, with its guardrails (`ReplayRefused`).
- Answers come from the test (`answer(name, body)`, `fail(name, code)`, one page each) or else from `fixtures/<source>/<request>.json` next to the notebook. The replay splits the declared envelope, follows the `next` link, applies the record mapping (ND2) and seals every item (`sealed_item`) as the broker does.
- `Flow.load(path).run(batch, inputs={"silver.<name>": [...]})` runs any kind; `FlowResult.records(dataset)` has what `knots.emit` wrote.

## Testing a notebook (`capabilities/<capability>/tests/test_<stem>.py`)

```python
from pathlib import Path
from knots.testing import Flow, Lookups

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "silver-defender-xdr.ipynb")


def test_an_alert_becomes_a_signal() -> None:
    result = FLOW.run([{"id": "e1", "kind": "alert", "payload": {...}}], parameters={...})
    assert result.signals[0]["severity"] == "high"
```

`FlowResult` has `signals`, `entities`, `sections`, `ignored`, `rejected` (item to reason). `Lookups` fakes the inventory and graph. Synthetic data only. Every line of every code cell must run in the test: the gate is a passing test at 100 % line coverage, and `# pragma: no cover` is not honoured (`knots.harness`). Run it with `make notebook-test NAME=<capability>/<stem>` (a legacy flow folder: `make flow-test NAME=<flow>`).

## Platform modules (not for notebooks)

- `knots.sandbox`: the launcher that confines the kernel or test process before flow code runs (resource limits, Landlock, seccomp, self check, fail closed); `knots.harness`: the test runner inside the sandbox (pytest plus coverage, report over the channel).
- `knots.repository`: `FlowRepository` and the local git implementation, `author_login`.
- `knots.repository_writer` (CF-031): the matrix editor's writer, loaded only when `VIBESOAR_CONFIG_UI_EDITOR` is on. `LocalGitWriter` commits `config/<domain>/<document>.yaml` only (nothing outside `config/<domain>/`, never an access suite; traversal, symlinks and submodules refused) with git plumbing and a compare-and-swap on the branch, author the signed-in person, committer `knots-api`; `GitLabMergeRequestWriter` is the stub that would open a merge request through an injected transport.
- `knots.notebook`: parsing, metadata, the `parameters` cell, the import check, the coverage script layout.
- `knots.protocol`: the channel's wire format (JSON lines over a Unix socket), with the notebook calls, their size limits and budgets per tick, and `Mode.KERNEL`.
- `knots.kernel`: the loop of a long-lived kernel (`serve(workdir, notebook, fd)`), run after the confinement; `knots.datasets`: strict validation of Silver and Gold records (fields named, never values), against the SDK's own copy of the dataset schemas.

## The dataset schemas (NB-036)

`knots.testing` validates every `knots.emit` inside the sandbox, which never reads `vibesoar_contracts`. So the SDK ships the JSON schemas of every Silver and Gold record model in `src/knots/dataset_schemas.json`, and `knots._schema` validates against them as Pydantic's strict JSON mode does: types without coercion (a boolean is no integer, a float no integer), enums, patterns, lengths and bounds on the stripped string (`ContractModel` strips), no unknown field, times with a time zone. The record-level rules of a model (an id of the right entity kind, a time order) are not in a JSON schema: the store checks them (`RecordWriter.prepare`), and so do a Silver notebook's TEST pipeline and scenarios.

- Regenerate after a change of `vibesoar_contracts.silver` or `capability_data`: `uv run python packages/knots-sdk/scripts/dataset_schemas.py` (`--check` exits 1 on drift).
- `tests/test_dataset_schemas.py` fails when the shipped copy differs from what the contracts generate, compares both validators on valid and broken records, and proves that validating an emit imports no contract module.
- `RecordError` lives in `knots._errors` (standard library only); `knots.decisions` re-exports it.
- **A refused record** at `knots.emit` (Silver and Gold) is, as in KNOTS, no failure of the run: `knots.emit` answers `False`, the record is in `FlowResult.refused` (dataset, field names, item) and never in `written`, and its item is skipped with the reason `contract` and the field names (`FlowResult.rejected`). A test asserts it; a notebook needs no duplicate of the contract's limits.
- **An oversize record** (over `MAX_RECORD_BYTES`, 64 KiB, as a Bronze item near its cap wrapped in `silver.inventory` or `silver.events`) is never sent and never fails the run: `knots.emit` answers `False`, and a Silver notebook's item is skipped with the reason `oversize` and the fields `(record)`, `bytes=<n>` (the size, never the content); `knots.testing` keeps it in `FlowResult.refused` (`reason="oversize"`) and `FlowResult.rejected`. A Gold record has no item: `knots.emit` answers `False`.
- `knots.decisions`: strict validation of decision records (fields named, never values); `knots.scenario`: scenario files and checks, decision scenarios included.

The notebook check refuses imports of these modules in flows.
