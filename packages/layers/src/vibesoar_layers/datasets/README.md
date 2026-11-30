# Silver and Gold stores, and the kernel call queue (NB-013)

`vibesoar_layers.datasets` writes and reads `silver_records` and `gold_records` (ND10, ND11). `vibesoar_layers.calls` is the client and server side of `kernel_calls` (ND6). The tables, their row level security and their guards are migration `0027` (NB-002). Nothing in today's runtime calls this code (wave J1): NB-014 serves calls, NB-022 submits them from the API, NB-034 writes and reads Gold.

## The record stores

The datasets are data in `vibesoar_contracts`: Silver in `silver` (`SILVER_DATASETS`, `SOURCE_DATASETS`), Gold in `capability_data` (`CAPABILITY_CONTRACTS`). A notebook names them `silver.<dataset>` and `gold.<capability>.<dataset>`. `bronze.<source>` is not a record dataset: it is `dataset_unknown` here.

### Writing

```python
from vibesoar_layers.datasets import RecordWrite, RecordWriter

writer = RecordWriter.for_notebook("ueba/gold", version, meta)  # meta: NotebookMeta
# or RecordWriter.silver(source=..., ...) / RecordWriter.gold(capability=..., ...)

prepared = writer.prepare("gold.ueba.user_activity", record, observed_at=tick_at)  # pure
prepared, refused = writer.prepare_all([RecordWrite(dataset, record, observed_at), ...])

async with system_sessions(engine)() as session, session.begin():
    report = await writer.write(session, prepared)  # inserted, updated, kept
```

`prepare` raises `DatasetRefusedError` (a `RecordRefusal` code, the dataset reference and field names, never a value). It refuses:

| Code | When |
| --- | --- |
| `output_undeclared` | the dataset is not one of the notebook's declared outputs |
| `gold_output_outside_contract` | a Gold dataset of another capability |
| `dataset_unknown` | no such Silver or Gold dataset |
| `dataset_not_of_source` | at construction: a declared Silver output another source emits |
| `record_invalid` | the record fails its model: strict JSON validation (`model_validate_json(strict=True, by_name=False)`), so no coercion, no Python field names, **no unknown field** (at any depth; free JSON objects such as `payload` and `attributes` keep their keys) |
| `record_too_large` | more than 64 KiB as `jsonb` text |
| `key_too_long` | the stored key is over 500 characters |
| `source_mismatch` | a Silver record whose `sourceId` is not the notebook's source |
| `topic_conflict` | a record with fields of two need-to-know topics |
| `observed_in_future` | `observed_at` more than 5 minutes ahead |

What is stored:

- **the record** is the validated model's JSON (camelCase, defaults filled in), with the SHA-256 of its canonical JSON;
- **the key** is a canonical JSON array of the dataset's key fields (`RecordDataset.key`). A Silver key starts with the source and leaves out `sourceId` (`["entra-id","si-1"]`), because `silver_records` is unique by dataset and key only and the generic datasets' keys (`signals`, `entity_observations`) name no source. Two sources never share a key;
- **the classification** is the dataset's ceiling (`RecordDataset.ceiling()`), never lower. On an upsert the higher of the stored one and the ceiling stays;
- **the need-to-know topic** is the topic of a classified field the record carries (not `null`): an `hr_signal` of `ueba.user_activity` is `hr`, a sign-in is not. A topic once stored is never dropped;
- **the version** moves up by one with each update. A record is replaced only by a newer observation (`observed_at` later) or by other content at the same time; an older or identical one is `kept`. One batch writes one record per key, the newest.

`write` runs one `INSERT ... SELECT FROM unnest(...) ON CONFLICT DO UPDATE` per 1,000 records in the caller's transaction, which must be in **system scope** as `app_rw`: a person's transaction has no write policy and fails. A record is written only by the writer that prepared it.

### Reading

```python
from vibesoar_layers.datasets import DatasetReader

reader = DatasetReader(Capability.UEBA, meta.inputs)  # the declared inputs
page = await reader.read_as(session, "silver.cloud_sign_ins", SignInRecord, source="entra-id")
page.records  # tuple of StoredRecord[SignInRecord]; page.next for the next page
alert = await reader.get(
    session,
    "gold.detection.alerts",
    AlertRecord,
    {"provider": "defender-endpoint", "externalId": "da-1"},
)
```

- **Declared inputs only** (`input_undeclared` before any statement): the dataset must be a declared input; a Silver read names its source, which must match the declaration (a declaration without a source covers any), be a source of that dataset, and be one of the capability's home sources or a Silver input of its contract (UEBA reads `entra-id`'s `cloud_sign_ins` and `cloud_accounts`, NB2). A Gold read names no source.
- **The caller's row level security:** `session` is the caller's, already scoped. A person sees a record within `vibesoar.max_classification` and, for a record with a topic, only with that topic in `vibesoar.need_to_know` (a comma list). The reader never sets a scope. The kernel host reads in system scope.
- **Typed and checked:** every record is re-hashed and validated into its model. A difference raises `record_integrity`, and nothing of the page is returned.
- Pages are ordered by `observed_at` and key, at most 5,000 records (`since`, `after=page.next`, `limit`).

### Changes in commit order (NB-035, ND11a)

Every `silver_records` row carries its number in commit order, `change_seq` (migration `0030`): the trigger `silver_records_change_seq` hands numbers out under `pg_advisory_xact_lock(0x4B534C56)`, held until the writing transaction ends, whatever the writer sends (`app_rw` may not update the column). Silver write transactions therefore take their numbers one after the other, and **a visible number means every lower number is visible too, or never will be** (a rollback leaves a gap). Wall clock, `observed_at` and transaction ids cannot give that: the cluster's snapshot horizon is held back by any long write transaction on the server.

```python
mark = await reader.watermark(session, "silver.signals", source="sentinel", above=lowest)
# the highest number now, at least `above` (pass the lowest watermark held: only newer rows)
page = await reader.changes(session, "silver.signals", source="sentinel", since=mark)
for change in page.changes:  # numbered above `since`, in commit order
    change.stored, change.seq
# the next watermark is the highest change.seq read; page.next continues a full page
page = await reader.settled(session, "silver.signals", source="sentinel", below=mark)
# at or below a watermark, in key order: a full recompute in pages (page.next by key)
```

Gold lookups and writes at volume: `reader.get_gold(session, dataset, keys)` reads Gold records by key fields, one unique-key lookup per key; `writer.write(session, records, latest_wins=True)` (Gold only) replaces a stored record whenever the content differs, keeps the later of the two observation times and keeps identical content (`kept`), all in the upsert on the unique key. The default write keeps NB-013's rule (a newer observation replaces). Each statement here has a plan that does not depend on the table's statistics, which a bulk load leaves stale.

A transaction still in flight while a reader reads has a higher number than anything the reader saw, so it is read next time: no record is missed and none is read twice. A row written after a `settled` read began leaves that read and is one of the changes above its watermark. The lock serialises Silver writers only, never readers and never other tables; a Silver writer keeps its transaction short.

## The kernel call queue

```python
from vibesoar_layers.calls import (
    ANSWERS_CHANNEL,
    CALLS_CHANNEL,
    Answer,
    CallClient,
    CallServer,
    Notifications,
    listen_connect,
)

answers = Notifications(listen_connect(engine), ANSWERS_CHANNEL)  # one per process
await answers.start()
client = CallClient(sessions, process="api:knots-api-1:7", answers=answers)
result = await client.submit(
    "requests:entra-id",
    "query.user",
    params,
    timeout=10,
    classification=Classification.CONFIDENTIAL,
    scope=apply_person,
)
result.status  # answered | failed | expired; result.answer, result.refs, result.error_code
```

**The client** inserts a `pending` call with an id it chose, after naming it in `vibesoar.kernel_call` (so a person's transaction reads back exactly that call, and no `RETURNING` is needed), commits (`NOTIFY knots_kernel_calls`), and waits for `NOTIFY knots_kernel_answers` with its id. It also polls (every 0.2 s by default), so a slow or lost notification, or a listener that is down, costs that call at most one poll interval. At its timeout it marks the call `expired` where its scope may (system scope; a person's scope cannot update, the server's sweep expires it) and returns `expired`. An answer is never delivered late: the database refuses `answered` after the deadline. `scope` scopes each of the client's transactions (a person's row security); `classification` is at most the caller's clearance, or the insert is refused. Params are a JSON object up to 16 KiB, the timeout at most 10 minutes (`CallRefusedError` otherwise, before any statement).

**The server** runs in the process holding the kernel's lease (NB-014):

```python
calls = Notifications(listen_connect(engine), CALLS_CHANNEL)
server = CallServer(system_sessions(engine), holder="worker:knots-worker-1:7", calls=calls)
await server.serve("requests:entra-id", handler, stop=stop)  # handler: PendingCall -> Answer
```

- `claim(kernel)` takes the oldest pending calls before their deadline; it raises `LeaseLostError` unless this holder's lease has a heartbeat younger than 15 s.
- `answer(call, Answer(answer, refs))` and `fail(call, code)` write the one status update and return a `Delivery`: `delivered`; `late` (past the deadline: the call is now `expired`, the answer dropped); `final` (someone set it first); `lease_lost` (nothing written; the call stays for the next holder or its expiry). An answer over 1 MiB or with more than 64 refs (or a ref that is not printable ASCII up to 200 characters) is `CallRefusedError`.
- `serve` handles one call at a time per kernel. The handler is cancelled at the call's deadline (the host treats that as a failed tick); `CallFailedError(code)` fails the call with that code; any other exception fails it with `kernel_error` (the exception's class name is logged, never its message). It sweeps overdue calls every second, survives database errors (one poll interval) and raises `LeaseLostError` once the lease is gone. One slow kernel never delays another: each kernel has its own loop.
- `expire_overdue(session)` and `purge_final(session, older_than=1 h)` are for a periodic task in system scope: answers may hold record values, so final calls do not stay.

**Latency** (`tests/layer_stores/test_calls_latency.py`, `benchmark` marker): a round trip (submit, claim, answer, read-back, with both listeners up) stays below 20 ms p95 on the scratch database (about 11 ms on the development machine).

Logs carry kernel ids, call ids, codes and counts only, never params, answers or record values.
