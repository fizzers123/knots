# Action scripts (`knots.connector`)

ADR 0018 section 4, CG15, K4, K12; issue CN-023. Since NB-050 an action's implementation is its Act notebook (`capabilities/<capability>/act-<source>-<action>.ipynb`); a script-form Act notebook runs in the same action sandbox, and the connector definitions below stay the base and the rollback (`content`) until NB-090. A connector definition implements an action declaratively by default. For an action that needs several calls (a lookup, then the action; polling; branches) it may name a **script**: `connectors/<id>/actions/<action>.py`, one per action, with its test `actions/test_<action>.py`. The script runs only in the worker's sandbox, never in the API, and can only ask the broker for the named requests of its definition's `uses`.

```yaml
connector:
  actions:
    endpoint.isolate:
      script: actions/endpoint_isolate.py
      uses: [machines_by_name, machine_isolate]
      riskClass: high
```

A complete template of a definition with a script, with its test and fixtures, is the legacy [`infra/notebooks/template/connectors/defender-endpoint/`](../../../../../infra/notebooks/template/connectors/defender-endpoint/) (until NB-090); the Act notebook of the same change is `scripts/demo_capabilities/detection/act-defender-endpoint-endpoint-isolate.ipynb`.

## The SDK

| Call | What |
| --- | --- |
| `ctx.params`, `ctx.dry_run` | the kind's validated params as camelCase JSON (`deviceIds`), and the run's dry-run flag |
| `ctx.request(name, **params)` | one request of `uses` with its declared params (strings). Returns a `Response`: `items` (the declared envelope's records), `body` and `next`, redacted |
| `ctx.entity_key(entity_id)` | `device:laptop-zh-0412` → `laptop-zh-0412` |
| `ctx.wait(seconds)` | the worker waits, bounded by the action's timeout |
| `ctx.result(targets, message, data)` | once, at the end |
| `Refused(code)` | a permanent error (not retried) |
| `Unavailable(code)` | the run is retried |

Nothing else. A script cannot log, cannot see the base URL, the tenant, a header or a token, and cannot call another connector, create a work item or approve. The codes are a closed catalog (`protocol.REFUSED_CODES`, `protocol.UNAVAILABLE_CODES`); another code is a `ValueError`. A product failure of a request raises `Unavailable` (`timeout`, `rate_limited`, `unavailable`, `circuit_open`) or `Refused` (`product_refused`, `invalid_response`, `envelope_invalid`, ...), which the script may handle.

**The result.** Targets only among the run's targets (`params.targets()` of the kind); `message` at most 200 characters; `data` at most 32 camelCase keys of numbers, flags, `null` and strings of at most 200 characters. Neither may carry a value the script read or sent (`rules.taint`: every string of at least 6 characters from an answer or a request param, except the run's own params). A run record carries codes and counts, never a product's value.

## Act notebooks (ADR 0021, NB-010)

An Act notebook (`capabilities/<capability>/act-<source>-<action>.ipynb`, `metadata.knots.kind: act`) runs in the same action mode: when the configured `script` ends in `.ipynb`, the runner lints the notebook and runs its code cells once, with the script's builtins and import allowlist plus `import knots` and `from knots.act import action`. `action()` is the run's `ActionContext`; every other SDK call is refused. The lint refuses a `ctx.request` whose name is not a declared string literal. Test it with `knots.testing.ActReplay` (the replay broker above, answered from the test or `fixtures/<source>/<request>.json`).

## What stops a run

A guardrail refusal is never an exception the script can catch: the worker stops the run with the code, kills the process, and nothing after it reaches the product.

| Code | When |
| --- | --- |
| `unknown_request` | a request outside `uses` |
| `input_refused` | an undeclared param, or one that fails its type (`hostname`, `entity_id`), pattern or length |
| `write_in_read_mode` | a write in a dry run |
| `testing_dry_run_only` | a write in a `testing` run (canaries, scenarios) |
| `write_budget_exceeded` | more writes than `len(targets) × writesPerTarget` |
| `request_budget_exceeded` | more requests than `VIBESOAR_CONNECTOR_SCRIPTS_MAX_REQUESTS` (default 100), reads included |
| `wait_refused` | a wait beyond the action's timeout |
| `result_invalid`, `result_target_refused`, `result_carries_value` | a result outside the rules above |
| `import_refused` | an import outside the allowlist, even when the script catches it |
| `script_hash_mismatch` | the script's bytes are not the compiled definition's |

Any other exception ends the run with its summary: the type (a built-in one or the SDK's, else `Error`), the line in the script and a code, never a message.

## The sandbox (mode `action`)

`python -I -m knots.sandbox action <config>`: the flow sandbox with the run mode's confinement (`knots.sandbox`):

- **Landlock ABI 6 or later**, checked before anything is set (fail closed otherwise): read only the Python installation, the virtual environment, the SDK and the system libraries; read and write only the run's private directory; no `/proc`, no repository, no `.env`, no secrets file, no home directory; no TCP, no abstract Unix sockets, no signals outside the sandbox;
- **seccomp**: no IP, raw or netlink socket, no `connect`, no `bind` or `listen`, no `fork`, `vfork` or `execve`, no `ptrace`, namespaces, mounts, BPF or `io_uring`;
- **rlimits**: memory, CPU seconds (the timeout plus 5), file size, 64 open files, no core dumps;
- **an empty environment**: the runner reads the run token, then clears every variable before the script's first line;
- **the import allowlist** (`protocol.ALLOWED_MODULES`): `from knots.connector import ActionContext, Refused, Unavailable, Response` and pure standard library modules (`json`, `re`, `math`, `datetime`, `collections`, `itertools`, `urllib.parse`, ...). No `os`, `sys`, `io`, `socket`, `subprocess`, `time`, `ctypes`, `importlib`, nor any package. The script's builtins have no `open`, `exec`, `eval`, `compile`, `input` or `breakpoint`. The allowlist is a rule for authors, not the boundary: a script that reaches a module through introspection is still confined (the worker's tests do exactly that).

## The channel

One JSON object per line over the Unix socket the launcher connects before any script code runs (`protocol.py`): `sandbox` (the launcher's status), `hello` (the run token; the worker answers with the params, the dry-run flag and the timeout), `request`, `wait`, `result`, `error`, and in test mode `report`. The worker's end is `vibesoar_worker.connectors.scripts`: each `request` becomes one `BrokerChannel.handle` call (CN-012) on the run's `BrokerSession`, so a script has exactly the guardrails of a declarative action.

## Script tests

```python
from knots.connector.testing import ReplayBroker, fixture


def test_looks_the_machine_up_then_isolates_it() -> None:
    broker = ReplayBroker()
    broker.answer("machines_by_name", fixture("machines_by_name"))
    broker.answer("machine_isolate", fixture("machine_isolate"))
    result = broker.run({"deviceIds": ["device:laptop-zh-0412"], ...})
    assert result.targets == ["device:laptop-zh-0412"]
```

KNOTS runs `actions/test_<action>.py` in the same sandbox (mode `action` with a test) with pytest and line coverage of the script: 100 % is required, and `# pragma: no cover` does not count. The `ReplayBroker` is configured by the runner with the script, the action's `uses` from the compiled definition (effect, declared params with their rules, envelope), `writesPerTarget`, the timeout and the definition's `fixtures/*.json`. It answers each request from the test's answers in order (`answer(name, body)`, `fail(name, code)`), loads the script afresh for each `run(params, dry_run=..., testing=...)` through the same loader and allowlist, and raises `ReplayRefused(code)` where a live run would be stopped. The report names each test (`script:<action>:<test>`) with its outcome and, on a failure, the exception type and code only, never the assertion's text.

The worker's entry point is `vibesoar_worker.connectors.scripts.run_script_tests(compiled, files)` (CN-022's replay job calls it).

## Modules

| Module | What |
| --- | --- |
| `__init__.py` | `ActionContext`, `Response`, `Refused`, `Unavailable` |
| `protocol.py` | the wire format, the sandbox mode, the import allowlist and the code catalogs |
| `rules.py` | what both sides check the same way: request params, `entity_key`, the result and its taint |
| `testing.py` | `ReplayBroker`, `fixture`, `Manifest` |
| `_channel.py`, `_runner.py` | inside the sandbox: the channel client, the loader, a run and the test runner |
