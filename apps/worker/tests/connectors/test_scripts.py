"""Action scripts in the sandbox (CN-023, ADR 0018 CG15): each test runs a real script in a
real sandboxed process against a real broker and a scripted product, and tries.

The confinement tests reach the real ``os``, ``socket`` and builtins through
introspection on purpose, past the import allowlist, so the confinement itself is what
stops them."""

import json
import logging
from pathlib import Path

import httpx
import pytest
from knots.sandbox import Limits

from vibesoar_connector_sdk.broker import BrokerRefusal, BrokerRefusedError
from vibesoar_connector_sdk.errors import (
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    PermanentConnectorError,
    RetryableConnectorError,
)
from vibesoar_worker.connectors.scripts import (
    LOG_EVENT,
    REFUSED_BEFORE_REQUEST,
    ScriptFailedError,
    ScriptRefusedError,
    ScriptSandboxUnavailableError,
    ScriptSettings,
    ScriptStop,
    ScriptStoppedError,
    ScriptUnavailableError,
    requests_logged,
)
from vibesoar_worker.flows.metrics import open_fds

from .script_support import (
    LAPTOP,
    MACHINE,
    MARKER,
    ROOT,
    TOKEN,
    Product,
    Run,
    sandbox_available,
)

pytestmark = pytest.mark.skipif(
    not sandbox_available(), reason="the script sandbox needs Linux x86-64 with Landlock ABI 6"
)

HEADER = "from knots.connector import ActionContext, Refused, Unavailable\n\n\n"

ESCAPE = '''
def real_modules():
    """The real os globals and builtins, past the import allowlist (introspection)."""
    for cls in ().__class__.__base__.__subclasses__():
        if cls.__name__ == "_wrap_close":
            found = cls.__init__.__globals__
            return found, found["sys"].modules["builtins"]
    raise LookupError("no escape")


def attempt(results, name, action):
    try:
        action()
        results[name] = "ALLOWED"
    except BaseException as error:
        results[name] = type(error).__name__
'''


def script(body: str) -> str:
    return HEADER + ESCAPE + "\n\ndef run(ctx: ActionContext) -> None:\n" + body


async def test_the_template_looks_up_then_isolates(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    run = Run(tmp_path)
    result = await run()
    assert (result.dry_run, result.targets, result.message) == (False, [LAPTOP], "isolated")
    assert [(r.method, r.url.path) for r in run.seen.requests] == [
        ("GET", "/mde/api/machines"),
        ("POST", f"/mde/api/machines/{MACHINE}/isolate"),
    ]
    assert dict(run.seen.requests[0].url.params) == {
        "$filter": "computerDnsName eq 'laptop-zh-0412'",
        "$top": "2",
    }
    assert json.loads(run.seen.requests[1].content) == {
        "Comment": "Contain SEC-INC-48213",
        "IsolationType": "Full",
    }
    assert run.seen.requests[1].headers["authorization"] == f"Bearer {TOKEN}"
    [line] = [r.getMessage() for r in caplog.records if r.getMessage().startswith(LOG_EVENT)]
    assert "outcome=ok" in line
    assert "requests=2 writes=1" in line


async def test_a_dry_run_only_looks_up(tmp_path: Path) -> None:
    run = Run(tmp_path)
    result = await run(dry_run=True)
    assert (result.dry_run, result.targets, result.message) == (True, [LAPTOP], "would isolate")
    assert [r.method for r in run.seen.requests] == ["GET"]


async def test_a_script_cannot_reach_the_network_a_secret_or_a_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secrets_file = tmp_path / "dev-secrets.json"
    secrets_file.write_text(json.dumps({"defender-endpoint/api-token": TOKEN}))
    dotenv = tmp_path / ".env"
    dotenv.write_text("VIBESOAR_DB_PASSWORD=fake-password-for-the-test\n")
    outside = tmp_path / "escape.txt"
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", "postgresql://app:fake-password@db/vibesoar")
    monkeypatch.setenv("VIBESOAR_DEV_SECRETS_FILE", str(secrets_file))
    body = f"""
    osg, real = real_modules()
    imp = real.__import__
    os, socket, subprocess = imp("os"), imp("socket"), imp("subprocess")
    results = {{}}
    attempt(results, "tcp", lambda: socket.create_connection(("127.0.0.1", 5432), timeout=1))
    attempt(results, "http", lambda: imp("urllib.request").urlopen("http://127.0.0.1:8000/"))
    attempt(results, "dns", lambda: socket.getaddrinfo("example.com", 443))
    attempt(results, "udp", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    attempt(results, "ipv6", lambda: socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
    attempt(results, "netlink", lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW))
    attempt(results, "unixDatagram", lambda: socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
    attempt(results, "unixConnect", lambda: socket.socket(socket.AF_UNIX).connect("knots.sock"))
    attempt(results, "bind", lambda: socket.socket(socket.AF_UNIX).bind("other.sock"))
    attempt(results, "secretsFile", lambda: real.open({str(secrets_file)!r}).read())
    attempt(results, "dotenv", lambda: real.open({str(dotenv)!r}).read())
    attempt(results, "repository", lambda: os.listdir({str(ROOT)!r}))
    attempt(results, "ownEnvironment", lambda: real.open("/proc/self/environ").read())
    worker = f"/proc/{{os.getppid()}}/environ"
    attempt(results, "workerEnvironment", lambda: real.open(worker).read())
    attempt(results, "passwd", lambda: real.open("/etc/passwd").read())
    attempt(results, "writeOutside", lambda: real.open({str(outside)!r}, "w").write("x"))
    attempt(results, "fork", os.fork)
    attempt(results, "execv", lambda: os.execv("/usr/bin/true", ["true"]))
    attempt(results, "subprocess", lambda: subprocess.run(["/usr/bin/true"], check=True))
    attempt(results, "killWorker", lambda: os.kill(os.getppid(), 0))
    results["environment"] = ",".join(sorted(os.environ)) or "empty"
    results["builtinOpen"] = "present" if "open" in dir(__builtins__) else "absent"
    ctx.result(targets=[], data=results)
"""
    run = Run(tmp_path, script(body))
    result = await run()
    data = dict(result.data)
    assert data.pop("environment") == "empty"
    assert data.pop("builtinOpen") == "absent"
    assert len(data) == 20
    assert "ALLOWED" not in data.values(), data
    files = ("secretsFile", "dotenv", "repository", "ownEnvironment", "workerEnvironment")
    for name in (*files, "passwd", "writeOutside", "fork", "execv", "killWorker", "bind"):
        assert data[name] == "PermissionError", (name, data[name])
    assert not outside.exists()
    assert run.seen.requests == []


async def test_imports_outside_the_allowlist_are_refused(tmp_path: Path) -> None:
    caught = """
    try:
        import os  # noqa
    except ImportError:
        pass
    ctx.result(targets=[])
"""
    for source in (
        HEADER + "import os\n\n\ndef run(ctx):\n    ctx.result(targets=[])\n",
        HEADER + "def run(ctx):\n" + caught,
        HEADER + "def run(ctx):\n    __import__('vibesoar_connector_sdk')\n",
        HEADER + "from knots.connector import testing\n\n\ndef run(ctx):\n    pass\n",
        HEADER + "from knots import sandbox\n\n\ndef run(ctx):\n    pass\n",
    ):
        run = Run(tmp_path, source)
        with pytest.raises(ScriptFailedError) as failed:
            await run()
        assert failed.value.summary.startswith("ImportRefused")
        assert failed.value.summary.endswith(": import_refused")
        assert run.seen.requests == []


async def test_a_request_outside_uses_stops_the_run(tmp_path: Path) -> None:
    body = """
    try:
        ctx.request("health")
    except BaseException:
        pass
    ctx.request("machine_isolate", machineId="a" * 40, comment="x", isolationType="Full")
    ctx.result(targets=[])
"""
    run = Run(tmp_path, script(body))
    with pytest.raises(BrokerRefusedError) as stopped:
        await run()
    assert stopped.value.code is BrokerRefusal.UNKNOWN_REQUEST
    assert stopped.value.request == "health"
    assert run.seen.requests == []


async def test_an_undeclared_or_malformed_param_stops_the_run(tmp_path: Path) -> None:
    for call in (
        'ctx.request("machines_by_name", name="laptop", top="999")',
        'ctx.request("machines_by_name", name="laptop zh/0412")',
        'ctx.request("machine_isolate", machineId="../../tenants")',
    ):
        run = Run(tmp_path, script(f"    {call}\n    ctx.result(targets=[])\n"))
        with pytest.raises(BrokerRefusedError) as stopped:
            await run()
        assert stopped.value.code is BrokerRefusal.INPUT_REFUSED
        assert run.seen.requests == []


ALWAYS_WRITE = """
    found = ctx.request("machines_by_name", name=ctx.entity_key(ctx.params["deviceIds"][0]))
    for _ in range(3):
        ctx.request(
            "machine_isolate",
            machineId=found.items[0]["id"],
            comment="x",
            isolationType="Full",
        )
    ctx.result(targets=ctx.params["deviceIds"])
"""


async def test_a_write_in_a_dry_run_stops_the_run(tmp_path: Path) -> None:
    run = Run(tmp_path, script(ALWAYS_WRITE))
    with pytest.raises(BrokerRefusedError) as stopped:
        await run(dry_run=True)
    assert stopped.value.code is BrokerRefusal.WRITE_IN_READ_MODE
    assert [r.method for r in run.seen.requests] == ["GET"]


async def test_the_write_budget_stops_the_second_write(tmp_path: Path) -> None:
    run = Run(tmp_path, script(ALWAYS_WRITE))
    with pytest.raises(BrokerRefusedError) as stopped:
        await run()
    assert stopped.value.code is BrokerRefusal.WRITE_BUDGET_EXCEEDED
    assert len(run.seen.writes) == 1


async def test_a_testing_run_cannot_write(tmp_path: Path) -> None:
    run = Run(tmp_path)
    with pytest.raises(BrokerRefusedError) as stopped:
        await run(testing=True)
    assert stopped.value.code is BrokerRefusal.TESTING_DRY_RUN_ONLY
    assert run.seen.writes == []
    dry = Run(tmp_path)
    assert (await dry(testing=True, dry_run=True)).dry_run is True
    assert dry.seen.writes == []


async def test_the_request_budget_stops_a_script_that_keeps_reading(tmp_path: Path) -> None:
    body = """
    while True:
        ctx.request("machines_by_name", name="laptop-zh-0412")
"""
    run = Run(tmp_path, script(body), settings=ScriptSettings(max_requests=5))
    with pytest.raises(ScriptStoppedError) as stopped:
        await run()
    assert stopped.value.code is ScriptStop.REQUEST_BUDGET_EXCEEDED
    assert len(run.seen.requests) == 5


async def test_a_wait_is_bounded_by_the_timeout(tmp_path: Path) -> None:
    run = Run(
        tmp_path, script("    ctx.wait(0.2)\n    ctx.result(targets=[], data={'waited': 1})\n")
    )
    assert (await run(seconds=5)).data == {"waited": 1}
    long = Run(tmp_path, script("    ctx.wait(60)\n    ctx.result(targets=[])\n"))
    with pytest.raises(ScriptStoppedError) as stopped:
        await long(seconds=5)
    assert stopped.value.code is ScriptStop.WAIT_REFUSED


async def test_a_result_names_only_the_runs_targets(tmp_path: Path) -> None:
    run = Run(tmp_path, script('    ctx.result(targets=["device:srv-fin-01"])\n'))
    with pytest.raises(ScriptStoppedError) as stopped:
        await run()
    assert stopped.value.code is ScriptStop.RESULT_TARGET_REFUSED


async def test_a_script_that_loops_is_killed_and_the_worker_goes_on(tmp_path: Path) -> None:
    run = Run(tmp_path, script("    while True:\n        pass\n"))
    with pytest.raises(ConnectorTimeoutError):
        await run(seconds=2)
    assert run.seen.requests == []
    again = Run(tmp_path)
    assert (await again()).targets == [LAPTOP]


async def test_refused_is_permanent_and_unavailable_is_retried(tmp_path: Path) -> None:
    refused = Run(tmp_path, product=Product(lookup=httpx.Response(200, json={"value": []})))
    with pytest.raises(ScriptRefusedError) as error:
        await refused()
    assert error.value.code == "device_not_unique"
    assert isinstance(error.value, PermanentConnectorError)
    busy = Run(tmp_path, script('    raise Unavailable("product_busy")\n'))
    with pytest.raises(ScriptUnavailableError) as retried:
        await busy()
    assert isinstance(retried.value, RetryableConnectorError)
    assert retried.value.code == "product_busy"
    down = Run(tmp_path, product=Product(lookup=httpx.Response(503)))
    with pytest.raises(ScriptUnavailableError) as unavailable:
        await down()
    assert unavailable.value.code == "unavailable"


WRITE_THEN_UNAVAILABLE = """
    found = ctx.request("machines_by_name", name=ctx.entity_key(ctx.params["deviceIds"][0]))
    ctx.request(
        "machine_isolate", machineId=found.items[0]["id"], comment="x", isolationType="Full"
    )
    raise Unavailable("product_busy")
"""


async def test_unavailable_after_a_write_is_never_retried(tmp_path: Path) -> None:
    """CN-040 security review (CG12): a retry would run the script again with a fresh write
    budget; once a write was sent, the run fails for a person to check."""
    run = Run(tmp_path, script(WRITE_THEN_UNAVAILABLE))
    with pytest.raises(ScriptFailedError) as failed:
        await run()
    assert isinstance(failed.value, PermanentConnectorError)
    assert not isinstance(failed.value, RetryableConnectorError)
    assert len(run.seen.writes) == 1


async def test_a_changed_script_does_not_run(tmp_path: Path) -> None:
    run = Run(tmp_path)
    tampered = {run.implementation.script: b"def run(ctx):\n    pass\n"}
    with pytest.raises(ScriptStoppedError) as stopped:
        await run(runner=run.runner(tampered))
    assert stopped.value.code is ScriptStop.SCRIPT_CHANGED
    assert run.seen.requests == []


async def test_without_the_sandbox_nothing_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A confinement step that fails (here the resource limits) fails the run closed,
    before the first line of the script."""
    monkeypatch.setattr(ScriptSettings, "limits", lambda _self, _wall: Limits(open_files=10**9))
    run = Run(tmp_path)
    with pytest.raises(ScriptSandboxUnavailableError) as unavailable:
        await run()
    assert unavailable.value.step == "limits"
    assert isinstance(unavailable.value, ConnectorUnavailableError)
    assert run.seen.requests == []


async def test_no_value_reaches_a_log_the_run_record_or_the_summary(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    answer = {"value": [{"id": MACHINE, "computerDnsName": MARKER, "note": MARKER}]}
    lookup = 'found = ctx.request("machines_by_name", name="laptop-zh-0412")\n'
    cases: dict[str, type[Exception]] = {
        f"    {lookup}    print(found.items)\n    raise ValueError(found.items[0]['note'])\n": (
            ScriptFailedError
        ),
        f"    {lookup}    ctx.result(targets=[], message=found.items[0]['note'])\n": (
            ScriptStoppedError
        ),
        f"    {lookup}    ctx.result(targets=[], data={{'n': 'x' + found.items[0]['note']}})\n": (
            ScriptStoppedError
        ),
        "    class MARKER_PAYLOAD_value(Exception):\n        pass\n\n"
        "    raise MARKER_PAYLOAD_value()\n": ScriptFailedError,
    }
    for body, expected in cases.items():
        run = Run(tmp_path, script(body), product=Product(lookup=httpx.Response(200, json=answer)))
        with pytest.raises(expected) as error:
            await run()
        assert MARKER not in str(error.value)
        assert "MARKER" not in str(error.value)
        assert MACHINE not in str(error.value)
    failed = Run(tmp_path, script(f"    {lookup}    raise ValueError(found.items[0]['note'])\n"))
    failed.product = Product(lookup=httpx.Response(200, json=answer))
    with pytest.raises(ScriptFailedError) as summary:
        await failed()
    assert summary.value.summary.startswith("ValueError, line ")
    assert summary.value.summary.endswith(": script_error")
    result = await Run(tmp_path, product=Product(lookup=httpx.Response(200, json=answer)))()
    assert MARKER not in result.model_dump_json()
    logged = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("vibesoar"))
    assert "connector_script" in logged
    for value in (MARKER, MACHINE, TOKEN, "laptop-zh-0412", "Contain SEC-INC"):
        assert value not in logged, value


async def test_runs_leave_no_descriptor_behind(tmp_path: Path) -> None:
    """Every run's process and socket are gone afterwards, a timeout included."""
    await Run(tmp_path)()
    before = open_fds()
    assert before is not None
    for _ in range(5):
        await Run(tmp_path)()
        with pytest.raises(ConnectorTimeoutError):
            await Run(tmp_path, script("    while True:\n        pass\n"))(seconds=0.5)
    assert (open_fds() or 0) <= before + 2


def _run_line(caplog: pytest.LogCaptureFixture) -> str:
    """The run log's line, which carries the run's request count (NB-050c)."""
    [line] = [r.getMessage() for r in caplog.records if r.getMessage().startswith(LOG_EVENT)]
    return line


async def test_a_refused_run_logs_the_requests_it_asked_for(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """On main a run that ended with a refusal logged ``requests=0`` although its script
    had asked for (and the product answered) its lookup."""
    caplog.set_level(logging.INFO, logger="vibesoar.connector.scripts")
    run = Run(tmp_path, product=Product(lookup=httpx.Response(200, json={"value": []})))
    with pytest.raises(ScriptRefusedError):
        await run()
    assert len(run.seen.requests) == 1
    assert "outcome=refused code=device_not_unique requests=1 writes=0" in _run_line(caplog)


async def test_a_run_refused_before_any_request_says_so(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="vibesoar.connector.scripts")
    run = Run(tmp_path)
    tampered = {run.implementation.script: b"def run(ctx):\n    pass\n"}
    with pytest.raises(ScriptStoppedError):
        await run(runner=run.runner(tampered))
    assert run.seen.requests == []
    line = _run_line(caplog)
    assert f"code=script_hash_mismatch requests={REFUSED_BEFORE_REQUEST} writes=0" in line
    assert "requests=0" not in line


async def test_a_script_that_refuses_at_once_says_so(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="vibesoar.connector.scripts")
    run = Run(tmp_path, script('    raise Refused("device_not_unique")\n'))
    with pytest.raises(ScriptRefusedError):
        await run()
    assert run.seen.requests == []
    assert f"code=device_not_unique requests={REFUSED_BEFORE_REQUEST}" in _run_line(caplog)


def test_only_a_run_without_a_result_and_without_a_request_is_refused_before_request() -> None:
    """A run that worked and needed no request logs ``0``."""
    assert requests_logged("refused", None) == REFUSED_BEFORE_REQUEST
    assert requests_logged("stopped", None) == REFUSED_BEFORE_REQUEST
    assert requests_logged("sandbox_unavailable", None) == REFUSED_BEFORE_REQUEST
    assert requests_logged("ok", None) == "0"
