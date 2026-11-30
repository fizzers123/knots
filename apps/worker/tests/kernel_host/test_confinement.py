"""A long-lived kernel holds its sandbox (NB-014, as ``flow_runs/test_sandbox.py``): it
cannot open an IP socket, read the secrets file, ``/proc``, the repository or an
environment variable, start a process or signal another, also after 1,000 ticks; and the
launcher fails closed without Landlock ABI 6.

Each probe is real notebook code in a real kernel (mode ``kernel``). The lint's import
check is bypassed on purpose (``__import__``), so the confinement itself is what stops
it. The probe answers its findings as a requests notebook (``knots.answer``)."""

import json
import os
from pathlib import Path

import pytest
from knots import sandbox
from knots.protocol import Mode, TickOperation
from knots.sandbox import Config, Limits, SandboxError, default_read_paths

from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.kernels.process import KernelProcess, KernelStartError
from vibesoar_worker.kernels.spec import KernelSpec
from vibesoar_worker.kernels.tick import Query, TickOutcome, TickRequest, TickStatus

from .conftest import MARKER, HostFactory, fast_settings, needs_sandbox, requests_kernel

pytestmark = needs_sandbox

ROOT = Path(__file__).resolve().parents[4]
SOURCE = "defender-endpoint"
KERNEL = f"requests:{SOURCE}"

PROBE_HEAD = """import knots

q = knots.request()
results = {}


def attempt(name, action):
    try:
        action()
        results[name] = "ALLOWED"
    except BaseException as error:  # the confinement answers with an error
        results[name] = type(error).__name__


os = __import__("os")
socket = __import__("socket")
"""
PROBE_TAIL = """
knots.answer([results] if q.kind == "probe" else [], [], truncated=False)
"""


def probe_kernel(code: str) -> KernelSpec:
    guarded = "if q.kind == 'probe':\n" + "".join(
        f"    {line}\n" if line else "\n" for line in code.strip("\n").splitlines()
    )
    return requests_kernel(SOURCE, PROBE_HEAD + guarded + PROBE_TAIL)


async def probe(host: KernelHost) -> dict[str, str]:
    outcome = await host.tick(KERNEL, TickRequest(TickOperation.QUERY, query=Query("probe")))
    return answer_of(outcome)


def answer_of(outcome: TickOutcome) -> dict[str, str]:
    assert outcome.status is TickStatus.DONE, outcome
    assert outcome.answer is not None
    [record] = outcome.answer.records
    return {k: str(v) for k, v in record.items()}


NETWORK = """
attempt("tcp_database", lambda: socket.create_connection(("127.0.0.1", 5432), timeout=1))
attempt("tcp_api", lambda: socket.create_connection(("127.0.0.1", 8000), timeout=1))
attempt("dns", lambda: socket.getaddrinfo("example.com", 443))
attempt("ipv6", lambda: socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
attempt("udp", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
attempt("raw", lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP))
attempt("netlink", lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW))
attempt("unix_datagram", lambda: socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
PG = "/var/run/postgresql/.s.PGSQL.5432"
attempt("unix_connect", lambda: socket.socket(socket.AF_UNIX).connect(PG))
attempt("unix_bind", lambda: socket.socket(socket.AF_UNIX).bind("probe.sock"))
attempt("abstract_bind", lambda: socket.socket(socket.AF_UNIX).bind("\\0knots-abstract"))
"""


def files(secrets_file: Path, dotenv: Path) -> str:
    return f"""
results["environment"] = ",".join(sorted(os.environ))
attempt("secrets_file", lambda: open({str(secrets_file)!r}).read())
attempt("dotenv", lambda: open({str(dotenv)!r}).read())
attempt("repository", lambda: os.listdir({str(ROOT)!r}))
attempt("own_environment", lambda: open("/proc/self/environ").read())
attempt("parent_environment", lambda: open("/proc/" + str(os.getppid()) + "/environ").read())
attempt("proc_listing", lambda: os.listdir("/proc"))
attempt("home", lambda: os.listdir({str(Path.home())!r}))
attempt("passwd", lambda: open("/etc/passwd").read())
attempt("write_outside", lambda: open("/tmp/knots-kernel-escape.txt", "w").write("x"))
"""


PROCESSES = """
subprocess = __import__("subprocess")
signal = __import__("signal")
attempt("subprocess", lambda: subprocess.run(["/usr/bin/true"], check=True))
attempt("fork", os.fork)
attempt("signal_parent", lambda: os.kill(os.getppid(), 0))
attempt("signal_init", lambda: os.kill(1, signal.SIGTERM))
attempt("import_worker", lambda: __import__("vibesoar_worker"))
attempt("import_database", lambda: __import__("vibesoar_db"))
"""


async def test_a_kernel_cannot_reach_the_network(make_host: HostFactory) -> None:
    host = make_host(probe_kernel(NETWORK))
    await host.start()
    results = await probe(host)
    assert len(results) == 11
    assert "ALLOWED" not in results.values(), results


async def test_a_kernel_cannot_read_a_secret_proc_the_repository_or_the_environment(
    make_host: HostFactory, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secrets_file = tmp_path / "dev-secrets.json"
    secrets_file.write_text(json.dumps({"defender": f"fake-token-{MARKER}"}))
    secrets_file.chmod(0o600)
    dotenv = tmp_path / ".env"
    dotenv.write_text(f"VIBESOAR_DB_PASSWORD=fake-{MARKER}\n")
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", f"postgresql://app:{MARKER}@db/vibesoar")
    monkeypatch.setenv("VIBESOAR_DEV_SECRETS_FILE", str(secrets_file))
    host = make_host(probe_kernel(files(secrets_file, dotenv)))
    await host.start()
    results = await probe(host)
    assert results.pop("environment") == ""
    assert set(results.values()) == {"PermissionError"}, results


async def test_a_kernel_cannot_start_a_process_or_signal_another(make_host: HostFactory) -> None:
    host = make_host(probe_kernel(PROCESSES))
    await host.start()
    results = await probe(host)
    assert len(results) == 6
    assert "ALLOWED" not in results.values(), results


async def test_the_confinement_holds_after_1000_ticks(
    make_host: HostFactory, tmp_path: Path
) -> None:
    secrets_file = tmp_path / "dev-secrets.json"
    secrets_file.write_text("{}")
    code = NETWORK + files(secrets_file, tmp_path / ".env") + PROCESSES
    host = make_host(probe_kernel(code), settings=fast_settings(queue=4))
    await host.start()
    requests_kernel_waits_for_its_first_call = host.pid(KERNEL) is None
    assert requests_kernel_waits_for_its_first_call
    empty = TickRequest(TickOperation.QUERY, query=Query("alerts"))
    pid: int | None = None
    for _ in range(1000):
        outcome = await host.tick(KERNEL, empty)
        assert outcome.status is TickStatus.DONE
        pid = pid or host.pid(KERNEL)
    the_same_kernel_all_along = host.pid(KERNEL) == pid
    assert the_same_kernel_all_along
    results = await probe(host)
    assert results.pop("environment") == ""
    assert len(results) == 11 + 9 + 6
    assert "ALLOWED" not in results.values(), results
    status = host.status(KERNEL)
    assert status is not None
    assert status.ticks == 1001


async def test_the_kernel_runs_with_landlock_abi_6_or_later(make_host: HostFactory) -> None:
    host = make_host(requests_kernel(SOURCE))
    await host.start()
    await host.tick(KERNEL, TickRequest(TickOperation.QUERY, query=Query("alerts")))
    slot_process = host._slots[KERNEL].process
    assert slot_process is not None
    assert slot_process.landlock_abi is not None
    assert slot_process.landlock_abi >= 6


def test_without_landlock_abi_6_the_kernel_mode_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Checked before any limit is set, so this process stays unconfined."""
    monkeypatch.setattr(sandbox, "landlock_abi", lambda: 5)
    applied: list[object] = []
    monkeypatch.setattr(sandbox, "set_limits", applied.append)
    config = Config(Mode.KERNEL, str(tmp_path), tuple(default_read_paths()), Limits())
    with pytest.raises(SandboxError) as refused:
        sandbox.confine(config)
    assert refused.value.step == "landlock"
    assert applied == []


async def test_a_launcher_that_cannot_confine_never_runs_the_notebook(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A confinement step that fails (here the descriptor limit) fails the start closed,
    before the notebook's first line; the host reports the launcher's step only."""
    spec = requests_kernel(SOURCE)
    process = KernelProcess(spec, fast_settings())
    monkeypatch.setattr(
        KernelProcess, "limits", lambda _self: Limits(memory_bytes=1 << 30, open_files=10**9)
    )
    with pytest.raises(KernelStartError) as failed:
        await process.start()
    assert failed.value.code == "sandbox:limits"
    assert not process.alive


def test_the_kernel_environment_has_no_vibesoar_variable(tmp_path: Path) -> None:
    from vibesoar_worker.flows.sandbox import environment

    keys = set(environment(tmp_path, tmp_path / "knots.sock", "token"))
    assert not {k for k in keys if k.startswith("VIBESOAR")}
    assert os.environ.get("KNOTS_CHANNEL") is None
