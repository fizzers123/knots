"""The ``kernels`` part of ``/readyz`` (NB-014, ND7): warnings from the host's memory,
never from a kernel, never a reason to be unready; none without a host."""

import asyncio
import json

from vibesoar_worker.health import HealthState, kernel_warnings, serve_health
from vibesoar_worker.kernels.host import KernelHost, install
from vibesoar_worker.kernels.lease import LocalLeases
from vibesoar_worker.kernels.spec import StaticCatalog

from .conftest import fast_settings, intake


async def readyz(state: HealthState) -> tuple[str, dict[str, object]]:
    server = await serve_health(state, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET /readyz HTTP/1.1\r\nHost: x\r\n\r\n")
        await writer.drain()
        response = (await reader.read()).decode()
        writer.close()
    head, _, body = response.partition("\r\n\r\n")
    answer = json.loads(body)
    assert isinstance(answer, dict)
    return head.splitlines()[0], answer


class DownLeases(LocalLeases):
    @property
    def healthy(self) -> bool:
        return False

    async def acquire(self, kernel_id: str) -> bool:
        return False


async def test_without_a_host_there_is_no_kernel_warning() -> None:
    previous = install(None)
    try:
        assert kernel_warnings() == []
        line, answer = await readyz(HealthState(ready=True, connectors=None, warnings=[]))
        assert " 200 " in line
        assert "warnings" not in answer
    finally:
        install(previous)


async def test_a_lease_outage_is_a_warning_and_the_worker_stays_ready() -> None:
    host = KernelHost(
        catalog=StaticCatalog([intake("sentinel")]), leases=DownLeases(), settings=fast_settings()
    )
    await host.start()
    previous = install(host)
    try:
        line, answer = await readyz(HealthState(ready=True, connectors=None, warnings=[]))
        assert " 200 " in line
        assert answer["warnings"] == ["kernels_lease_down"]
    finally:
        install(previous)
        await host.aclose()


async def test_a_failing_kernel_report_never_fails_readiness() -> None:
    def broken() -> list[str]:
        raise RuntimeError("no host")

    line, answer = await readyz(
        HealthState(ready=True, connectors=None, warnings=[], kernels=broken)
    )
    assert " 200 " in line
    assert "warnings" not in answer
    state = HealthState(
        ready=True,
        connectors=None,
        warnings=[],
        kernels=lambda: ["kernel_unavailable:intake:sentinel"],
    )
    line, answer = await readyz(state)
    assert answer["warnings"] == ["kernel_unavailable:intake:sentinel"]
