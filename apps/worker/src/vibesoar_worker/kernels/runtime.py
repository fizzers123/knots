"""Wiring a kernel host into a worker process (NB-021 calls :func:`build_host`).

``build_host`` returns ``None`` unless ``VIBESOAR_KERNELS_ENABLED=true``: with the
default nothing starts, no lease is taken and no kernel call is served, so today's
runtime is unchanged (wave J1). Enabled, it wires:

- the leases on one connection of ``engine`` (``PostgresLeases``, holder
  ``worker:<host>:<pid>:<random>``);
- the call queue's server and client in system scope, each with its own ``LISTEN``
  connection (``knots_kernel_calls``, ``knots_kernel_answers``);
- the intake tick timeout from ``VIBESOAR_SIGNALS_READ_TIMEOUT_SECONDS``;
- the process's ``/readyz`` warnings (:func:`vibesoar_worker.kernels.host.install`).

:func:`call_tick` submits one tick from a process that holds no kernel (the stack's
check, an operator's probe), straight through the queue.
"""

from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncEngine

from vibesoar_db.rls import system_sessions
from vibesoar_layers.calls import (
    ANSWERS_CHANNEL,
    CALLS_CHANNEL,
    CallClient,
    CallServer,
    CallStatus,
    Notifications,
    listen_connect,
)
from vibesoar_worker.kernels.host import (
    TICK_OPERATION,
    KernelHost,
    PortFactory,
    TickObserver,
    default_ports,
    install,
)
from vibesoar_worker.kernels.lease import PostgresLeases, holder_name
from vibesoar_worker.kernels.settings import KernelSettings, intake_tick_timeout
from vibesoar_worker.kernels.spec import KernelCatalog
from vibesoar_worker.kernels.tick import Code, TickOutcome, TickRequest


@dataclass
class HostRuntime:
    host: KernelHost
    calls: Notifications
    answers: Notifications

    async def aclose(self) -> None:
        install(None)
        await self.host.aclose()
        await self.calls.stop()
        await self.answers.stop()


async def build_host(
    engine: AsyncEngine,
    catalog: KernelCatalog,
    *,
    ports: PortFactory = default_ports,
    settings: KernelSettings | None = None,
    observe: TickObserver | None = None,
) -> HostRuntime | None:
    """Start this process's kernel host, or ``None`` when the switch is off."""
    use = settings or KernelSettings()
    if not use.enabled:
        return None
    holder = holder_name(use.process_instance)
    sessions = system_sessions(engine)
    connect = listen_connect(engine)
    calls = Notifications(connect, CALLS_CHANNEL)
    answers = Notifications(connect, ANSWERS_CHANNEL)
    await calls.start()
    await answers.start()
    host = KernelHost(
        catalog=catalog,
        leases=PostgresLeases(engine, holder=holder, heartbeat_seconds=use.heartbeat_seconds),
        settings=use,
        ports=ports,
        server=CallServer(sessions, holder=holder, calls=calls),
        client=CallClient(sessions, process=holder, answers=answers),
        sessions=sessions,
        notifications=calls,
        intake_timeout=intake_tick_timeout(),
        observe=observe,
    )
    await host.start()
    install(host)
    return HostRuntime(host=host, calls=calls, answers=answers)


async def call_tick(
    engine: AsyncEngine,
    kernel_id: str,
    request: TickRequest,
    *,
    timeout: float,  # noqa: ASYNC109 - the call's deadline, stored in its row
    process: str,
) -> TickOutcome:
    """One ``tick`` kernel call from a process that holds no kernel."""
    sessions = system_sessions(engine)
    async with Notifications(listen_connect(engine), ANSWERS_CHANNEL) as answers:
        client = CallClient(sessions, process=process, answers=answers)
        result = await client.submit(kernel_id, TICK_OPERATION, request.to_json(), timeout)
    if result.status is CallStatus.ANSWERED and result.answer is not None:
        return TickOutcome.from_json(kernel_id, result.answer.get("tick"))
    if result.status is CallStatus.EXPIRED:
        return TickOutcome.not_run(kernel_id, Code.TICK_TIMEOUT)
    known = {c.value: c for c in Code}
    code = known.get(result.error_code or "", Code.KERNEL_UNAVAILABLE)
    return TickOutcome.not_run(kernel_id, code)
