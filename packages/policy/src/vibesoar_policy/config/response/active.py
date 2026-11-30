"""The ``response`` version a job runs playbooks with (FT-031).

``active_response()`` is a ``ContextVar``: ``None`` while no ``response`` version is bound
(before the domain's first activation, or outside a job), and then the shipped baseline
decides (version 1, today's literals). The configuration runtime binds the loaded version
for every request and job with :func:`use_response`. Which version a playbook run uses,
with its number and hash, is read by ``vibesoar_worker.playbooks.configuration``.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from vibesoar_policy.config.response.compiled import CompiledResponse

_ACTIVE: ContextVar[CompiledResponse | None] = ContextVar("vibesoar_policy_response", default=None)


def active_response() -> CompiledResponse | None:
    return _ACTIVE.get()


@contextmanager
def use_response(compiled: CompiledResponse) -> Iterator[CompiledResponse]:
    token = _ACTIVE.set(compiled)
    try:
        yield compiled
    finally:
        _ACTIVE.reset(token)
