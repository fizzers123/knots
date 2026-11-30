"""The ``insider`` version a request or job decides with (AN-021).

``active_insider()`` is a ``ContextVar``: ``None`` while no ``insider`` version is loaded in
this process. The configuration runtime binds the PROD version for every request and job
with :func:`use_insider` (``InsiderSpec.bind``). There is no source of before to read when
it is ``None``: nothing decides. The insider case routes that need it answer 503
``insider_config_unavailable`` (``vibesoar_api.config.insider``), and the retention sweep
waits (``floors.retention_plan``). A test binds a version of its own, for example
``use_insider(compile_baseline())``.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from vibesoar_contracts.config import ConfigDomainId
from vibesoar_policy.config.fence import check
from vibesoar_policy.config.insider.compiled import CompiledInsider

_ACTIVE: ContextVar[CompiledInsider | None] = ContextVar("vibesoar_insider_active", default=None)


def active_insider() -> CompiledInsider | None:
    """The loaded ``insider`` version, or ``None``: nothing decides (fail closed). Raises
    inside a job while the domain is down (AN-049)."""
    check(ConfigDomainId.INSIDER)
    return _ACTIVE.get()


@contextmanager
def use_insider(compiled: CompiledInsider) -> Iterator[CompiledInsider]:
    token = _ACTIVE.set(compiled)
    try:
        yield compiled
    finally:
        _ACTIVE.reset(token)
