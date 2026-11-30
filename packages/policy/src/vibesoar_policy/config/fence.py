"""The configuration domains that are down in the running job (AN-049, ADR 0017 G16).

A domain with an activation but no loadable version never decides anything, and the
sources of before never decide in its place (G16). The API answers that with a 503 on the
routes that need the domain (FT-093). The worker runs every job that does not declare the
domain (``vibesoar_worker.config.needs``), so a declaration that is too small must still
fail closed: the worker's configuration runtime runs each job inside :func:`fenced` with
the domains that are down, and the readers of those domains (``active_sla``,
``active_compliance``, ``active_privacy``, ``active_insider``) call :func:`check`, which
raises :class:`ConfigDomainUnavailableError` instead of answering ``None``.

Outside a fence (a request of the API, a test, a CLI) nothing changes: :func:`check` does
nothing and the readers answer as before.
"""

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from vibesoar_contracts.config import ConfigDomainId

_DOWN: ContextVar[frozenset[ConfigDomainId]] = ContextVar(
    "vibesoar_config_down", default=frozenset()
)


class ConfigDomainUnavailableError(RuntimeError):
    """A reader of ``domain`` was called inside a job while the domain is down."""

    def __init__(self, domain: ConfigDomainId) -> None:
        super().__init__(f"the {domain.value} configuration is unavailable")
        self.domain = domain


def down() -> frozenset[ConfigDomainId]:
    """The domains fenced off for the running job; empty outside a fence."""
    return _DOWN.get()


def check(domain: ConfigDomainId) -> None:
    """Raise when ``domain`` is fenced off for the running job (fail closed, G16)."""
    if domain in _DOWN.get():
        raise ConfigDomainUnavailableError(domain)


@contextmanager
def fenced(domains: Iterable[ConfigDomainId]) -> Iterator[frozenset[ConfigDomainId]]:
    """Fence off ``domains`` for the code inside the ``with`` block (a ``ContextVar``, so a
    concurrent job never sees another one's fence)."""
    value = frozenset(domains)
    token = _DOWN.set(value)
    try:
        yield value
    finally:
        _DOWN.reset(token)


__all__ = ["ConfigDomainUnavailableError", "check", "down", "fenced"]
