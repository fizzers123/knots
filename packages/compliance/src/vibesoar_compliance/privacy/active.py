"""The ``privacy`` version a request decides with (AN-012).

``active_privacy()`` is a ``ContextVar``: ``None`` while no ``privacy`` version is loaded in
this process. The configuration runtime binds the PROD version for every request with
:func:`use_privacy` (``PrivacySpec.bind``). Unlike ``compliance`` there is no source of
before to read when it is ``None``: nothing decides, and the breach routes answer 503
``privacy_config_unavailable`` (``vibesoar_api.config.privacy``). A test binds a version
of its own, for example ``use_privacy(compile_baseline())``.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from vibesoar_compliance.privacy.compiled import CompiledPrivacy
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_policy.config.fence import check

_ACTIVE: ContextVar[CompiledPrivacy | None] = ContextVar("vibesoar_privacy_active", default=None)


def active_privacy() -> CompiledPrivacy | None:
    """The loaded ``privacy`` version, or ``None``: nothing decides (fail closed). Raises
    inside a job while the domain is down (AN-049)."""
    check(ConfigDomainId.PRIVACY)
    return _ACTIVE.get()


@contextmanager
def use_privacy(compiled: CompiledPrivacy) -> Iterator[CompiledPrivacy]:
    token = _ACTIVE.set(compiled)
    try:
        yield compiled
    finally:
        _ACTIVE.reset(token)
