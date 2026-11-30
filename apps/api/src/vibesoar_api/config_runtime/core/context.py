"""The snapshot of one request or task, and the shadow decision next to PROD.

:func:`activate` binds a ``Snapshot`` for the code inside its ``with`` block: the loaded
version's ``PolicySet`` becomes ``active_policy()`` (``use_policy``), its attributes
``active_attributes()`` (``use_attributes``: the teams that hold a need-to-know topic),
and the candidate, if one is in TEST, is kept for :func:`shadow_decide`. The loaded versions of
the other domains (``snapshot.others``, for example ``sla``) are bound by their own
``ConfigDomainSpec.bind``. Both are
``ContextVar`` values, so a concurrent request or task never sees another one's snapshot.

``activate(snapshot, fence=True)`` (the worker's jobs, AN-049) also fences off the domains
the snapshot names unavailable (``vibesoar_policy.config.fence``): their readers raise
instead of answering ``None``, so a job never decides with the sources of before (G16).
The API's requests do not fence (``fence=False``, the default): their routes answer 503
for a domain that is down (FT-093).
"""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar

import structlog

from vibesoar_policy.active import active_policy, use_policy
from vibesoar_policy.config.domains import spec_for
from vibesoar_policy.config.fence import fenced
from vibesoar_policy.engine import can
from vibesoar_policy.model import Action, Context, Decision, Resource, Subject

from .shadow import primary_role
from .state import Snapshot

log = structlog.get_logger("vibesoar.config")

_SNAPSHOT: ContextVar[Snapshot | None] = ContextVar("vibesoar_config_snapshot", default=None)


def current_snapshot() -> Snapshot | None:
    """The snapshot of the running request or task, ``None`` outside one."""
    return _SNAPSHOT.get()


@contextmanager
def activate(snapshot: Snapshot, *, fence: bool = False) -> Iterator[Snapshot]:
    token = _SNAPSHOT.set(snapshot)
    try:
        with ExitStack() as stack:
            if fence:
                stack.enter_context(fenced(snapshot.unavailable))
            if snapshot.loaded is not None:
                stack.enter_context(spec_for(snapshot.loaded.domain).bind(snapshot.loaded.compiled))
            for other in snapshot.others:
                stack.enter_context(spec_for(other.domain).bind(other.compiled))
            yield snapshot
    finally:
        _SNAPSHOT.reset(token)


def shadow_decide(
    subject: Subject,
    action: Action,
    resource: Resource,
    context: Context | None,
    decision: Decision,
) -> None:
    """Decide again with the candidate in TEST, if any, and count the difference. The
    answer is dropped; nothing here can change or fail the caller's decision. A candidate
    that raises counts as ``error``."""
    snapshot = _SNAPSHOT.get()
    candidate = None if snapshot is None else snapshot.candidate
    if candidate is None:
        return
    try:
        role = primary_role(subject.roles, active_policy().role_order)
        other: Decision | None
        try:
            with use_policy(candidate.compiled.policy):
                other = can(subject, action, resource, context)
        except Exception:
            other = None
        candidate.recorder.record(role, action.value, resource.ticket_type, decision, other)
    except Exception as error:
        log.warning("config.shadow_failed", error_type=type(error).__name__)
