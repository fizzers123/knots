"""The active ``PolicySet``: what every decision function reads (CF-010, ADR 0017).

``active_policy()`` is a ``ContextVar`` that defaults to ``BASELINE``. ``use_policy()``
sets another ``PolicySet`` for the code inside its ``with`` block and restores the one
before afterwards, also when the block raises. A ``ContextVar`` follows the context, so
an ``asyncio`` task sees the policy of the context it was created in, and setting one in
a task never changes what a concurrent task or request decides.

``active_attributes()`` is the same for the attributes of the active version (teams and
their IdP groups, need-to-know topics and the teams that hold them, CF-040): the
``PolicySet`` holds the rule tables only, so a version's ``needToKnow.<topic>.grantedToTeams``
reaches ``need_to_know.may_read`` through :func:`use_attributes`. It defaults to the
shipped baseline's attributes, which grant no topic to any team.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from vibesoar_policy.baseline import BASELINE
from vibesoar_policy.config.compiled import RbacAttributes
from vibesoar_policy.config.compiler import compile_baseline
from vibesoar_policy.policy_set import PolicySet

_ACTIVE: ContextVar[PolicySet] = ContextVar("vibesoar_policy_active", default=BASELINE)
_ATTRIBUTES: ContextVar[RbacAttributes | None] = ContextVar(
    "vibesoar_policy_attributes", default=None
)


def active_policy() -> PolicySet:
    """The ``PolicySet`` decisions use now: ``BASELINE`` unless :func:`use_policy` set one."""
    return _ACTIVE.get()


@contextmanager
def use_policy(policy: PolicySet) -> Iterator[PolicySet]:
    """Decide with ``policy`` inside the ``with`` block, for callers and tests."""
    token = _ACTIVE.set(policy)
    try:
        yield policy
    finally:
        _ACTIVE.reset(token)


def active_attributes() -> RbacAttributes:
    """The attributes decisions use now: the shipped baseline's unless
    :func:`use_attributes` set a version's."""
    return _ATTRIBUTES.get() or compile_baseline().attributes


@contextmanager
def use_attributes(attributes: RbacAttributes) -> Iterator[RbacAttributes]:
    """Decide with ``attributes`` inside the ``with`` block (the loaded version's)."""
    token = _ATTRIBUTES.set(attributes)
    try:
        yield attributes
    finally:
        _ATTRIBUTES.reset(token)
