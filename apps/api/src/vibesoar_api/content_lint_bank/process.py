"""The bank's lint rules in a process that serves no request (AN-098).

The API binds the ``lint`` version in PROD for every request (the configuration runtime's
middleware) and installs :class:`~vibesoar_api.content_lint_bank.BankRules` at start. A
process that calls a content promotion gate in process, such as the demo scripts
(``scripts/demo_capabilities.py``, ``scripts/demo_connectors.py``,
``scripts/demo_flows.py``), has neither, so every gate refused ``lint_config_unavailable``.

:func:`prod_lint` gives such a process both, the way a request gets them:

- the configuration runtime's own loader (``ConfigLoader`` with the ``lint`` domain's spec,
  no other domain) loads the version in PROD after every check of ADR 0017 passed in this
  process: the audit record of its activation, the compiled hash, the guardrails and the
  suite. Like every process it reports the load in ``config_loads`` (``config.loaded``)
  or the refusal (``config.load_refused``, the version ``degraded``);
- ``LintSpec.bind`` (``use_lint``) binds the loaded version and ``BankRules`` is the content
  lint's source inside the ``async with`` block.

G16 stays: with no activation or no loadable version nothing is bound, the gates refuse
``lint_config_unavailable``, and the shipped baseline is never bound in its place. The
snapshot the block receives says which: ``CODE`` (no activation of ``lint`` yet) or
``UNAVAILABLE`` (an activation whose version this process did not load within
``wait_seconds``: its audit record is not chained yet, or the load was refused).
"""

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Final

from vibesoar_api.config_runtime.core.content import content_source
from vibesoar_api.config_runtime.core.loader import ConfigLoader, Sessions
from vibesoar_api.config_runtime.core.state import CODE, Snapshot
from vibesoar_api.content_lint.rules import using
from vibesoar_api.content_lint_bank import BankRules
from vibesoar_contracts.config import ConfigDomainId, ConfigProcessKind
from vibesoar_policy.config.domains import spec_for

POLL_SECONDS: Final = 1.0
"""How often the loader reads the activation again while its audit record is pending."""


async def _load(loader: ConfigLoader, wait_seconds: float) -> Snapshot:
    deadline = time.monotonic() + wait_seconds
    await loader.poll()
    while _still_waiting(loader.own_snapshot()) and time.monotonic() < deadline:
        await asyncio.sleep(POLL_SECONDS)
        await loader.poll()
    return loader.own_snapshot()


def _still_waiting(snapshot: Snapshot) -> bool:
    """An activation exists and nothing is loaded yet: its record may still be chained."""
    return snapshot.loaded is None and snapshot != CODE


def why_unbound(snapshot: Snapshot) -> str:
    """Why :func:`prod_lint` bound nothing, for a report line (no value, no secret)."""
    if snapshot == CODE:
        return "no lint version is in PROD"
    return (
        "the lint version in PROD did not load in this process (config_loads names a "
        "refusal; otherwise the audit record of its activation is not chained yet)"
    )


@asynccontextmanager
async def prod_lint(
    sessions: Sessions,
    *,
    repository: str | None,
    instance: str,
    wait_seconds: float,
    kind: ConfigProcessKind = ConfigProcessKind.API,
) -> AsyncIterator[Snapshot]:
    """The ``lint`` version in PROD loaded by this process and bound for the block.

    ``repository`` is the content repository a version's suite is read from (a baseline
    has none); ``instance`` names this process in ``config_loads``."""
    spec = spec_for(ConfigDomainId.LINT)
    loader = ConfigLoader(
        sessions=sessions,
        kind=kind,
        content=content_source(repository),
        instance=instance,
        spec=spec,
        others=(),
    )
    snapshot = await _load(loader, wait_seconds)
    if snapshot.loaded is None:
        yield snapshot
        return
    with using(BankRules()), spec.bind(snapshot.loaded.compiled):
        yield snapshot


__all__ = ["POLL_SECONDS", "prod_lint", "why_unbound"]
