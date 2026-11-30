"""The products' declared rate limits, enforced by the mocks (NB-094).

A real tenant throttles: Defender for Endpoint answers ``429 Too Many Requests`` with a
``Retry-After`` beyond 100 calls a minute or 1,500 an hour on List alerts. The mock world
does the same with the limits the capability folders declare (``capability.yaml``
``sources.<id>.rateLimits``), so a test sees what a bank's pilot would:

- :func:`declared_limits` reads every ``capabilities/<capability>/capability.yaml`` and,
  for each source, which mock operation draws from which budget: the events and inventory
  reads of the role's block in ``connectors/<id>/connector.yaml`` (a signal source mock
  serves the ``source`` block, an action and context mock the ``connector`` block) and the
  query kinds;
- :func:`enforce_declared_limits` gives each mock of a suite its :class:`RateLimiter`; a
  read over a window raises ``RateLimitedError`` with the seconds until the oldest call
  leaves it, which the mock world answers as ``429`` with ``Retry-After``
  (``vibesoar_mockworld.app``). A refused call is not counted;
- the suite builders enforce them when ``VIBESOAR_MOCK_WORLD_RATE_LIMITS=declared``
  (:func:`enforce_from_environment`); unset or ``off`` (the default) the mocks answer
  every call, as the in-process tests expect. The directories are
  ``VIBESOAR_NOTEBOOKS_BASELINE_DIR`` and ``VIBESOAR_CONNECTOR_BASELINE_DIR``, by default
  the repository's ``capabilities/`` and ``connectors/``.

Nothing here holds a record value: source ids, budget names, counts and seconds.
"""

import bisect
import math
import os
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal

from vibesoar_connector_sdk import RateLimitedError
from vibesoar_connector_sdk.content.safe_yaml import load_yaml
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.notebooks import CapabilityManifest

if TYPE_CHECKING:
    from vibesoar_connectors_mock.base import MockConnector

ENV: Final = "VIBESOAR_MOCK_WORLD_RATE_LIMITS"
CAPABILITIES_ENV: Final = "VIBESOAR_NOTEBOOKS_BASELINE_DIR"
CONNECTORS_ENV: Final = "VIBESOAR_CONNECTOR_BASELINE_DIR"
ROOT: Final = Path(__file__).resolve().parents[4]
EVENTS: Final = "fetch_events"
INVENTORY: Final = "fetch_inventory"

Clock = Callable[[], float]
Role = Literal["source", "connector"]


@dataclass(frozen=True)
class Window:
    calls: int
    seconds: float


@dataclass
class SourceLimits:
    """One source's declared budgets and the mock operations that draw from them."""

    budgets: dict[str, tuple[Window, ...]] = field(default_factory=dict)
    by_request: dict[str, str] = field(default_factory=dict)
    by_kind: dict[str, str] = field(default_factory=dict)
    reads: dict[Role, dict[str, str]] = field(default_factory=dict)
    """Per role, ``fetch_events`` and ``fetch_inventory`` to their declared request."""

    def budget_of(self, role: Role, operation: str) -> str | None:
        """The budget of an operation: ``fetch_events``, ``fetch_inventory`` or
        ``query:<kind>``."""
        if operation.startswith("query:"):
            return self.by_kind.get(operation.removeprefix("query:"))
        request = self.reads.get(role, {}).get(operation)
        return self.by_request.get(request) if request is not None else None


class RateLimiter:
    """The sliding windows of one mock's budgets (a real tenant's throttle)."""

    def __init__(
        self, product: str, role: Role, limits: SourceLimits, *, clock: Clock = time.monotonic
    ) -> None:
        self.product = product
        self.role = role
        self.limits = limits
        self._clock = clock
        self._calls: dict[str, list[float]] = {}

    def __repr__(self) -> str:
        return f"RateLimiter({self.product!r}, budgets={sorted(self.limits.budgets)})"

    def check(self, operation: str) -> None:
        """Count one call of ``operation``, or raise ``RateLimitedError`` (not counted)
        with the whole seconds until the call fits every window."""
        name = self.limits.budget_of(self.role, operation)
        if name is None:
            return
        windows = self.limits.budgets[name]
        now = self._clock()
        calls = self._calls.setdefault(name, [])
        longest = max(w.seconds for w in windows)
        del calls[: bisect.bisect_right(calls, now - longest)]
        wait = 0.0
        for window in windows:
            start = bisect.bisect_right(calls, now - window.seconds)
            inside = len(calls) - start
            if inside >= window.calls:
                wait = max(wait, calls[start + inside - window.calls] + window.seconds - now)
        if wait > 0:
            seconds = max(1, math.ceil(wait))
            msg = f"{self.product}: HTTP 429 Too Many Requests ({name})"
            raise RateLimitedError(msg, retry_after_seconds=float(seconds))
        calls.append(now)


def _mapping(value: JsonValue) -> dict[str, JsonValue]:
    return value if isinstance(value, dict) else {}


def _block_reads(definition: Mapping[str, JsonValue], block: str) -> dict[str, str]:
    found: dict[str, str] = {}
    plan = _mapping(definition.get(block))
    for read, operation in (("events", EVENTS), ("inventory", INVENTORY)):
        request = _mapping(plan.get(read)).get("request")
        if isinstance(request, str):
            found[operation] = request
    return found


def declared_limits(
    capabilities: Path | None = None, connectors: Path | None = None
) -> dict[str, SourceLimits]:
    """Every source's declared budgets (``capability.yaml``), with the reads of each role
    (``connectors/<id>/connector.yaml``). A folder or definition that does not read is
    left out: its products are not limited."""
    capabilities = capabilities or Path(os.environ.get(CAPABILITIES_ENV, ROOT / "capabilities"))
    connectors = connectors or Path(os.environ.get(CONNECTORS_ENV, ROOT / "connectors"))
    found: dict[str, SourceLimits] = {}
    if not capabilities.is_dir():
        return found
    for path in sorted(capabilities.glob("*/capability.yaml")):
        try:
            manifest = CapabilityManifest.model_validate(load_yaml(path.read_bytes()))
        except (OSError, ValueError):
            continue
        for source_id, source in manifest.sources.items():
            if not source.rate_limits:
                continue
            limits = SourceLimits()
            for name, limit in source.rate_limits.items():
                windows = tuple(Window(w.calls, float(w.seconds)) for w in limit.windows)
                limits.budgets[name] = windows
                limits.by_request.update(dict.fromkeys(limit.requests, name))
                limits.by_kind.update(dict.fromkeys(limit.query_kinds, name))
            try:
                data = (connectors / source_id / "connector.yaml").read_bytes()
                definition = _mapping(load_yaml(data))
            except (OSError, ValueError):
                definition = {}
            source_reads = _block_reads(definition, "source")
            connector_reads = _block_reads(definition, "connector")
            limits.reads = {
                "source": source_reads or connector_reads,
                "connector": connector_reads,
            }
            found[source_id] = limits
    return found


def enforce_declared_limits(
    mocks: Iterable["MockConnector"],
    *,
    role: Role,
    limits: Mapping[str, SourceLimits] | None = None,
    clock: Clock = time.monotonic,
) -> list[str]:
    """Give each mock with declared budgets its limiter; the ids it limited."""
    declared = limits if limits is not None else declared_limits()
    limited: list[str] = []
    for mock in mocks:
        found = declared.get(mock.connector_id)
        if found is None:
            continue
        mock.limit_rates(RateLimiter(mock.product, role, found, clock=clock))
        limited.append(mock.connector_id)
    return limited


def enforced() -> bool:
    return os.environ.get(ENV, "off").strip().lower() == "declared"


def enforce_from_environment(mocks: Iterable["MockConnector"], *, role: Role) -> list[str]:
    """:func:`enforce_declared_limits` when ``VIBESOAR_MOCK_WORLD_RATE_LIMITS=declared``."""
    if not enforced():
        return []
    return enforce_declared_limits(mocks, role=role)
