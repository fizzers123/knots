"""Which flows have a canary (LR-3): read from the worker's ``canary/definitions.yaml``.

A flow without a canary definition is never checked end to end in PROD (ADR 0015 level
4), so it is neither promoted nor enabled. The definitions are data of the worker
(``vibesoar_worker.canary``); the API reads only their ``flowId`` values, from the file the
worker package ships (located without importing the worker) or from
``VIBESOAR_FLOWS_CANARY_DEFINITIONS``. A file that is missing or cannot be read counts as
"no canary for any flow" (deny by default).
"""

import importlib.util
from functools import cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

MAX_BYTES = 512 * 1024


class _Definition(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    flow_id: str | None = Field(default=None, alias="flowId")


class _Catalog(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    canaries: list[_Definition] = Field(default_factory=list, max_length=200)


def shipped_definitions() -> Path | None:
    """``vibesoar_worker/canary/definitions.yaml`` of the installed worker, if any."""
    try:
        spec = importlib.util.find_spec("vibesoar_worker")
    except (ImportError, ValueError):
        return None
    if spec is None or not spec.submodule_search_locations:
        return None
    for location in spec.submodule_search_locations:
        candidate = Path(location) / "canary" / "definitions.yaml"
        if candidate.is_file():
            return candidate
    return None


@cache
def _flow_ids(path: Path) -> frozenset[str]:
    try:
        raw = path.read_bytes()
        if len(raw) > MAX_BYTES:
            return frozenset()
        catalog = _Catalog.model_validate(yaml.safe_load(raw))
    except (OSError, yaml.YAMLError, ValidationError):
        return frozenset()
    return frozenset(d.flow_id for d in catalog.canaries if d.flow_id is not None)


def canary_flow_ids(path: Path | None = None) -> frozenset[str]:
    """The flow ids with a canary definition; empty if the definitions cannot be read."""
    found = path if path is not None else shipped_definitions()
    return frozenset() if found is None else _flow_ids(found)


def has_canary(flow_id: str, path: Path | None = None) -> bool:
    return flow_id in canary_flow_ids(path)
