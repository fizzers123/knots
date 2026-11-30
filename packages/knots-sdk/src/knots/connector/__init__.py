"""The action script SDK (ADR 0018 section 4, CG15, K12): the only thing a connector's
action script can call.

```python
from knots.connector import ActionContext, Refused


def run(ctx: ActionContext) -> None:
    done = []
    for device in ctx.params["deviceIds"]:
        found = ctx.request("machines_by_name", name=ctx.entity_key(device))
        if len(found.items) != 1:
            raise Refused("device_not_unique")
        if not ctx.dry_run:
            ctx.request("machine_isolate", machineId=found.items[0]["id"], ...)
        done.append(device)
    ctx.result(targets=done, message="would isolate" if ctx.dry_run else "isolated")
```

- ``ctx.params`` (the kind's validated params, camelCase JSON) and ``ctx.dry_run``;
- ``ctx.request(name, **params)``: one named request of the action's ``uses``, with its
  declared params only (strings). It returns a :class:`Response` (``items``, ``body``,
  ``next``: the redacted first page). A product failure raises :class:`Unavailable`
  (retried) or :class:`Refused` (permanent) with the broker's code. A guardrail refusal
  (a request outside ``uses``, an undeclared param, a write in a dry run or a ``testing``
  run, the write budget) is not an exception: the worker stops the run with the code;
- ``ctx.entity_key(entity_id)``: ``device:laptop-zh-0412`` -> ``laptop-zh-0412``;
- ``ctx.wait(seconds)``: the worker waits, bounded by the action's timeout;
- ``ctx.result(targets, message, data)``: once, at the end. Targets among the run's
  targets; ``message`` and ``data`` carry codes and counts, never a value the script read
  or sent (``knots.connector.rules``);
- ``Refused(code)`` and ``Unavailable(code)`` with a code from the catalog
  (``knots.connector.protocol``).

Nothing else: a script cannot log, cannot see the base URL, the tenant, a header or a
token, cannot call another connector, create a work item or approve. Its imports are
limited to this module's names and pure standard library modules.

Standard library only: this package is imported inside the sandbox.
"""

import copy
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import ClassVar, Final, Protocol

from knots.connector.protocol import (
    BROKER_UNAVAILABLE,
    MAX_WAIT_SECONDS,
    REFUSED_CODES,
    UNAVAILABLE_CODES,
    Json,
    JsonObject,
)
from knots.connector.rules import entity_key as _entity_key

__all__ = ["ActionContext", "Refused", "Response", "Unavailable"]


class ActionError(Exception):
    """A script's reason to end the run, as a code from the catalog. Never a value."""

    codes: ClassVar[frozenset[str]] = frozenset()

    def __init__(self, code: str) -> None:
        if code not in self.codes:
            msg = "not a reason code of the catalog"
            raise ValueError(msg)
        super().__init__(code)
        self.code: Final = code


class Refused(ActionError):  # noqa: N818 - the name of the ADR's SDK
    """The action cannot be done: a permanent error, not retried."""

    codes = REFUSED_CODES


class Unavailable(ActionError):  # noqa: N818 - the name of the ADR's SDK
    """The product cannot do it now: the run is retried."""

    codes = UNAVAILABLE_CODES


@dataclass(frozen=True)
class Response:
    """The redacted first page of a request: its records (``items``, from the declared
    envelope; empty without one), the whole ``body`` and the ``next`` link, if any."""

    items: list[JsonObject] = field(default_factory=list)
    body: Json = None
    next: str | None = None

    def __repr__(self) -> str:
        return f"Response(items={len(self.items)})"


class Backend(Protocol):
    """Where a context's calls go: the worker's channel, or the replay broker of a test."""

    def request(self, name: str, params: dict[str, str]) -> JsonObject: ...
    def wait(self, seconds: float) -> None: ...
    def result(self, targets: list[str], message: str | None, data: JsonObject) -> None: ...


def _records(value: Json) -> list[JsonObject]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


class ActionContext:
    """One run of one action. See the module docstring for its calls."""

    __slots__ = ("_backend", "_done", "_dry_run", "_params")

    def __init__(self, backend: Backend, params: Mapping[str, Json], *, dry_run: bool) -> None:
        self._backend = backend
        self._params: JsonObject = copy.deepcopy(dict(params))
        self._dry_run = bool(dry_run)
        self._done = False

    def __repr__(self) -> str:
        return f"ActionContext(dry_run={self._dry_run})"

    @property
    def params(self) -> JsonObject:
        """The kind's validated params, as camelCase JSON (``deviceIds``)."""
        return self._params

    @property
    def dry_run(self) -> bool:
        return self._dry_run

    @property
    def has_result(self) -> bool:
        return self._done

    def _open(self) -> None:
        if self._done:
            msg = "the result is final"
            raise RuntimeError(msg)

    def request(self, name: str, /, **params: str) -> Response:
        """One named request of the action's ``uses`` with its declared params."""
        self._open()
        if not isinstance(name, str) or not all(isinstance(v, str) for v in params.values()):
            msg = "a request name and its params are strings"
            raise TypeError(msg)
        answer = self._backend.request(name, dict(params))
        error = answer.get("error")
        if error is not None:
            code = str(error)
            if code in BROKER_UNAVAILABLE:
                raise Unavailable(code)
            raise Refused(code if code in REFUSED_CODES else "invalid_response")
        link = answer.get("next")
        return Response(
            items=_records(answer.get("items")),
            body=answer.get("body"),
            next=link if isinstance(link, str) else None,
        )

    def entity_key(self, entity_id: str) -> str:
        """``device:laptop-zh-0412`` -> ``laptop-zh-0412`` (``ValueError`` otherwise)."""
        return _entity_key(entity_id)

    def wait(self, seconds: float) -> None:
        """The worker waits; bounded by the action's timeout (the run stops otherwise)."""
        self._open()
        if isinstance(seconds, bool) or not isinstance(seconds, int | float):
            msg = "seconds is a number"
            raise TypeError(msg)
        if not 0 < seconds <= MAX_WAIT_SECONDS:
            msg = "seconds is above 0 and at most the maximum wait"
            raise ValueError(msg)
        self._backend.wait(float(seconds))

    def result(
        self,
        targets: Sequence[str] = (),
        message: str | None = None,
        data: Mapping[str, Json] | None = None,
    ) -> None:
        """The run's result, once: the targets acted on (or, in a dry run, that would be),
        a short message and ``data`` of codes and counts."""
        self._open()
        if isinstance(targets, str):
            msg = "targets is a list of entity ids"
            raise TypeError(msg)
        self._done = True
        self._backend.result(list(targets), message, dict(data or {}))
