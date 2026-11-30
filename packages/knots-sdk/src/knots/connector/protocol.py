"""The wire format and the catalogs of an action script's sandbox (ADR 0018 CG15, K12).

One JSON object per line over the Unix stream socket the sandbox launcher connects before
any script code runs (``knots.sandbox``). The sandbox asks, the worker answers, strictly
in turn:

- ``{"op": "sandbox", ...}``: the launcher's status (``ready`` or ``failed``), first;
- ``{"op": "hello", "token": ...}``: the run token; the worker answers with the run's
  ``params``, ``dryRun`` and ``timeoutSeconds``;
- ``{"op": "request", "name": ..., "params": {...}}``: one named request of the script's
  ``uses``; the answer is the redacted first page (``items``, ``body``, ``next``) or a
  code (``error``);
- ``{"op": "wait", "seconds": ...}``: the worker waits, bounded by the action's timeout;
- ``{"op": "result", "targets": [...], "message": ..., "data": {...}}``: once;
- ``{"op": "error", "type": ..., "line": ..., "code": ...}``: the error summary;
- ``{"op": "report", "report": {...}}``: a script test's report (test mode only).

Nothing else exists: no connector, no work item, no approval, no log. A guardrail
refusal (a request outside ``uses``, a write in a dry run, the write budget) is not
answered: the worker stops the run with the code and ends the process.

Standard library only: this module is imported inside the sandbox.
"""

from enum import StrEnum
from typing import Final

type Json = bool | int | float | str | list[Json] | dict[str, Json] | None
type JsonObject = dict[str, Json]


class ActionMode(StrEnum):
    """The sandbox mode of an action script (``python -I -m knots.sandbox action``): the
    run mode's confinement (Landlock ABI 6 or later), no ``bind`` or ``listen`` either.
    With ``test`` in the configuration it runs the script's test with line coverage."""

    ACTION = "action"


class ActionOp(StrEnum):
    HELLO = "hello"
    REQUEST = "request"
    WAIT = "wait"
    RESULT = "result"
    ERROR = "error"
    REPORT = "report"


MAX_ANSWER_BYTES: Final = 8 * 1024 * 1024
"""Longest answer the sandbox reads (a redacted first page); anything longer ends the run."""
MAX_MESSAGE_BYTES: Final = 256 * 1024
"""Longest message the worker accepts from the sandbox; anything longer ends the run."""
MAX_RESULT_MESSAGE: Final = 200
MAX_RESULT_DATA_KEYS: Final = 32
MAX_RESULT_STRING: Final = 200
MAX_WAIT_SECONDS: Final = 300.0

SDK_MODULE: Final = "knots.connector"
SDK_NAMES: Final = frozenset({"ActionContext", "Refused", "Response", "Unavailable"})
"""What a script may import from the SDK, and nothing else (``from knots.connector import
ActionContext, Refused``)."""

ALLOWED_MODULES: Final = frozenset(
    {
        "__future__",
        "base64",
        "bisect",
        "collections",
        "collections.abc",
        "copy",
        "dataclasses",
        "datetime",
        "decimal",
        "enum",
        "fractions",
        "functools",
        "hashlib",
        "heapq",
        "ipaddress",
        "itertools",
        "json",
        "math",
        "operator",
        "re",
        "statistics",
        "string",
        "textwrap",
        "typing",
        "urllib.parse",
    }
)
"""Pure standard library modules a script may import (K12). No file, process, network,
time, thread, interpreter or foreign-function module: ``os``, ``sys``, ``io``,
``socket``, ``subprocess``, ``time``, ``ctypes``, ``importlib`` and the rest are refused
(``import_refused``), and so is any other package."""

SCRIPT_REFUSED_CODES: Final = frozenset(
    {
        "device_not_unique",
        "not_found",
        "not_unique",
        "already_in_state",
        "precondition_failed",
        "target_not_supported",
        "unexpected_response",
    }
)
"""A script's own reasons for ``Refused(code)``."""
BROKER_REFUSED_CODES: Final = frozenset(
    {
        "product_refused",
        "invalid_response",
        "envelope_invalid",
        "next_link_refused",
        "record_invalid",
        "too_many_pages",
    }
)
"""What the broker answers a request with when the product refused or answered wrongly."""
REFUSED_CODES: Final = SCRIPT_REFUSED_CODES | BROKER_REFUSED_CODES
"""``Refused(code)``: a permanent error, the run fails and is not retried."""
SCRIPT_UNAVAILABLE_CODES: Final = frozenset({"product_busy", "not_ready", "action_pending"})
"""A script's own reasons for ``Unavailable(code)``."""
BROKER_UNAVAILABLE: Final = frozenset({"unavailable", "timeout", "rate_limited", "circuit_open"})
"""The answer codes a request turns into ``Unavailable`` (any other code: ``Refused``): the
product did not answer in time."""
UNAVAILABLE_CODES: Final = SCRIPT_UNAVAILABLE_CODES | BROKER_UNAVAILABLE
"""``Unavailable(code)``: the run is retried."""

SCRIPT_ERROR: Final = "script_error"
"""Any other exception of the script: its type and line, never its message."""
IMPORT_REFUSED: Final = "import_refused"
RESULT_MISSING: Final = "result_missing"
SUMMARY_CODES: Final = (
    REFUSED_CODES | UNAVAILABLE_CODES | {SCRIPT_ERROR, IMPORT_REFUSED, RESULT_MISSING}
)
"""Every code an error summary can carry."""

SDK_EXCEPTIONS: Final = frozenset({"Refused", "Unavailable", "ImportRefused"})
