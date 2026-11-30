"""Built-in orchestration: YAML playbooks run through the action engine (VS-022).

Importing this package registers the ``vibesoar.playbooks.advance`` task and the built-in
orchestration connector (approval gates, child tasks). See ``README.md``.
"""

from vibesoar_worker.playbooks import runtime
from vibesoar_worker.playbooks.builtin import (
    APPROVAL_GATE,
    CHILD_TASK,
    CONNECTOR_ID,
    DUAL_APPROVAL_GATE,
    DbChildTaskWriter,
    OrchestrationConnector,
)
from vibesoar_worker.playbooks.configuration import (
    ConfigRefusal,
    ResponseInForce,
    ResponseSource,
    response_in_force,
)
from vibesoar_worker.playbooks.context import PlaybookInputError, TemplateError
from vibesoar_worker.playbooks.engine import (
    PlaybookConfigError,
    PlaybookEngine,
    PlaybookError,
    PlaybookNotApplicableError,
    PlaybookNotReadyError,
    PlaybookVersionError,
    UnknownPlaybookError,
    UnknownTicketError,
    step_key,
)
from vibesoar_worker.playbooks.loader import PlaybookLibrary, PlaybookLoadError, load_playbook
from vibesoar_worker.playbooks.overlay import ExternalSoarStub
from vibesoar_worker.playbooks.tasks import TASK_NAME, advance_playbook, defer_advance

runtime.install()

__all__ = [
    "APPROVAL_GATE",
    "CHILD_TASK",
    "CONNECTOR_ID",
    "DUAL_APPROVAL_GATE",
    "TASK_NAME",
    "ConfigRefusal",
    "DbChildTaskWriter",
    "ExternalSoarStub",
    "OrchestrationConnector",
    "PlaybookConfigError",
    "PlaybookEngine",
    "PlaybookError",
    "PlaybookInputError",
    "PlaybookLibrary",
    "PlaybookLoadError",
    "PlaybookNotApplicableError",
    "PlaybookNotReadyError",
    "PlaybookVersionError",
    "ResponseInForce",
    "ResponseSource",
    "TemplateError",
    "UnknownPlaybookError",
    "UnknownTicketError",
    "advance_playbook",
    "defer_advance",
    "load_playbook",
    "response_in_force",
    "step_key",
]
