"""Personal-data breaches (AN-013, ADR 0028 PD1 to PD4, PD8): the assessment, the DPO's
sign-off, the authority drafts, the data-subject notices, the register and the closure
checks. See ``README.md``.

Importing the module installs its two seams: the guard of ``transitionTicket`` for
``data_breach`` tickets (``workflow.check_transition``) and the breach records the
compliance routes ask (``store.STORE``: approved drafts, the assessment's facts).
"""

from vibesoar_api.breaches.routes import router
from vibesoar_api.breaches.store import STORE
from vibesoar_api.breaches.workflow import check_transition
from vibesoar_api.compliance.privacy import install_breach_records
from vibesoar_api.tickets.mutations import register_transition_guard
from vibesoar_contracts.enums import TicketType

register_transition_guard(TicketType.DATA_BREACH, check_transition)
install_breach_records(STORE)

__all__ = ["router"]
