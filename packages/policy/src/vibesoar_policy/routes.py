"""Which policy actions each KNOTS route checks (KN-011 to KN-016).

Each entry lists the checks in order; every one must allow. ``ticket`` checks run on the
route's ticket unless noted. Reads that are not allowed answer 404, not 403. The detail
reads of findings, exceptions and advisories (and every signal, entity or enrichment on a
ticket) need ``ticket_view(...) is TicketView.FULL``: the requester view never shows them.
"""

from typing import Final

from vibesoar_policy.model import Action

A = Action

WATCH_ROUTES: Final[dict[str, tuple[Action, ...]]] = {
    "watchTicket": (A.TICKET_WATCH,),
    "unwatchTicket": (),
}
"""Lists and watchers (KN-011). Lists check ``ticket.read`` per row. Removing one's own
watch needs no rule; it never reveals the ticket (404 if unread)."""

PORTAL_ROUTES: Final[dict[str, tuple[Action, ...]]] = {
    "createSecurityReport": (A.PORTAL_CREATE,),
    "createAccessRequest": (A.PORTAL_CREATE,),
    "createFirewallRequest": (A.PORTAL_CREATE,),
    "listMyRequests": (A.TICKET_READ,),
    "getMyRequest": (A.TICKET_READ,),
    "listEntitlements": (A.PORTAL_CREATE,),
    "listFirewallObjects": (A.PORTAL_CREATE,),
}
"""The staff portal (KN-015): routing sets team, priority, classification and assignee."""

INVENTORY_ROUTES: Final[dict[str, tuple[Action, ...]]] = {
    "listServices": (A.INVENTORY_READ,),
    "getService": (A.INVENTORY_READ,),
    "getHostContext": (A.INVENTORY_READ,),
}
"""The inventory (KN-012): the synced CMDB copy, business roles only."""

REPORT_ROUTES: Final[dict[str, tuple[Action, ...]]] = {
    "convertSecurityReport": (A.TICKET_TRANSITION, A.TICKET_CREATE),
    "closeSecurityReport": (A.TICKET_TRANSITION,),
    "getFindingDetails": (A.TICKET_READ,),
    "createFindingDetails": (A.TICKET_UPDATE,),
    "updateFindingDetails": (A.TICKET_UPDATE,),
    "getExceptionDetails": (A.TICKET_READ,),
    "updateExceptionDetails": (A.TICKET_UPDATE,),
    "getAdvisoryApplicability": (A.TICKET_READ,),
    "checkAdvisoryApplicability": (A.TICKET_UPDATE,),
    "createAdvisoryChildren": (A.TICKET_UPDATE, A.TICKET_CREATE),
}
"""Security reports, findings, exceptions and advisories (KN-016). Converting a report
transitions it and checks ``ticket.create`` for a new incident (``ticket.update`` on the
incident it joins instead); advisory children check ``ticket.update`` on the advisory and
``ticket.create`` for each child's type."""

SIGNAL_ROUTES: Final[dict[str, tuple[Action, ...]]] = {
    "listSignals": (A.SIGNAL_READ,),
    "getSignal": (A.SIGNAL_READ,),
    "getSourceStats": (A.SOURCE_STATS_READ,),
}
"""Signals and sources (KN-013)."""

FLOW_ROUTES: Final[dict[str, tuple[Action, ...]]] = {
    "listFlows": (A.FLOW_READ,),
    "getFlow": (A.FLOW_READ,),
    "getFlowTestReport": (A.FLOW_READ,),
    "getFlowVersionContent": (A.FLOW_READ,),
    "listFlowRuns": (A.FLOW_READ,),
    "syncFlowVersions": (A.FLOW_SYNC,),
    "deployFlowVersionToTest": (A.FLOW_DEPLOY,),
    "promoteFlowVersionToProd": (A.FLOW_PROMOTE,),
    "enableFlow": (A.FLOW_TOGGLE,),
    "disableFlow": (A.FLOW_TOGGLE,),
}
"""Flows (KN-014)."""

AUTOMATION_ROUTES: Final[dict[str, tuple[Action, ...]]] = {
    "listAutomationRules": (A.AUTOMATION_READ,),
    "getAutomationRule": (A.AUTOMATION_READ,),
    "listAutomationRuns": (A.AUTOMATION_READ,),
    "enableAutomationRule": (A.AUTOMATION_ENABLE,),
    "disableAutomationRule": (A.AUTOMATION_DISABLE,),
}
"""Automations (KN-014)."""

SHIFT_HANDOVER_ROUTES: Final[dict[str, tuple[Action, ...]]] = {
    "listShiftHandovers": (A.SHIFT_HANDOVER_READ,),
    "createShiftHandover": (A.SHIFT_HANDOVER_CREATE,),
    "acknowledgeShiftHandover": (A.SHIFT_HANDOVER_ACKNOWLEDGE,),
}
"""Shift handovers (KN-016)."""

CONTENT_TEST_ROUTES: Final[dict[str, tuple[Action, ...]]] = {
    "listFlowScenarios": (A.FLOW_READ,),
    "listFlowScenarioRuns": (A.FLOW_READ,),
    "listFlowShadowRuns": (A.FLOW_READ,),
    "getFlowPromotionGate": (A.FLOW_READ,),
    "startFlowScenarioRuns": (A.FLOW_TEST_RUN,),
    "startFlowShadowRun": (A.FLOW_TEST_RUN,),
    "rollbackFlow": (A.FLOW_ROLLBACK,),
    "listAutomationScenarios": (A.AUTOMATION_READ,),
    "listAutomationScenarioRuns": (A.AUTOMATION_READ,),
    "startAutomationScenarioRuns": (A.AUTOMATION_TEST_RUN,),
    "listCanaryRuns": (A.CANARY_READ,),
    "getCanaryOverview": (A.CANARY_READ,),
}
"""Content tests, canaries and rollback (LIVE, LV-012 and LV-013). A promotion then runs
``promotion_allowed`` (``content_tests.py``) instead of the bare promote rule."""

TAG_ROUTES: Final[dict[str, tuple[Action, ...]]] = {
    "listTags": (A.TAG_READ,),
    "createTag": (A.TAG_MANAGE,),
    "updateTag": (A.TAG_MANAGE,),
    "addTicketTag": (A.TICKET_UPDATE,),
    "removeTicketTag": (A.TICKET_UPDATE,),
}
"""Tags (LIVE, LV-014). Adding and removing go through ``ticket_tag_change`` (system tags
never, inactive tags not added), which checks ``ticket.update``."""

ROUTE_ACTIONS: Final[dict[str, tuple[Action, ...]]] = {
    **WATCH_ROUTES,
    **PORTAL_ROUTES,
    **INVENTORY_ROUTES,
    **REPORT_ROUTES,
    **SIGNAL_ROUTES,
    **FLOW_ROUTES,
    **AUTOMATION_ROUTES,
    **SHIFT_HANDOVER_ROUTES,
    **CONTENT_TEST_ROUTES,
    **TAG_ROUTES,
}
