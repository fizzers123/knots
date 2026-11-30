"""Every GET route of the application, with its path filled for each target object.

The sweep reads the routes from the app's OpenAPI document, so a route added later is swept
too: a new path parameter without a value here fails the sweep instead of being skipped.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass

from fastapi import FastAPI

from .conftest import AUTOMATION, OTHERS_REPORT, OTHERS_REQUEST, SIGNAL_ID, SOC_INCIDENT

TICKETS = (OTHERS_REPORT, OTHERS_REQUEST, SOC_INCIDENT)
"""Every ``ticketId`` route is called with each of these."""

PATH_VALUES: dict[str, tuple[str, ...]] = {
    "ticketId": TICKETS,
    "entityId": ("user:pmuster", "group:gg-zh-client-advisory"),
    "signalId": (str(SIGNAL_ID),),
    "automationId": (AUTOMATION,),
    "flowId": ("defender-xdr",),
    "version": ("1",),
    "serviceId": ("AA-1301",),
    "runId": ("00000000-0000-0000-0000-000000000001",),
    "attachmentId": ("00000000-0000-0000-0000-000000000001",),
    "sessionId": ("00000000-0000-0000-0000-000000000001",),
    "queueId": (
        "involved",
        "requested_by_me",
        "watching",
        "my_work",
        "approvals",
        "soc-l1",
        "iam",
    ),
    "userId": ("pmuster",),
    "groupId": ("gg-zh-client-advisory",),
    "ruleId": ("fw-zh-01-88",),
    "frameworkId": ("finma-2023-01",),
    "domain": ("rbac",),
    "connectorId": ("defender-xdr", "defender-endpoint"),
    "actionId": ("endpoint.isolate",),
    "backendId": ("builtin", "databricks"),
    "capabilityId": ("detection", "ueba"),
    "sourceId": ("sentinel", "entra-id"),
    "notebookStem": ("bronze-defender-xdr", "silver-defender-xdr", "gold"),
    "suppressionId": ("SUP-1",),
    "matchId": ("1",),
}
QUERY_VALUES: dict[str, dict[str, str]] = {
    "/api/v1/search": {"q": "52"},
    "/api/v1/firewall/paths": {
        "sourceZoneId": "zone:vendor-maintenance",
        "destinationZoneId": "zone:vendor-maintenance",
        "port": "445",
    },
    "/api/v1/portal/firewall-objects": {"environment": "TEST"},
    "/api/v1/sources/stats": {"bucket": "hour"},
    "/api/v1/tickets": {"status": "all"},
    "/api/v1/connectors/{connectorId}/as-of": {"at": "2026-11-10T09:00:00Z"},
    "/api/v1/layers/bronze/stats": {"from": "2026-11-01T00:00:00Z", "to": "2026-11-10T00:00:00Z"},
    "/api/v1/notebooks/legacy": {"flowId": "defender-xdr"},
}
SKIPPED = {"/healthz", "/readyz"}

_PARAM = re.compile(r"\{(\w+)\}")


@dataclass(frozen=True)
class Call:
    path: str
    params: dict[str, str]

    @property
    def label(self) -> str:
        return self.path + ("?" + "&".join(f"{k}={v}" for k, v in self.params.items()))


def _fill(path: str) -> Iterator[str]:
    names = _PARAM.findall(path)
    if not names:
        yield path
        return
    first = names[0]
    assert first in PATH_VALUES, f"no sweep value for path parameter {first} in {path}"
    for value in PATH_VALUES[first]:
        yield from _fill(path.replace("{" + first + "}", value, 1))


def get_calls(app: FastAPI) -> list[Call]:
    calls: list[Call] = []
    paths = app.openapi()["paths"]
    assert isinstance(paths, dict)
    for path, operations in sorted(paths.items()):
        if path in SKIPPED or not isinstance(operations, dict) or "get" not in operations:
            continue
        params = QUERY_VALUES.get(path, {})
        calls.extend(Call(filled, params) for filled in _fill(path))
    return calls
