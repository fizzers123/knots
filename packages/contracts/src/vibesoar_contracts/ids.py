"""Identifier formats shared by every model and route."""

import re
from typing import Annotated

from pydantic import StringConstraints

from vibesoar_contracts.enums import Capability, TicketType

TICKET_PREFIX: dict[TicketType, str] = {
    TicketType.INCIDENT: "SEC-INC",
    TicketType.THREAT_HUNT: "SEC-HUN",
    TicketType.PROBLEM: "SEC-PRB",
    TicketType.VULNERABILITY: "SEC-VUL",
    TicketType.SECURITY_REPORT: "SEC-RPT",
    TicketType.THREAT_ADVISORY: "SEC-ADV",
    TicketType.FINDING: "SEC-FND",
    TicketType.SECURITY_EXCEPTION: "SEC-EXC",
    TicketType.DATA_BREACH: "SEC-PDB",
    TicketType.INSIDER_CASE: "SEC-ITP",
    TicketType.FIREWALL_CHANGE: "FW-CHG",
    TicketType.FIREWALL_REQUEST: "FW-REQ",
    TicketType.RULE_RECERTIFICATION: "FW-RCT",
    TicketType.ACCESS_REQUEST: "ACC-REQ",
    TicketType.JOINER: "ACC-JNR",
    TicketType.MOVER: "ACC-MVR",
    TicketType.LEAVER: "ACC-LVR",
    TicketType.ACCESS_REVIEW: "ACC-REV",
    TicketType.SERVICE_REQUEST: "SVC-REQ",
}
TICKET_TYPE_BY_PREFIX: dict[str, TicketType] = {v: k for k, v in TICKET_PREFIX.items()}

TICKET_ID_PATTERN = r"^(SEC|FW|ACC|SVC)-[A-Z]{3}-[0-9]{4,9}$"
SLUG_PATTERN = r"^[a-z][a-z0-9_-]{1,63}$"

TicketId = Annotated[str, StringConstraints(pattern=TICKET_ID_PATTERN)]
"""``<DOMAIN>-<TYPE>-<number>``, for example ``SEC-INC-48213``."""

UserId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.-]{1,63}$")]
"""Directory login, for example ``rkeller``."""

GroupId = Annotated[str, StringConstraints(pattern=SLUG_PATTERN)]
ConnectorId = Annotated[str, StringConstraints(pattern=SLUG_PATTERN)]
Slug = Annotated[str, StringConstraints(pattern=SLUG_PATTERN)]

EntityId = Annotated[str, StringConstraints(pattern=r"^[a-z_]+:[^\s/]{1,250}$")]
"""``<kind>:<key>``, for example ``device:laptop-zh-0412``. No ``/``, so it fits in a URL path."""

FieldName = Annotated[str, StringConstraints(pattern=r"^[a-z][A-Za-z0-9]{1,63}$")]
"""A field name as it appears in JSON (camelCase)."""

ActionId = Annotated[str, StringConstraints(pattern=r"^[a-z_]+\.[a-z_]+$")]
"""``<area>.<verb>``, for example ``endpoint.isolate``."""

Uuid = Annotated[
    str,
    StringConstraints(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
]

ServiceId = Annotated[str, StringConstraints(pattern=r"^AA-[0-9]{4}$")]
"""A service (application) in the inventory, for example ``AA-1042`` (KNOTS D5)."""

SUPPRESSION_ID_PATTERN = r"^SUP-[1-9][0-9]{0,8}$"
SuppressionId = Annotated[str, StringConstraints(pattern=SUPPRESSION_ID_PATTERN)]
"""``SUP-<n>``, a SOC suppression (FT-030, ADR 0025), from ``suppression_number_seq``. Not a
ticket. Here so that signals can name the suppression that matched them."""

ServiceInstanceId = Annotated[str, StringConstraints(pattern=r"^AT-[0-9]{4}$")]
"""One environment of a service, for example ``AT-1043`` (KNOTS D5)."""

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
"""A SHA-256 digest as 64 lowercase hex digits."""

PORTAL_SOURCE = "portal"
"""``Ticket.source`` of work items raised in the staff portal."""

ProviderId = Annotated[str, StringConstraints(pattern=r"^(builtin|[a-z][a-z0-9_-]{1,63})$")]
"""``builtin`` or a connector id."""

_CAPABILITIES = "|".join(c.value for c in Capability)
NOTEBOOK_STEM_PATTERN = r"[a-z][a-z0-9]*(-[a-z0-9]+)*"

NotebookStem = Annotated[
    str, StringConstraints(max_length=100, pattern=rf"^{NOTEBOOK_STEM_PATTERN}$")
]
"""A notebook's file name without ``.ipynb``, for example ``bronze-defender-endpoint``."""

NotebookId = Annotated[
    str,
    StringConstraints(max_length=130, pattern=rf"^({_CAPABILITIES})/{NOTEBOOK_STEM_PATTERN}$"),
]
"""``<capability>/<stem>`` (ADR 0021, ND13), for example ``detection/gold``."""

_TICKET_ID_RE = re.compile(TICKET_ID_PATTERN)


def ticket_type_for_id(ticket_id: str) -> TicketType:
    """Return the ticket type encoded in the prefix of ``ticket_id``."""
    if not _TICKET_ID_RE.match(ticket_id):
        msg = f"not a ticket id: {ticket_id!r}"
        raise ValueError(msg)
    prefix = ticket_id.rsplit("-", 1)[0]
    try:
        return TICKET_TYPE_BY_PREFIX[prefix]
    except KeyError:
        msg = f"unknown ticket prefix: {prefix!r}"
        raise ValueError(msg) from None


def entity_kind_of(entity_id: str) -> str:
    return entity_id.split(":", 1)[0]
