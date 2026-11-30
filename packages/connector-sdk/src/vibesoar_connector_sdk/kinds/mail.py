"""Mail security kinds (today Microsoft Defender for Office 365): purge, block a sender;
one message, messages by sender and by recipient. Params models moved verbatim from
``vibesoar_connectors_mock.defender_office``.
"""

from typing import Literal

from pydantic import Field

from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.kinds.base import ActionKind, QueryKind, QueryParams, ResultItem
from vibesoar_contracts.enums import Capability, RiskClass
from vibesoar_contracts.ids import EntityId

SENDER_RE = r"^([a-z0-9._%+-]+@)?([a-z0-9-]+\.)+[a-z]{2,63}$"


class PurgeParams(ActionParams):
    message_ids: list[EntityId] = Field(min_length=1, max_length=500)
    purge_type: Literal["softDelete", "hardDelete"] = "softDelete"

    def targets(self) -> list[str]:
        return list(self.message_ids)


class BlockSenderParams(ActionParams):
    sender: str = Field(min_length=3, max_length=254, pattern=SENDER_RE)
    note: str = Field(min_length=1, max_length=500)

    def targets(self) -> list[str]:
        domain = self.sender.rsplit("@", 1)[-1]
        return [f"domain:{domain}"]


class MessageQuery(QueryParams):
    message_id: EntityId


class SenderQuery(QueryParams):
    sender: str = Field(min_length=3, max_length=254, pattern=SENDER_RE)


class RecipientQuery(QueryParams):
    recipient: str = Field(min_length=3, max_length=254, pattern=SENDER_RE)


class Attachment(ResultItem):
    sha256: str | None = None


class Message(ResultItem):
    """``message`` and ``messages_by_sender``: enrichment (mail section)."""

    network_message_id: str
    sender_from_address: str | None = None
    recipient_email_address: str | None = None
    subject: str | None = None
    received_date_time: str | None = None
    delivery_action: str | None = None
    latest_delivery_location: str | None = None
    attachments: list[Attachment] = Field(default_factory=list)


PURGE = ActionKind(
    id="mail.purge",
    capability=Capability.DETECTION,
    title="Purge mail from mailboxes",
    params_model=PurgeParams,
    risk_floor=RiskClass.HIGH,
    blast_radius_ceiling=50,
)
BLOCK_SENDER = ActionKind(
    id="mail.block_sender",
    capability=Capability.DETECTION,
    title="Block sender",
    params_model=BlockSenderParams,
    risk_floor=RiskClass.MEDIUM,
)

MESSAGE = QueryKind(
    namespace="mail", name="message", params_model=MessageQuery, result_model=Message
)
MESSAGES_BY_SENDER = QueryKind(
    namespace="mail", name="messages_by_sender", params_model=SenderQuery, result_model=Message
)
MESSAGES_BY_RECIPIENT = QueryKind(
    namespace="mail", name="messages_by_recipient", params_model=RecipientQuery
)

ACTIONS = (PURGE, BLOCK_SENDER)
QUERIES = (MESSAGE, MESSAGES_BY_SENDER, MESSAGES_BY_RECIPIENT)
