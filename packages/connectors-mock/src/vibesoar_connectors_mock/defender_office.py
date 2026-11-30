"""Microsoft Defender for Office 365: delivered messages, purge, sender blocks."""

import re
from datetime import datetime

from vibesoar_connector_sdk import InventoryItem, SecretsProvider
from vibesoar_connector_sdk.kinds import mail
from vibesoar_connector_sdk.kinds.mail import SENDER_RE as _SENDER_RE
from vibesoar_connector_sdk.kinds.mail import (
    BlockSenderParams,
    MessageQuery,
    PurgeParams,
    RecipientQuery,
    SenderQuery,
)
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.base import (
    ActionOutcome,
    Clock,
    MockConnector,
    Payload,
    inventory_item,
    iso,
    utcnow,
)
from vibesoar_contracts.enums import Capability


class DefenderOfficeMock(MockConnector):
    connector_id = "defender-office"
    product = "Microsoft Defender for Office 365"
    capabilities = (Capability.DETECTION,)
    locations: dict[str, str]
    """Message entity id -> Inbox, DeletedItems, PurgedItems."""

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        super().__init__(secrets=secrets, now=now)
        self.messages: dict[str, Payload] = {}
        self.locations = {}
        self.blocked_senders: dict[str, Payload] = {}

        self._add_action(
            self._kind_spec(mail.PURGE),
            PurgeParams,
            self._purge,
        )
        self._add_action(
            self._kind_spec(mail.BLOCK_SENDER),
            BlockSenderParams,
            self._block_sender,
        )
        self._add_query("message", MessageQuery, self._q_message)
        self._add_query("messages_by_sender", SenderQuery, self._q_by_sender)
        self._add_query("messages_by_recipient", RecipientQuery, self._q_by_recipient)

    def _render(self, message_id: str) -> Payload:
        message = dict(self.messages[message_id])
        message["latestDeliveryLocation"] = self.locations[message_id]
        return message

    def _inventory(self) -> list[InventoryItem]:
        return [
            inventory_item(mid, str(self.messages[mid]["subject"]), self._render(mid))
            for mid in self.messages
        ]

    def _state(self) -> Payload:
        return {"locations": dict(self.locations), "blockedSenders": dict(self.blocked_senders)}

    def _purge(self, params: PurgeParams, dry_run: bool) -> ActionOutcome:
        for message_id in params.message_ids:
            if message_id not in self.messages:
                raise self._not_found(f"message {message_id}")
        target = "DeletedItems" if params.purge_type == "softDelete" else "PurgedItems"
        todo = [m for m in params.message_ids if self.locations[m] != target]
        if dry_run:
            return ActionOutcome(
                f"would move {len(todo)} message(s) to {target}", {"wouldPurge": list(todo)}
            )
        at = self._now()
        for message_id in todo:
            self.locations[message_id] = target
        action: Payload = {
            "actionId": f"mdo-purge-{len(self.blocked_senders) + len(self._events) + 1:04d}",
            "actionType": params.purge_type,
            "status": "Completed",
            "messageCount": len(todo),
            "networkMessageIds": [str(self.messages[m]["networkMessageId"]) for m in todo],
            "completedDateTime": iso(at),
        }
        if todo:
            self.emit(self._next_event_id("mdo-act"), "remediation", at, list(todo), action)
        return ActionOutcome(f"{len(todo)} message(s) moved to {target}", action)

    def _block_sender(self, params: BlockSenderParams, dry_run: bool) -> ActionOutcome:
        if dry_run:
            return ActionOutcome(f"would add {params.sender} to the tenant block list")
        entry: Payload = {
            "value": params.sender,
            "listType": "Sender",
            "action": "Block",
            "notes": params.note,
            "createdDateTime": iso(self._now()),
        }
        self.blocked_senders[params.sender] = entry
        return ActionOutcome(f"{params.sender} blocked", entry)

    def _q_message(self, params: MessageQuery) -> list[Payload]:
        if params.message_id not in self.messages:
            raise self._not_found(f"message {params.message_id}")
        return [self._render(params.message_id)]

    def _q_by_sender(self, params: SenderQuery) -> list[Payload]:
        return [
            self._render(mid)
            for mid, message in self.messages.items()
            if str(message["senderFromAddress"]).endswith(params.sender)
        ]

    def _q_by_recipient(self, params: RecipientQuery) -> list[Payload]:
        return [
            self._render(mid)
            for mid, message in self.messages.items()
            if message["recipientEmailAddress"] == params.recipient
        ]

    def deliver(
        self, event_id: str, message_id: str, at: datetime, recipient: str, network_id: str
    ) -> None:
        """Deliver the demo phishing mail to ``recipient``."""
        if not re.match(_SENDER_RE, recipient):
            msg = f"invalid recipient {recipient!r}"
            raise ValueError(msg)
        message: Payload = {
            "networkMessageId": network_id,
            "internetMessageId": demo.MAIL_INTERNET_ID,
            "senderFromAddress": demo.PHISH_SENDER,
            "senderIPv4": "203.0.113.25",
            "recipientEmailAddress": recipient,
            "subject": demo.MAIL_SUBJECT,
            "receivedDateTime": iso(at),
            "deliveryAction": "Delivered",
            "originalDeliveryLocation": "Inbox",
            "directionality": "Inbound",
            "authentication": {"spf": "pass", "dkim": "none", "dmarc": "fail"},
            "attachments": [
                {
                    "fileName": demo.ZIP_NAME,
                    "fileType": "zip",
                    "sha256": demo.ZIP_SHA256,
                    "fileSize": 418_221,
                }
            ],
            "urls": [],
            "threatTypes": [],
            "detectionMethods": [],
        }
        self.messages[message_id] = message
        self.locations[message_id] = "Inbox"
        user = f"user:{recipient.split('@')[0]}"
        self.emit(
            event_id,
            "mail.delivered",
            at,
            [message_id, user, f"domain:{demo.PHISH_DOMAIN}", demo.FILE_ZIP],
            self._render(message_id),
        )

    def add_message(
        self,
        event_id: str,
        message_id: str,
        at: datetime,
        message: Payload,
        *,
        location: str = "Inbox",
        entity_ids: list[str] | None = None,
    ) -> bool:
        """Record any delivered (or blocked) mail in the product's shape (a story's mail).
        ``message`` needs ``senderFromAddress``, ``recipientEmailAddress`` and
        ``subject``. ``False`` if the message is already known."""
        for key in ("senderFromAddress", "recipientEmailAddress", "subject"):
            if not isinstance(message.get(key), str):
                msg = f"message field {key} is required"
                raise ValueError(msg)
        recipient = str(message["recipientEmailAddress"])
        if not re.match(_SENDER_RE, recipient):
            msg = f"invalid recipient {recipient!r}"
            raise ValueError(msg)
        if message_id in self.messages:
            return False
        self.messages[message_id] = {"receivedDateTime": iso(at), **message}
        self.locations[message_id] = location
        user = f"user:{recipient.split('@')[0]}"
        self.emit(
            event_id,
            "mail.delivered",
            at,
            [message_id, user, *(entity_ids or [])],
            self._render(message_id),
        )
        return True
