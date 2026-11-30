"""The "Report phishing" mailbox: mails employees forwarded as suspicious.

Each report is its own signal: the external id is a hash of the Message-ID, the reporter
and the time reported, so two people reporting the same mail are two signals (counted,
not duplicates); the Message-ID itself is the ``mail:`` entity both are linked to.

The original subject is attacker-controlled text: it becomes plain text in the title,
with control and bidirectional characters removed (``plain_text``).
"""

from typing import ClassVar, Literal

from pydantic import AwareDatetime, Field, JsonValue

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_worker.signals.normalisers.base import (
    ExternalId,
    Payload,
    ProductNormaliser,
    domain_ref,
    file_ref,
    message_ref,
    refs,
    report_id,
    title,
    user_ref,
)

SEVERITIES = {"phish": "medium", "unknown": "low", "spam": "low", "clean": "informational"}


class Attachment(Payload):
    name: str = Field(default="", max_length=260)
    sha256: str | None = Field(default=None, max_length=64)


class Original(Payload):
    sender: str = Field(alias="from", min_length=3, max_length=320)
    subject: str = Field(default="", max_length=1000)
    attachments: list[Attachment] = Field(default_factory=list, max_length=50)


class ReportedMail(Payload):
    message_id: ExternalId = Field(alias="messageId")
    reported_by: str = Field(alias="reportedBy", min_length=3, max_length=320)
    reported_at: AwareDatetime = Field(alias="reportedAt")
    original: Original
    verdict_hint: Literal["phish", "spam", "clean", "unknown"] = Field(
        default="unknown", alias="verdictHint"
    )


class ReportPhishingNormaliser(ProductNormaliser[ReportedMail]):
    source_id: ClassVar[str] = "report-phishing"
    payload_model = ReportedMail
    kinds: ClassVar[frozenset[str]] = frozenset({"reported_mail"})

    def record(self, payload: ReportedMail, event: ConnectorEvent) -> dict[str, JsonValue]:
        """The sender controls SPF, DKIM and DMARC of their own domain: a ``clean`` verdict
        is a hint for the analyst, never a reason to close the report."""
        files = [file_ref(a.sha256) for a in payload.original.attachments]
        subject = payload.original.subject or "(no subject)"
        prefix = (
            "Reported mail (looks clean):"
            if payload.verdict_hint == "clean"
            else ("Reported mail:")
        )
        return {
            "externalId": report_id(
                payload.message_id, payload.reported_by.lower(), payload.reported_at.isoformat()
            ),
            "kind": "reported_mail",
            "severity": SEVERITIES[payload.verdict_hint],
            "title": title(prefix, subject),
            "observedAt": payload.reported_at.isoformat(),
            "entityRefs": list(
                refs(
                    user_ref(payload.reported_by),
                    message_ref(payload.message_id),
                    domain_ref(payload.original.sender),
                    *files,
                )
            ),
            "category": "reported-mail",
        }
