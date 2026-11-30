"""Removing an attachment: never while a legal hold holds it (ADR 0029 IR7, AN-024).

KNOTS has **no** removal path for an attachment today: ``app_rw`` cannot delete a row of
``comment_attachments`` (migration 0026), and the files of a comment go only with their
comment or work item, which nothing in KNOTS deletes. :func:`ensure_removable` is the check
any future removal path calls first, and the database's delete guard
(``legal_hold_guard_comment_attachments``, migration 0053) refuses a held attachment, or an
attachment of a held work item, for every login, the owner's cascades included.

The package stays free of the database: the caller passes its lookup of
``legal_hold_active``, for example ``vibesoar_layers.retention.held`` bound to its session.
"""

from collections.abc import Awaitable, Callable, Iterable
from enum import StrEnum
from typing import Final

LEGAL_HOLD: Final = "legal_hold"


class HoldKind(StrEnum):
    """The object kinds a removal asks about (``LegalHoldObjectKind`` values)."""

    ATTACHMENT = "attachment"
    TICKET = "ticket"


type HoldLookup = Callable[[HoldKind, Iterable[str]], Awaitable[frozenset[str]]]
"""Which of the given ids a legal hold holds now."""


class AttachmentHeldError(Exception):
    """A removal refused: a legal hold holds the attachment or its work item. ``str()`` is
    safe to log (no id, no file name)."""

    code = LEGAL_HOLD

    def __init__(self, kind: HoldKind) -> None:
        self.kind = kind
        super().__init__(f"{LEGAL_HOLD}: the {kind.value} is held")


async def ensure_removable(attachment_id: str, ticket_id: str, held: HoldLookup) -> None:
    """Raise :class:`AttachmentHeldError` when the attachment, or its work item, is held."""
    if await held(HoldKind.ATTACHMENT, [attachment_id]):
        raise AttachmentHeldError(HoldKind.ATTACHMENT)
    if await held(HoldKind.TICKET, [ticket_id]):
        raise AttachmentHeldError(HoldKind.TICKET)
