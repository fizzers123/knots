"""AN-024: an attachment is never removed while a legal hold holds it or its work item."""

from collections.abc import Iterable

import pytest

from vibesoar_attachments import AttachmentHeldError, HoldKind, HoldLookup, ensure_removable

ATTACHMENT = "5a5a5a5a-0000-4000-8000-000000000001"
TICKET = "SEC-INC-48198"


def lookup(held: set[tuple[HoldKind, str]]) -> HoldLookup:
    async def held_ids(kind: HoldKind, ids: Iterable[str]) -> frozenset[str]:
        return frozenset(i for i in ids if (kind, i) in held)

    return held_ids


async def test_a_held_attachment_cannot_be_removed() -> None:
    with pytest.raises(AttachmentHeldError) as raised:
        await ensure_removable(ATTACHMENT, TICKET, lookup({(HoldKind.ATTACHMENT, ATTACHMENT)}))
    assert (raised.value.code, raised.value.kind) == ("legal_hold", HoldKind.ATTACHMENT)
    assert ATTACHMENT not in str(raised.value)


async def test_an_attachment_of_a_held_ticket_cannot_be_removed() -> None:
    with pytest.raises(AttachmentHeldError) as raised:
        await ensure_removable(ATTACHMENT, TICKET, lookup({(HoldKind.TICKET, TICKET)}))
    assert raised.value.kind is HoldKind.TICKET


async def test_without_a_hold_the_removal_may_proceed() -> None:
    await ensure_removable(ATTACHMENT, TICKET, lookup(set()))
