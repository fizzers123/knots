"""AN-083: the suppression inbox shows a creating ticket's title as its reader sees it.

A suppression is created on a ticket below ``cid`` (``classification_not_suppressible``), but
the ticket may be raised to ``cid`` while the request waits. A SOC lead of the owner team who
reads that ticket in the full view, but does not work it (``cid.reveal: work``), must never
get its title from the inbox (NFR-07): the item carries the marker, and a cleared reader
the text.
"""

from collections.abc import Iterator

import httpx
import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import Ticket
from vibesoar_policy import CID_MASK
from vibesoar_policy.config.detection.active import use_detection
from vibesoar_policy.config.detection.compiler import compile_baseline

from .conftest import HOME, Caller, as_system
from .test_followups import inbox
from .test_routes import create, outbox_count, since

RAW_TITLE = "Fixture work item"


@pytest.fixture
def loaded() -> Iterator[None]:
    """The inbox reads the guardrails of the loaded ``detection`` version (version 1)."""
    with use_detection(compile_baseline()):
        yield


async def _retitle(session: AsyncSession, title: str) -> None:
    await as_system(session)
    await session.execute(update(Ticket).where(Ticket.id == HOME).values(title=title))
    await session.flush()


async def _raise_to_cid(session: AsyncSession, requester_id: str) -> None:
    """The creating ticket becomes ``cid`` after the request; K. Zimmermann (``soc-leads``)
    raised it, so he reads it in the full view without working it."""
    await as_system(session)
    await session.execute(
        update(Ticket)
        .where(Ticket.id == HOME)
        .values(classification="cid", requester_id=requester_id)
    )
    await session.flush()


@pytest.mark.usefixtures("loaded")
async def test_a_reader_without_need_to_know_never_gets_a_cid_title(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await create(client, caller, "rkeller", days=30)
    await _raise_to_cid(session, "kzimmermann")
    [lead] = await inbox(client, caller, "kzimmermann")
    assert lead["ticketId"] == HOME
    assert lead["title"] != RAW_TITLE, "the raw title of a cid ticket left the API"
    assert lead["title"] == CID_MASK
    assert lead["maskedFields"] == ["title"], "named from the ticket's maskedFields (AN-083)"


@pytest.mark.usefixtures("loaded")
async def test_a_cleared_reader_gets_the_title_an_empty_list_and_a_read_audit(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """P. Frei leads in ``soc-l1``, which works the ticket: ``cid.reveal``. The cid read
    is audited like any list of ``listApprovalInbox`` (NFR-06)."""
    await create(client, caller, "rkeller", days=30)
    await _raise_to_cid(session, "kzimmermann")
    before = await outbox_count(session)
    [lead] = await inbox(client, caller, "pfrei")
    assert (lead["title"], lead["maskedFields"]) == (RAW_TITLE, [])
    found = await since(session, before)
    assert [(e.event_type, e.aggregate_id) for e in found] == [("ticket.read", HOME)]


@pytest.mark.usefixtures("loaded")
async def test_a_real_title_that_reads_like_the_marker_is_text(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await create(client, caller, "rkeller", days=30)
    await _retitle(session, CID_MASK)
    [lead] = await inbox(client, caller, "pfrei")
    assert (lead["title"], lead["maskedFields"]) == (CID_MASK, [])
