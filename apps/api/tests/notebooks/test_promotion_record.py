"""NB-025: the record of a request notebook's promotion names the compiled hash of the
version it switches PROD to. The worker loads a PROD Bronze notebook only with the hash
the record of exactly that switch states (NB-021, CN-040); without it the source stays
without a connector. The other records the worker reads (baseline, rollback, break-glass)
state it already."""

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.notebooks import AUDIT_NOTEBOOK_PROMOTED_TO_PROD

from .conftest import Caller, outbox_count, outbox_since
from .content import INTAKE, REQUESTS
from .helpers import connector_row, to_prod


@pytest.mark.parametrize("stem", [INTAKE, REQUESTS])
async def test_a_promotion_record_names_the_compiled_hash(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    legacy: list[str],
    stem: str,
) -> None:
    before = await outbox_count(session)
    number = await to_prod(client, session, caller, stem)
    row = await connector_row(session, stem, number)
    assert row.compiled_sha256 is not None
    [event] = [
        e
        for e in await outbox_since(session, before)
        if e.event_type == AUDIT_NOTEBOOK_PROMOTED_TO_PROD
    ]
    assert event.payload["compiledSha256"] == row.compiled_sha256
    assert event.payload["version"] == number
    assert isinstance(event.payload["activationId"], str)
