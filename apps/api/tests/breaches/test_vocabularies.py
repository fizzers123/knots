"""``getBreachVocabularies`` (AN-014): what the ``privacy`` version in force offers the
breach pages. Configuration content: read by whoever may open or work a breach and by the
auditor; 404 for ``platform_admin`` and under an ``rbac`` version without ``data_breach``;
no audit record, no activity entry."""

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.breaches import BreachVocabularies, NoticeSection
from vibesoar_policy.active import use_policy
from vibesoar_policy.baseline import BASELINE

from .conftest import Caller, outbox_count

PATH = "/breaches/vocabularies"


@pytest.mark.parametrize("name", ["lmeier", "rkeller", "dpo-ch-1", "dpo-eu-1", "aweber"])
async def test_who_opens_works_or_audits_breaches_reads_the_vocabularies(
    client: httpx.AsyncClient, caller: Caller, name: str
) -> None:
    caller.use(name)
    response = await client.get(PATH)
    assert response.status_code == 200, response.text
    found = BreachVocabularies.model_validate(response.json())
    assert found.validated is False
    assert [(c.id, c.dpo_team_id) for c in found.controllers] == [
        ("eu-subsidiary", "dpo-eu"),
        ("example-privatbank-ag", "dpo-ch"),
    ]
    categories = {c.id: c for c in found.data_categories}
    assert categories["client_identifying"].client_identifying
    assert categories["health"].sensitive
    assert not categories["contact"].sensitive
    assert {"credentials", "criminal_proceedings", "special_category"} <= set(categories)
    assert "fraud" in {h.id for h in found.likely_harms}
    assert {f.id for f in found.rating_floors} == {"client_identifying", "sensitive_or_credentials"}
    [letter] = found.notice_templates
    assert letter.id == "letter"
    assert [s.section for s in letter.sections] == list(NoticeSection)
    assert found.retention_years == 10


async def test_platform_admin_gets_404(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("tadmin")
    assert (await client.get(PATH)).status_code == 404


@pytest.mark.parametrize("name", ["lmeier", "dpo-ch-1", "aweber"])
async def test_under_the_shipped_rbac_nobody_reads_them(
    client: httpx.AsyncClient, caller: Caller, name: str
) -> None:
    caller.use(name)
    with use_policy(BASELINE):
        assert (await client.get(PATH)).status_code == 404


async def test_a_read_writes_no_event(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    caller.use("dpo-ch-1")
    assert (await client.get(PATH)).status_code == 200
    assert await outbox_count(session) == before
