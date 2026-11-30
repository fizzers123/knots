"""AN-071: the content lint of a legacy flow version, through the routes.

``_sync_flow`` lints the notebook of every new version (with its scenarios) and stores the
findings per content hash; the gate's ``lint`` check refuses ``lint_blocking`` while a
blocking finding has no approved waiver, and passes on one approved by a second platform
admin. The shipped ``defender-xdr`` flow lints clean; the test adds a cell that swallows
every error (KL-16)."""

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.content_tests import ScenarioRunStatus
from vibesoar_db import models as db
from vibesoar_policy.config.fence import fenced

from .conftest import ROOT, Caller, Repo
from .test_content_tests import SCENARIOS, gate, in_test, scenario_run
from .test_flows import XDR, flow, promote_body

SWALLOWS = "try:\n    value = 1\nexcept Exception:\n    value = 0\n"
REASON = "The flow's enrichment client raises a bare Exception for a retry; CHG-60118."
NOTE = "Reviewed the enrichment client and its retry contract for this flow."


def _swallowing_notebook() -> bytes:
    document = json.loads((ROOT / "flows" / XDR / "flow.ipynb").read_bytes())
    document["cells"].append(
        {
            "cell_type": "code",
            "metadata": {},
            "source": SWALLOWS,
            "outputs": [],
            "execution_count": None,
        }
    )
    return json.dumps(document, indent=1).encode()


@pytest.fixture
def swallowing(repo: Repo) -> str:
    repo.copy_flow(XDR)
    repo.write(XDR, "flow.ipynb", _swallowing_notebook())
    return repo.commit("Defender XDR flow that swallows an error")


async def _ready(client: httpx.AsyncClient, session: AsyncSession) -> None:
    await in_test(client, session)
    for name in SCENARIOS:
        await scenario_run(session, name, ScenarioRunStatus.PASSED, minutes=5)


async def test_a_blocking_finding_refuses_the_flow_until_a_second_admin_waives_it(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, swallowing: str
) -> None:
    """The sync stores the findings."""
    await _ready(client, session)
    stored = await session.scalar(
        select(func.count())
        .select_from(db.LintResult)
        .where(db.LintResult.content_kind == "legacy_flow")
    )
    assert (stored or 0) >= 1

    caller.use("admin2")
    preview = await gate(client)
    [lint] = [c for c in preview.checks if c.name.value == "lint"]
    assert (lint.passed, lint.refusal and lint.refusal.value) == (False, "lint_blocking")
    version = (await flow(client)).versions[0]
    refused = await client.post(f"/flows/{XDR}/versions/1/promote-prod", json=promote_body(version))
    assert (refused.status_code, refused.json()["details"]["reason"]) == (409, "lint_blocking")

    caller.use("admin3")
    report = (await client.get(f"/flows/{XDR}/versions/1/lint")).json()
    [finding] = [f for f in report["findings"] if f["ruleId"] == "KL-16"]
    assert finding["contentPath"] == f"flows/{XDR}/flow.ipynb"
    assert finding["fix"]
    requested = await client.post(
        f"/flows/{XDR}/versions/1/lint/waivers",
        json={
            "contentSha256": finding["contentSha256"],
            "ruleId": "KL-16",
            "location": finding["location"],
            "reason": REASON,
            "expiresAt": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
        },
    )
    assert requested.status_code == 201, requested.text
    waiver_id = requested.json()["id"]
    own = await client.post(
        f"/flows/{XDR}/versions/1/lint/waivers/{waiver_id}/decision",
        json={"decision": "approve", "note": NOTE},
    )
    assert (own.status_code, own.json()["details"]["reason"]) == (403, "own_waiver_request")

    caller.use("admin2")
    approved = await client.post(
        f"/flows/{XDR}/versions/1/lint/waivers/{waiver_id}/decision",
        json={"decision": "approve", "note": NOTE},
    )
    assert approved.status_code == 200, approved.text
    assert (await gate(client)).allowed
    promoted = await client.post(
        f"/flows/{XDR}/versions/1/promote-prod", json=promote_body(version)
    )
    assert promoted.status_code == 200, promoted.text


async def test_without_the_bank_rules_the_flow_gate_refuses(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """AN-074 wired: with the ``lint`` domain down, promotion is refused by name."""
    repo.copy_flow(XDR)
    repo.commit("Defender XDR flow")
    await _ready(client, session)
    caller.use("admin2")
    assert (await gate(client)).allowed
    version = (await flow(client)).versions[0]
    with fenced({ConfigDomainId.LINT}):
        refused = await client.post(
            f"/flows/{XDR}/versions/1/promote-prod", json=promote_body(version)
        )
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "lint_config_unavailable"
