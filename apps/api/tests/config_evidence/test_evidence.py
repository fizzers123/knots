"""The evidence bundle of a version (CF-024): what it holds, its formats, who reads it, and
that every read is audited."""

import json
import uuid

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config.settings import ConfigApiSettings
from vibesoar_api.config_evidence.bundle import for_reader, gate_of, promotion_record
from vibesoar_api.config_evidence.rules import EvidenceBasis
from vibesoar_audit.writer import append_all
from vibesoar_contracts.config import (
    AccessImpact,
    ConfigActivationKind,
    ConfigEvidence,
    ConfigGateCheckName,
    ConfigLoadStatus,
    ConfigProcessKind,
    ImpactDirection,
)
from vibesoar_contracts.enums import ApprovalDecision, ApprovalSubjectType
from vibesoar_contracts.fixtures import VALID
from vibesoar_db import models as db

from .conftest import (
    JUSTIFICATION,
    RECORD_MARKERS,
    Caller,
    Repo,
    outbox_count,
    outbox_since,
    records_and_notes,
)
from .helpers import History, history, row

HOSTILE_JUSTIFICATION = "<b>urgent</b> [see](http://evil.example/chg) ![x](http://evil.example/x)"
HOSTILE_NOTE = (
    "ok [phish](http://evil.example/login) ![x](http://evil.example/x.png) "
    "<script>alert(1)</script> <img src=x onerror=alert(1)>"
)


async def _chain(session: AsyncSession) -> None:
    """The audit writer, as it runs next to the API."""
    await session.run_sync(lambda s: append_all(s))


async def _evidence(client: httpx.AsyncClient, number: int) -> ConfigEvidence:
    response = await client.get(f"/config/rbac/versions/{number}/evidence")
    assert response.status_code == 200, response.text
    return ConfigEvidence.model_validate(response.json())


async def _with_history(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> History:
    done = await history(client, session, caller, repo)
    v3 = await row(session, done.v3)
    session.add(
        db.ConfigLoad(
            id=uuid.uuid4(),
            process_instance="api:knots-api-1:7",
            process_kind=ConfigProcessKind.API,
            domain=v3.domain,
            version_id=v3.id,
            status=ConfigLoadStatus.LOADED,
            loaded_at=done.narrowed,
            last_seen_at=done.rolled_back,
        )
    )
    await session.flush()
    await _chain(session)
    return done


async def test_the_bundle_holds_the_whole_life_of_a_version(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """The bundle of v3 holds: the structural diff against the version it replaced
    (GP-009 narrower); both suites, the checks, the impact and the shadow evaluation; the
    gate as admin2 passed it, from the audit record of the promotion, with the owner
    approval waived because a narrowing gains nobody anything; the activations (it entered
    PROD by a promotion and left it by the rollback); and the processes that loaded it."""
    done = await _with_history(client, session, caller, repo)
    caller.use("aweber")
    bundle = await _evidence(client, done.v3)

    version = bundle.version
    assert (version.version, version.author_id, version.deployed_by, version.promoted_by) == (
        done.v3,
        "admin1",
        "admin1",
        "admin2",
    )
    assert version.commit_sha is not None
    assert version.degraded_at == done.rolled_back
    assert bundle.justification == JUSTIFICATION
    assert version.justification == JUSTIFICATION
    assert bundle.diff is not None
    assert bundle.diff.against_version == done.v2
    lines = [line for line in bundle.diff.lines if line.ticket_type is not None]
    assert any(
        line.ticket_type.value == "firewall_request" and line.direction is ImpactDirection.NARROWER
        for line in lines
        if line.ticket_type is not None
    )
    assert [t.path for t in bundle.diff.text] == ["config/rbac/roles.yaml"]
    assert {c.kind.value for c in bundle.checks} >= {"schema", "guardrails", "access_suite"}
    assert all(c.passed for c in bundle.checks)
    assert bundle.access_test_runs
    assert all(r.version == done.v3 for r in bundle.access_test_runs)
    assert bundle.impact is not None
    assert bundle.impact.against_version == done.v2
    assert bundle.impact.totals.people_losing >= 1
    assert "lmeier" in {p.user_id for p in bundle.impact.people if p.lost}
    assert len(bundle.shadow_evaluations) >= 1
    assert bundle.gate is not None
    assert bundle.gate.allowed
    assert bundle.gate.compiled_sha256 == version.compiled_sha256
    shadow = next(c for c in bundle.gate.checks if c.name is ConfigGateCheckName.SHADOW)
    completed = {s.id for s in bundle.shadow_evaluations if s.status.value == "completed"}
    assert set(shadow.shadow_evaluation_ids) == completed
    owner = next(c for c in bundle.gate.checks if c.name is ConfigGateCheckName.OWNER_APPROVAL)
    assert owner.waived
    item = next(c for c in bundle.gate.checks if c.name is ConfigGateCheckName.JUSTIFICATION)
    assert item.justification == JUSTIFICATION
    kinds = [(a.kind, a.from_version, a.version) for a in bundle.activations]
    assert kinds == [
        (ConfigActivationKind.PROMOTE, done.v2, done.v3),
        (ConfigActivationKind.ROLLBACK, done.v3, done.v2),
    ]
    assert [load.process_instance for load in bundle.loads] == ["api:knots-api-1:7"]


async def test_a_restored_version_shows_its_promotion_and_its_rollback(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    done = await _with_history(client, session, caller, repo)
    caller.use("admin3")
    bundle = await _evidence(client, done.v2)
    assert bundle.version.restored_by == "admin1"
    kinds = [a.kind for a in bundle.activations]
    from_1_to_2 = ConfigActivationKind.PROMOTE
    from_2_to_3_it_left_prod = ConfigActivationKind.PROMOTE
    from_3_to_2_it_came_back = ConfigActivationKind.ROLLBACK
    assert kinds == [from_1_to_2, from_2_to_3_it_left_prod, from_3_to_2_it_came_back]
    assert bundle.diff is not None
    assert bundle.diff.against_version == 1


async def test_the_baseline_has_a_bundle_without_a_diff_or_a_gate(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("aweber")
    bundle = await _evidence(client, 1)
    assert bundle.diff is None
    assert bundle.gate is None
    assert [a.kind for a in bundle.activations] == [ConfigActivationKind.BASELINE]


async def test_the_bundle_holds_no_record_values_in_any_format(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    done = await _with_history(client, session, caller, repo)
    caller.use("aweber")
    answers = [(await client.get(f"/config/rbac/versions/{done.v3}/evidence")).text]
    for form in ("json", "markdown", "html"):
        response = await client.get(
            f"/config/rbac/versions/{done.v3}/evidence/export", params={"format": form}
        )
        assert response.status_code == 200, response.text
        answers.append(response.text)
    for text in answers:
        for marker in RECORD_MARKERS:
            assert marker not in text
        assert "FW-REQ-31402" not in text
        assert "SEC-INC-48213" not in text


async def test_the_exports(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """Without a format the export is markdown."""
    done = await _with_history(client, session, caller, repo)
    caller.use("aweber")
    url = f"/config/rbac/versions/{done.v3}/evidence/export"

    as_json = await client.get(url, params={"format": "json"})
    assert as_json.headers["content-type"].startswith("application/json")
    assert as_json.headers["content-disposition"] == (
        f'attachment; filename="rbac-v{done.v3}-evidence.json"'
    )
    exported = ConfigEvidence.model_validate(json.loads(as_json.text))
    assert exported.version.version == done.v3

    as_markdown = await client.get(url)
    assert as_markdown.headers["content-type"].startswith("text/markdown")
    assert as_markdown.headers["content-disposition"].startswith("attachment;")
    text = as_markdown.text
    assert text.startswith("# Evidence: RBAC version")
    for heading in (
        "## Version",
        "## Structural diff",
        "## Checks",
        "## Guardrail and access suite runs",
        "## Impact report",
        "## Shadow evaluations",
        "## Owner approvals",
        "## Promotion gate",
        "## Activations",
        "## Processes that loaded it",
    ):
        assert heading in text
    assert exported.version.compiled_sha256 is not None
    assert exported.version.compiled_sha256 in text

    as_html = await client.get(url, params={"format": "html"})
    assert as_html.headers["content-type"].startswith("text/html")
    assert as_html.headers["content-disposition"].startswith("inline;")
    assert "default-src 'none'" in as_html.headers["content-security-policy"]
    page = as_html.text
    assert page.startswith("<!doctype html>")
    assert "<table>" in page
    assert "<script" not in page.lower()
    assert "<style" not in page.lower()

    bad = await client.get(url, params={"format": "pdf"})
    assert bad.status_code == 422


async def test_free_text_on_the_page_stays_text(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """An approver's note and the justification are shown, but can never become a link, an
    image or markup: a script tag is shown as text."""
    done = await _with_history(client, session, caller, repo)
    v3 = await row(session, done.v3)
    v3.justification = HOSTILE_JUSTIFICATION
    session.add(
        db.Approval(
            id=uuid.uuid4(),
            subject_type=ApprovalSubjectType.CONFIG_VERSION,
            subject_id=str(v3.id),
            step=1,
            requested_by="admin1",
            approver_id="sbrunner",
            decision=ApprovalDecision.APPROVE,
            note=HOSTILE_NOTE,
            decided_at=done.narrowed,
        )
    )
    await session.flush()
    caller.use("aweber")
    url = f"/config/rbac/versions/{done.v3}/evidence/export"
    page = (await client.get(url, params={"format": "html"})).text.lower()
    for forbidden in ("<a ", "<img", "<script", "href="):
        assert forbidden not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "&lt;b&gt;urgent&lt;/b&gt;" in page
    markdown = (await client.get(url)).text
    assert "](http" not in markdown
    assert "Justification" in markdown


async def test_a_platform_admin_reads_the_impact_without_read_counts() -> None:
    [example, *_] = VALID[AccessImpact]
    report = AccessImpact.model_validate(example)
    assert any(p.read_changes for p in report.people) or (
        report.totals.largest_read_change is not None
    )
    admin = for_reader(report, EvidenceBasis.PLATFORM_ADMIN)
    assert all(p.read_changes is None for p in admin.people)
    assert all(p.gained or p.lost for p in admin.people)
    assert admin.totals.largest_read_change is None
    assert admin.report_sha256 == report.report_sha256
    assert for_reader(report, EvidenceBasis.AUDITOR) == report


@pytest.mark.parametrize("who", ["pfrei", "lmeier", "sbrunner", "approver2"])
async def test_only_auditors_and_platform_admins_read_evidence(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, who: str
) -> None:
    """Refusals write nothing."""
    caller.use(who)
    before = await outbox_count(session)
    for path, params in (
        ("/config/rbac/versions/1/evidence", {}),
        ("/config/rbac/versions/1/evidence/export", {"format": "html"}),
        ("/config/rbac/as-of", {"at": "2026-11-10T09:00:00Z"}),
    ):
        response = await client.get(path, params=params)
        assert response.status_code == 403, (path, response.text)
        assert response.json()["details"]["reason"] == "no_rule"
    assert await outbox_count(session) == before


@pytest.mark.parametrize("who", ["aweber", "admin1"])
async def test_every_read_is_one_audit_record_and_no_activity(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, who: str
) -> None:
    caller.use(who)
    before = await outbox_count(session)
    assert (await client.get("/config/rbac/versions/1/evidence")).status_code == 200
    exported = await client.get(
        "/config/rbac/versions/1/evidence/export", params={"format": "markdown"}
    )
    assert exported.status_code == 200
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == ["config.evidence_read", "config.evidence_read"]
    assert [e.payload["format"] for e in events] == ["api", "markdown"]
    assert {e.actor_id for e in events} == {who}
    assert all(e.aggregate_id == "rbac:1" for e in events)
    assert await records_and_notes(session, events) == [
        ("config.evidence_read", 0, 1),
        ("config.evidence_read", 0, 1),
    ]


async def test_an_unknown_version_is_404(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("aweber")
    assert (await client.get("/config/rbac/versions/99/evidence")).status_code == 404
    response = await client.get("/config/rbac/versions/99/evidence/export")
    assert response.status_code == 404


async def test_a_gate_record_that_does_not_match_the_version_is_not_shown(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """The gate is rebuilt only from the promotion record of exactly this compiled hash."""
    done = await _with_history(client, session, caller, repo)
    v3 = await row(session, done.v3)
    payload = await promotion_record(session, v3)
    assert payload is not None
    settings = ConfigApiSettings()
    assert gate_of(v3, payload, None, settings) is not None
    assert gate_of(v3, {**payload, "compiledSha256": "0" * 64}, None, settings) is None
    v2 = await row(session, done.v2)
    assert gate_of(v2, payload, None, settings) is None
