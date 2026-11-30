"""AN-071: the content lint at the notebook sync, the gate's ``lint`` check and the audited
waiver of one blocking finding, through the routes.

The intake notebook ``bronze-defender-xdr`` gets a commit whose code swallows every error
(``except Exception`` without raising again: KL-16, blocking, waivable) and a function
longer than 60 lines (KL-19, a warning). The sync stores both findings for the notebook's
content hash; the promotion is refused ``lint_blocking`` until a second platform admin
approves a waiver of exactly that rule at exactly that location, and only until the waiver
expires."""

import uuid
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.content_lint import waivers
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.lint import AUDIT_LINT_WAIVER_DECIDED, AUDIT_LINT_WAIVER_REQUESTED
from vibesoar_db import models as db
from vibesoar_policy.config.fence import fenced

from .conftest import Caller, Repo, outbox_count, outbox_since, records_and_notes
from .content import DET, INTAKE, intake, notebook
from .helpers import Json, complete_shadow, connector_row, nb, promote, registered, sync, to_test

SWALLOWS = (
    "import knots\n\n"
    "try:\n    value = 1\nexcept Exception:\n    value = 0\n\n\n"
    "def step() -> int:\n" + "    value = 1\n" * 61 + "    return value\n"
)
"""KL-16 (blocking, waivable) at its ``except``; KL-19 (a warning) for a function longer
than 60 lines."""
REASON = (
    "The vendor SDK raises a **bare** `Exception` for a retry hint.\n\n"
    "- Bank change CHG-60117. <script>alert(1)</script>"
)
NOTE = "Reviewed the vendor's retry contract and the [diff](javascript:alert(1))."


def _reason(response: httpx.Response) -> str:
    reason = response.json()["details"]["reason"]
    assert isinstance(reason, str)
    return reason


def _lint(number: int) -> str:
    return f"{nb(INTAKE)}/versions/{number}/lint"


async def _swallowing_version(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> int:
    repo.write(f"{DET}/{file_of(INTAKE)}", notebook(intake(), SWALLOWS))
    repo.commit("the intake swallows an error")
    number = registered(await sync(client), INTAKE)[-1]
    return await to_test(client, session, caller, INTAKE, number=number)


async def _report(client: httpx.AsyncClient, number: int) -> Json:
    response = await client.get(_lint(number))
    assert response.status_code == 200, response.text
    found: Json = response.json()
    return found


def _items(report: Json, key: str) -> list[Json]:
    found = report[key]
    assert isinstance(found, list)
    return [item for item in found if isinstance(item, dict)]


def _blocking(report: Json) -> Json:
    findings = report["findings"]
    assert isinstance(findings, list)
    [found] = [f for f in findings if isinstance(f, dict) and f["ruleId"] == "KL-16"]
    assert isinstance(found, dict)
    return found


async def _request(
    client: httpx.AsyncClient, number: int, finding: Json, *, days: int = 30, **changes: object
) -> httpx.Response:
    report = await _report(client, number)
    assert report["canWaive"] is True
    body: dict[str, object] = {
        "contentSha256": finding["contentSha256"],
        "ruleId": finding["ruleId"],
        "location": finding["location"],
        "reason": REASON,
        "expiresAt": (datetime.now(UTC) + timedelta(days=days)).isoformat(),
        **changes,
    }
    return await client.post(f"{_lint(number)}/waivers", json=body)


async def _decide(
    client: httpx.AsyncClient, number: int, waiver_id: str, decision: str = "approve"
) -> httpx.Response:
    return await client.post(
        f"{_lint(number)}/waivers/{waiver_id}/decision", json={"decision": decision, "note": NOTE}
    )


async def test_the_sync_stores_the_findings_with_their_fix_per_content_hash(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    """A blocking finding names its fix (what to write instead), the ``KL-19`` warning is
    shown beside it, and no finding quotes the content."""
    number = await _swallowing_version(client, session, caller, repo)
    stored = await session.scalar(
        select(func.count())
        .select_from(db.LintResult)
        .where(db.LintResult.content_kind == "notebook")
    )
    assert (stored or 0) >= 1
    report = await _report(client, number)
    assert report["available"] is True
    assert report["blocking"] == 1
    finding = _blocking(report)
    assert finding["severity"] == "blocking"
    assert finding["waivable"] is True
    assert finding["fix"]
    assert str(finding["example"]).startswith(("capabilities/", "connectors/", "flows/"))
    assert str(finding["contentPath"]).endswith(f"{INTAKE}.ipynb")
    rules = {f["ruleId"] for f in _items(report, "findings")}
    assert "KL-19" in rules
    long = next(f for f in _items(report, "findings") if f["ruleId"] == "KL-19")
    assert long["severity"] == "warning"
    assert "value = 0" not in str(report)


async def test_a_blocking_finding_refuses_until_a_second_admin_waives_it(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    """The gate counts the warning but never blocks on it. Before the approval the promotion
    is still refused. The requester never decides, and the author and deployer (admin1)
    neither. The version's history lists the request and the decision. Each step writes one
    audit record and no activity entry (BD-001), with hashes, never the text."""
    number = await _swallowing_version(client, session, caller, repo)
    shadow = await complete_shadow(session, INTAKE, number, caller.now)
    caller.use("admin2")
    refused = await promote(client, INTAKE, number, shadow)
    assert (refused.status_code, _reason(refused)) == (409, "lint_blocking")
    gate = (await client.get(f"{nb(INTAKE)}/versions/{number}/promotion-gate")).json()
    [lint_check] = [c for c in gate["checks"] if c["name"] == "lint"]
    assert (lint_check["passed"], lint_check["refusal"]) == (False, "lint_blocking")
    assert lint_check["lint"]["blocking"] == 1
    assert lint_check["lint"]["warnings"] >= 1

    caller.use("admin3")
    finding = _blocking(await _report(client, number))
    before = await outbox_count(session)
    requested = await _request(client, number, finding)
    assert requested.status_code == 201, requested.text
    waiver = requested.json()
    assert (waiver["status"], waiver["requestedBy"], waiver["binding"]) == (
        "requested",
        "admin3",
        True,
    )
    assert "<strong>bare</strong>" in waiver["reasonHtml"]
    assert "<script" not in waiver["reasonHtml"]
    twice = await _request(client, number, finding)
    assert (twice.status_code, _reason(twice)) == (409, "waiver_exists")

    caller.use("admin2")
    before_approval = await promote(client, INTAKE, number, shadow)
    assert (before_approval.status_code, _reason(before_approval)) == (409, "lint_blocking")

    caller.use("admin3")
    own = await _decide(client, number, waiver["id"])
    assert (own.status_code, _reason(own)) == (403, "own_waiver_request")
    caller.use("admin1")
    author = await _decide(client, number, waiver["id"])
    assert author.status_code == 403
    assert _reason(author) in ("own_commit", "own_deployment")

    caller.use("admin2")
    approved = await _decide(client, number, waiver["id"])
    assert approved.status_code == 200, approved.text
    shown = approved.json()
    assert (shown["status"], shown["decidedBy"]) == ("approved", "admin2")
    assert "href=" not in shown["decisionNoteHtml"]

    report = await _report(client, number)
    assert report["blocking"] == 0
    assert _blocking(report)["waiverId"] == waiver["id"]
    [history] = _items(report, "waivers")
    assert (history["id"], history["status"], history["decidedBy"]) == (
        waiver["id"],
        "approved",
        "admin2",
    )

    caller.use("admin3")
    own_promotion = await promote(client, INTAKE, number, shadow)
    assert (own_promotion.status_code, _reason(own_promotion)) == (403, "own_waiver_request")
    caller.use("admin2")
    ok = await promote(client, INTAKE, number, shadow)
    assert ok.status_code == 200, ok.text

    events = [
        e
        for e in await outbox_since(session, before)
        if e.event_type in (AUDIT_LINT_WAIVER_REQUESTED, AUDIT_LINT_WAIVER_DECIDED)
    ]
    assert [e.event_type for e in events] == [
        AUDIT_LINT_WAIVER_REQUESTED,
        AUDIT_LINT_WAIVER_DECIDED,
    ]
    assert await records_and_notes(session, events) == [
        (AUDIT_LINT_WAIVER_REQUESTED, 0, 1),
        (AUDIT_LINT_WAIVER_DECIDED, 0, 1),
    ]
    requested_event, decided_event = events
    assert requested_event.payload["reasonSha256"] == waivers.sha256(REASON)
    assert decided_event.payload["noteSha256"] == waivers.sha256(NOTE)
    assert requested_event.payload["ruleId"] == "KL-16"
    for event in events:
        assert "retry hint" not in str(event.payload)
        assert "vendor's retry" not in str(event.payload)


async def test_a_waiver_lifts_only_its_rule_and_location_and_never_a_warning(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    """Every refused request writes nothing."""
    number = await _swallowing_version(client, session, caller, repo)
    caller.use("admin3")
    finding = _blocking(await _report(client, number))
    elsewhere = await _request(client, number, finding, location="cell1:line1")
    assert (elsewhere.status_code, _reason(elsewhere)) == (409, "lint_finding_missing")
    other_rule = await _request(client, number, finding, ruleId="KL-17")
    assert (other_rule.status_code, _reason(other_rule)) == (409, "lint_finding_missing")
    other_hash = await _request(client, number, finding, contentSha256="0" * 64)
    assert (other_hash.status_code, _reason(other_hash)) == (409, "lint_finding_missing")
    long = next(
        f for f in _items(await _report(client, number), "findings") if f["ruleId"] == "KL-19"
    )
    warning = await _request(client, number, long)
    assert (warning.status_code, _reason(warning)) == (409, "lint_not_blocking")
    too_long = await _request(client, number, finding, days=91)
    assert (too_long.status_code, _reason(too_long)) == (409, "lint_expiry_invalid")
    assert (await _report(client, number))["waivers"] == []


async def test_an_expired_waiver_lifts_nothing_at_the_next_promotion(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    """An expired waiver binds nothing, and the finding may be waived again."""
    number = await _swallowing_version(client, session, caller, repo)
    shadow = await complete_shadow(session, INTAKE, number, caller.now)
    caller.use("admin3")
    finding = _blocking(await _report(client, number))
    row = await connector_row(session, INTAKE, number)
    now = datetime.now(UTC)
    session.add(
        db.LintWaiver(
            id=uuid.uuid4(),
            subject_kind="notebook",
            subject_id=f"detection/{INTAKE}",
            version=number,
            version_ref=str(row.id),
            content_sha256=finding["contentSha256"],
            rule_id="KL-16",
            location=finding["location"],
            requested_by="admin3",
            requested_at=now - timedelta(days=40),
            expires_at=now - timedelta(days=1),
            reason=REASON,
            status="approved",
            decided_by="admin2",
            decided_at=now - timedelta(days=39),
            decision_note=NOTE,
        )
    )
    await session.flush()
    report = await _report(client, number)
    assert report["blocking"] == 1
    [expired] = _items(report, "waivers")
    assert expired["binding"] is False
    caller.use("admin2")
    refused = await promote(client, INTAKE, number, shadow)
    assert (refused.status_code, _reason(refused)) == (409, "lint_blocking")
    caller.use("admin3")
    again = await _request(client, number, finding)
    assert again.status_code == 201, again.text


async def test_a_new_content_hash_drops_every_waiver(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    """The next commit changes the notebook (a comment line): a new hash, a new version, and
    a waiver of the old version row or hash never binds it."""
    number = await _swallowing_version(client, session, caller, repo)
    caller.use("admin3")
    finding = _blocking(await _report(client, number))
    waiver = (await _request(client, number, finding)).json()
    caller.use("admin2")
    assert (await _decide(client, number, waiver["id"])).status_code == 200
    repo.write(f"{DET}/{file_of(INTAKE)}", notebook(intake(), SWALLOWS + "value = value\n"))
    repo.commit("the intake changes")
    caller.use("admin1")
    newer = registered(await sync(client), INTAKE)[-1]
    newer = await to_test(client, session, caller, INTAKE, number=newer)
    caller.use("admin3")
    report = await _report(client, newer)
    assert report["blocking"] == 1
    assert report["waivers"] == []
    assert _blocking(report)["waiverId"] is None


async def test_who_lacks_the_rights_gets_nothing(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    number = await _swallowing_version(client, session, caller, repo)
    finding = _blocking(await _report(client, number))
    soc_lead_who_reads_but_never_deploys = "pfrei"
    caller.use(soc_lead_who_reads_but_never_deploys)
    body = {
        "contentSha256": finding["contentSha256"],
        "ruleId": finding["ruleId"],
        "location": finding["location"],
        "reason": REASON,
        "expiresAt": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
    }
    refused = await client.post(f"{_lint(number)}/waivers", json=body)
    assert (refused.status_code, _reason(refused)) == (403, "no_rule")
    decided = await client.post(
        f"{_lint(number)}/waivers/{uuid.uuid4()}/decision",
        json={"decision": "approve", "note": NOTE},
    )
    assert decided.status_code == 403


async def test_without_the_bank_rules_every_notebook_promotion_is_refused(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    """AN-074 wired: with the ``lint`` domain down, the notebook gate refuses
    ``lint_config_unavailable`` (fail closed), a waiver is refused too, and the report
    shows KNOTS's findings with the note ``bank_rules_unavailable``."""
    number = await _swallowing_version(client, session, caller, repo)
    shadow = await complete_shadow(session, INTAKE, number, caller.now)
    caller.use("admin3")
    finding = _blocking(await _report(client, number))
    with fenced({ConfigDomainId.LINT}):
        report = await _report(client, number)
        refused_waiver = await client.post(
            f"{_lint(number)}/waivers",
            json={
                "contentSha256": finding["contentSha256"],
                "ruleId": "KL-16",
                "location": finding["location"],
                "reason": REASON,
                "expiresAt": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
            },
        )
        caller.use("admin2")
        gate = (await client.get(f"{nb(INTAKE)}/versions/{number}/promotion-gate")).json()
        refused = await promote(client, INTAKE, number, shadow)
    assert (report["available"], report["note"]) == (False, "bank_rules_unavailable")
    assert any(f["ruleId"] == "KL-16" for f in _items(report, "findings"))
    assert (refused_waiver.status_code, _reason(refused_waiver)) == (
        409,
        "lint_config_unavailable",
    )
    [lint_check] = [c for c in gate["checks"] if c["name"] == "lint"]
    assert lint_check["refusal"] == "lint_config_unavailable"
    assert (refused.status_code, _reason(refused)) == (409, "lint_config_unavailable")
