"""NB-015's third acceptance criterion: every mutating route writes exactly one audit record
with its justification and no activity entry (BD-001); every answer, for every route and
role, carries no secret, no secret reference, no instance URL, no rendered path and no
product response content (CG1, CG16, NFR-08)."""

import re
from collections.abc import Awaitable, Callable

import httpx
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connectors_mock.remote.wire import PROFILES
from vibesoar_policy.notebooks import AUDITED

from .conftest import (
    JUSTIFICATION,
    PEOPLE,
    Caller,
    Repo,
    outbox_count,
    outbox_since,
    records_and_notes,
)
from .content import (
    ALERTS_V2,
    DET,
    GOLD,
    INTAKE,
    ISOLATE,
    REQUESTS,
    SILVER,
    intake,
    manifest_text,
    notebook,
)
from .helpers import (
    approve_owner,
    complete_shadow,
    deploy,
    detail,
    equivalence_passed,
    flow_passed,
    flow_to_prod,
    mark_tested,
    nb,
    pass_scenarios,
    pass_tests,
    promote,
    registered,
)

FORBIDDEN = re.compile(r"/api-token|mock-world/(admin|scenario)-token|Bearer |https?://")
"""A reference value (``<id>/api-token``), a credential, or an instance URL."""
RENDERED = sorted(
    {f"{p.base}/{p.events.path}" for p in PROFILES} | {f"{p.base}/actions/" for p in PROFILES}
)
"""Rendered paths: a base path with a request path, as the broker would send them."""


def _clean(text: str) -> list[str]:
    found = [m.group(0) for m in FORBIDDEN.finditer(text)]
    return found + [path for path in RENDERED if path in text]


WAIVER_STEPS = {
    "requestNotebookShadowWaiver": "reasonSha256",
    "decideNotebookShadowWaiver": "noteSha256",
}
"""AN-048: the waiver's reason and note are in the record as their SHA-256 only, here."""


class Audit:
    """Each mutating call: exactly one event, one audit record, no activity entry, and the
    justification in the record from deploy-test on."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.seen: dict[str, int] = {}

    async def __call__(
        self, operation: str, call: Callable[[], Awaitable[httpx.Response]]
    ) -> httpx.Response:
        before = await outbox_count(self.session)
        response = await call()
        assert response.status_code < 300, (operation, response.text)
        events = await outbox_since(self.session, before)
        assert await records_and_notes(self.session, events) == [(AUDITED[operation], 0, 1)], (
            operation
        )
        if operation in WAIVER_STEPS:
            assert "justification" not in events[0].payload, operation
            assert isinstance(events[0].payload.get(WAIVER_STEPS[operation]), str), operation
        elif operation not in ("syncNotebooks", "getNotebookEvidence"):
            assert isinstance(events[0].payload.get("justification"), str), operation
        assert _clean(response.text) == [], operation
        self.seen[operation] = self.seen.get(operation, 0) + 1
        return response


async def _world(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> Audit:
    audit = Audit(session)
    first, acts = await _intake_promoted_twice_degraded_and_rolled_back(
        audit, client, session, caller, repo
    )
    await _act_notebook_in_test_with_owner_approval(audit, client, session, caller, acts)
    await _silver_and_gold_in_prod_and_switched(audit, client, session, caller)
    await _source_stopped_and_resumed_by_another_person(audit, client, caller)
    await _api_root_move_with_read_shadow_waived_by_four_eyes(audit, client, session, caller, repo)
    caller.use("aweber")
    await audit(
        "getNotebookEvidence", lambda: client.get(f"{nb(INTAKE)}/versions/{first}/evidence")
    )
    return audit


async def _intake_promoted_twice_degraded_and_rolled_back(
    audit: Audit, client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> tuple[int, list[int]]:
    """The intake: TEST, PROD, a second version, degraded, rolled back. Returns the first
    version and the Act notebook's versions the second sync registered."""
    caller.use("admin1")
    answer = (await audit("syncNotebooks", lambda: client.post("/notebooks/sync"))).json()
    [first] = registered(answer, INTAKE)
    await pass_tests(session, INTAKE, first, caller.now)
    await audit("deployNotebookVersionToTest", lambda: deploy(client, INTAKE, first))
    await pass_scenarios(session, INTAKE, first, caller.now)
    await pass_tests(session, INTAKE, first, caller.now)
    shadow = await complete_shadow(session, INTAKE, first, caller.now)
    caller.use("admin2")
    await audit("promoteNotebookVersionToProd", lambda: promote(client, INTAKE, first, shadow))
    meta = intake()
    requests = meta["requests"]
    assert isinstance(requests, dict)
    alerts = dict(ALERTS_V2)
    alerts["query"] = {"since": "{{ cursor.since | iso8601 }}", "$filter": "x eq 1"}
    requests["alerts_v2"] = alerts
    repo.write(f"{DET}/{file_of(INTAKE)}", notebook(meta))
    repo.commit("a narrower intake")
    caller.use("admin1")
    answer = (await audit("syncNotebooks", lambda: client.post("/notebooks/sync"))).json()
    [second] = registered(answer, INTAKE)
    await pass_tests(session, INTAKE, second, caller.now)
    await audit("deployNotebookVersionToTest", lambda: deploy(client, INTAKE, second))
    await pass_scenarios(session, INTAKE, second, caller.now)
    await pass_tests(session, INTAKE, second, caller.now)
    shadow = await complete_shadow(session, INTAKE, second, caller.now)
    caller.use("admin2")
    await audit("promoteNotebookVersionToProd", lambda: promote(client, INTAKE, second, shadow))
    caller.use("pfrei")
    await audit(
        "markNotebookVersionDegraded",
        lambda: client.post(f"{nb(INTAKE)}/versions/{second}/mark-degraded", json={"reason": "x"}),
    )
    caller.use("admin3")
    await audit(
        "rollbackNotebook",
        lambda: client.post(
            f"{nb(INTAKE)}/rollback",
            json={"fromVersion": second, "toVersion": first, "justification": JUSTIFICATION},
        ),
    )
    return first, registered(answer, ISOLATE)


async def _act_notebook_in_test_with_owner_approval(
    audit: Audit,
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    acts: list[int],
) -> None:
    caller.use("admin1")
    [act] = acts or [2]
    await pass_tests(session, ISOLATE, act, caller.now)
    await audit("deployNotebookVersionToTest", lambda: deploy(client, ISOLATE, act))
    current = await detail(client, ISOLATE, act)
    caller.use("sbrunner")
    await audit("approveNotebookVersionOwner", lambda: approve_owner(client, ISOLATE, act, current))


async def _silver_and_gold_in_prod_and_switched(
    audit: Audit, client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """Silver and Gold in PROD, the equivalence run and the switch."""
    caller.use("admin1")
    await mark_tested(session, SILVER, 1, caller.now)
    await audit("deployNotebookVersionToTest", lambda: deploy(client, SILVER, 1))
    await flow_passed(session, SILVER, 1, caller.now)
    caller.use("admin2")
    await audit("promoteNotebookVersionToProd", lambda: promote(client, SILVER, 1, []))
    gold = await flow_to_prod(client, session, caller, GOLD, number=1)
    caller.use("admin1")
    await audit(
        "startGoldEquivalenceRun",
        lambda: client.post(
            "/capabilities/detection/equivalence-runs",
            json={"goldVersion": gold, "justification": JUSTIFICATION},
        ),
    )
    run = await equivalence_passed(session, gold, caller.now, hours=0.5)
    caller.use("admin2")
    await audit(
        "switchCapability",
        lambda: client.post(
            "/capabilities/detection/switch",
            json={
                "mode": "gold",
                "goldVersion": gold,
                "equivalenceRunId": run,
                "justification": JUSTIFICATION,
            },
        ),
    )


async def _source_stopped_and_resumed_by_another_person(
    audit: Audit, client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("pfrei")
    stopped = await audit(
        "stopSource",
        lambda: client.post(
            "/capabilities/detection/sources/defender-xdr/stop",
            json={"justification": JUSTIFICATION},
        ),
    )
    caller.use("pkeller")
    await audit(
        "resumeSource",
        lambda: client.post(
            "/capabilities/detection/sources/defender-xdr/resume",
            json={
                "stopActivationId": stopped.json()["stop"]["activationId"],
                "justification": JUSTIFICATION,
            },
        ),
    )


async def _api_root_move_with_read_shadow_waived_by_four_eyes(
    audit: Audit, client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """AN-048: a version that moves its API root, its read shadow waived by four eyes."""
    repo.write(
        f"{DET}/capability.yaml",
        manifest_text(
            "basePaths: { source: /graph/defender-xdr/v1.0/security }",
            "basePaths: { source: /graph/defender-xdr/beta/security }",
        ).encode(),
    )
    repo.commit("the intake reads the beta API root")
    caller.use("admin1")
    answer = (await audit("syncNotebooks", lambda: client.post("/notebooks/sync"))).json()
    moved = registered(answer, INTAKE)[-1]
    await pass_tests(session, INTAKE, moved, caller.now)
    await audit("deployNotebookVersionToTest", lambda: deploy(client, INTAKE, moved))
    await pass_scenarios(session, INTAKE, moved, caller.now)
    await pass_tests(session, INTAKE, moved, caller.now)
    waivers = f"{nb(INTAKE)}/versions/{moved}/shadow-waivers"
    eligibility = (await client.get(waivers)).json()["eligibility"]
    caller.use("admin3")
    waiver = await audit(
        "requestNotebookShadowWaiver",
        lambda: client.post(
            waivers,
            json={
                "reason": "The intake moves to the beta API root; bank change CHG-60016.",
                "prodVersion": eligibility["prodVersion"],
                "prodEndpointSha256": eligibility["endpoints"]["prodSha256"],
                "candidateEndpointSha256": eligibility["endpoints"]["candidateSha256"],
            },
        ),
    )
    caller.use("admin2")
    await audit(
        "decideNotebookShadowWaiver",
        lambda: client.post(
            f"{waivers}/{waiver.json()['id']}/decision",
            json={"decision": "approve", "note": "Reviewed the TEST scenarios at the new root."},
        ),
    )


async def test_every_mutating_route_writes_one_audit_record_and_no_answer_leaks(
    app: FastAPI,
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    """Every read, by every person, leaks nothing, and the readers do get answers."""
    audit = await _world(client, session, caller, repo)
    assert set(audit.seen) == set(AUDITED)
    paths = app.openapi()["paths"]
    assert isinstance(paths, dict)
    reads = sorted(
        (path, ops["get"]["operationId"])
        for path, ops in paths.items()
        if "get" in ops and "notebooks" in ops["get"]["tags"]
    )
    assert {o for _, o in reads} == {
        "getNotebook",
        "getNotebookVersion",
        "getNotebookPromotionGate",
        "getNotebookEvidence",
        "getNotebookKernel",
        "listGoldEquivalenceRuns",
        "listNotebookShadowWaivers",
    }
    targets = [
        ("detection", INTAKE, 2),
        ("detection", INTAKE, 3),
        ("detection", ISOLATE, 2),
        ("detection", REQUESTS, 2),
        ("detection", SILVER, 1),
        ("detection", GOLD, 1),
    ]
    seen = 0
    for who in PEOPLE:
        caller.use(who)
        for template, operation in reads:
            for capability, stem, version in targets:
                path = (
                    template.removeprefix("/api/v1")
                    .replace("{capabilityId}", capability)
                    .replace("{notebookStem}", stem)
                    .replace("{version}", str(version))
                )
                before = await outbox_count(session)
                response = await client.get(path)
                assert response.status_code < 500, (who, path, response.text)
                assert _clean(response.text) == [], (who, path)
                seen += response.status_code == 200
                if operation == "getNotebookEvidence" and response.status_code == 200:
                    assert await outbox_count(session) == before + 1
                elif operation != "getNotebookEvidence":
                    assert await outbox_count(session) == before, (who, path)
    assert seen > 100
