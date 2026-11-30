"""AN-074: the ``lint`` domain in the API.

- **Owner.** The configuration's owner (``ciso-office``, role ``approver``) approves every
  change of a ``lint`` version, a narrowing too: a new rule is never promoted without that
  approval, and with it the second platform admin promotes. The gate's shadow window is
  waived; the impact report carries the rule's line and the shadow report's.
- **The shadow report's items** are read from the content repository: a flow's notebook at
  its PROD commit (a capability notebook or ``flows/<id>/flow.ipynb``), and every action
  script of a connector in PROD (its tests excepted), from the shipped baseline for a
  version without a commit. An item that cannot be read refuses the report.
- **A stale report never passes.** The report records the digest of the content set it
  read; when a PROD item changes after it, the promotion is refused (``impact_stale``)
  until the report is computed again (and the owner approves the new one).
- **Request notebooks** (Bronze, Act: the chains ``<capability>--<stem>``) are read at
  their commit or from the release's shipped folder; a chain naming no notebook is counted
  as not covered.
- **Scoped.** ``lint`` refuses only what needs it (``lint_config_unavailable``).
"""

import copy
import hashlib
import json
import uuid
from pathlib import Path

import httpx
import pytest
import yaml
from knots.repository import LocalGitRepository, RepositoryError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config import lint_impact
from vibesoar_api.config.settings import ConfigApiSettings, owner_for
from vibesoar_api.config_runtime.scope import LINT_UNAVAILABLE, SCOPED
from vibesoar_contracts.config import AccessImpact, ConfigDomainId, ImpactArea, ImpactDirection
from vibesoar_contracts.connector_content import ConnectorVersionOrigin, ConnectorVersionStatus
from vibesoar_contracts.enums import Role
from vibesoar_db import models as db
from vibesoar_policy.config.lint.compiler import baseline_documents

from .conftest import JUSTIFICATION, NOW, PROMOTION, Caller, Repo

LINT = ConfigDomainId.LINT
NOTEBOOK = {
    "cells": [
        {
            "cell_type": "code",
            "source": "import hashlib\n\nimport knots\n\nkey = hashlib.md5(b'x').hexdigest()\n",
            "metadata": {},
            "outputs": [],
        }
    ],
    "metadata": {"knots": {"name": "Asset context", "stage": "normalise"}},
    "nbformat": 4,
    "nbformat_minor": 5,
}
SCRIPT = (
    "import json\n\nfrom knots.connector import ActionContext\n\n\n"
    "def run(ctx: ActionContext) -> None:\n    ctx.result(value=json.loads('1'))\n"
)


def _with_new_rule() -> bytes:
    doc = yaml.safe_load(baseline_documents()["rules"])
    rule = copy.deepcopy(doc["rules"][0])
    rule.update(
        {
            "id": "BL-6",
            "kind": "forbidden_call",
            "title": "A script parses JSON by hand",
            "calls": ["json.loads"],
            "message": "The script parses a JSON text itself.",
            "fix": "Read the parsed value of ctx.request's answer; the broker parses it.",
        }
    )
    del rule["modules"]
    rule["bad"] = {"kind": "action_script", "cells": [SCRIPT]}
    doc["rules"].append(rule)
    return yaml.safe_dump(doc, sort_keys=False).encode()


async def _version(client: httpx.AsyncClient, number: int) -> dict[str, object]:
    found = await client.get(f"/config/lint/versions/{number}")
    assert found.status_code == 200, found.text
    version = found.json()["version"]
    assert isinstance(version, dict)
    return version


async def _impact(client: httpx.AsyncClient, number: int) -> dict[str, object]:
    found = await client.get(f"/config/lint/versions/{number}/impact")
    assert found.status_code == 200, found.text
    report = found.json()
    assert isinstance(report, dict)
    return report


async def _promote(client: httpx.AsyncClient, number: int) -> httpx.Response:
    version = await _version(client, number)
    report = await _impact(client, number)
    return await client.post(
        f"/config/lint/versions/{number}/promote-prod",
        json={
            "commitSha": version["commitSha"],
            "compiledSha256": version["compiledSha256"],
            "impactSha256": report["reportSha256"],
            "reviewedShadowEvaluationIds": [],
            "justification": PROMOTION,
            "restorePrevious": "allowed",
            "note": "reviewed the diff and the shadow report",
        },
    )


async def _deploy(client: httpx.AsyncClient, caller: Caller, repo: Repo) -> int:
    for name, data in baseline_documents().items():
        repo.write(f"config/lint/{name}.yaml", data)
    repo.commit("config/lint: version 1")
    repo.write("config/lint/rules.yaml", _with_new_rule())
    repo.commit("config/lint: BL-6, no JSON parsed by hand in a script")
    caller.use("admin1")
    synced = await client.post("/config/lint/sync")
    assert synced.status_code == 200, synced.text
    [registered] = synced.json()["registered"]
    number = int(registered["version"])
    assert registered["status"] == "validated", await _version(client, number)
    version = await _version(client, number)
    deployed = await client.post(
        f"/config/lint/versions/{number}/deploy-test",
        json={"commitSha": version["commitSha"], "justification": JUSTIFICATION, "note": "t"},
    )
    assert deployed.status_code == 200, deployed.text
    return number


def test_the_configurations_owner_owns_lint_and_it_is_scoped() -> None:
    settings = ConfigApiSettings()
    owner = owner_for(settings, LINT)
    assert (owner.group, owner.role) == (settings.owner_group, Role.APPROVER)
    assert SCOPED[LINT] == LINT_UNAVAILABLE == "lint_config_unavailable"


async def test_a_new_rule_needs_the_owner_and_carries_its_shadow_report(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    number = await _deploy(client, caller, repo)
    report = await _impact(client, number)
    impact = AccessImpact.model_validate(report)
    rule_lines = [line for line in impact.diff if line.area is ImpactArea.LINT_RULE]
    assert [(line.path, line.after, line.direction) for line in rule_lines] == [
        ("rules.BL-6", "warning", ImpactDirection.NARROWER)
    ]
    for line in impact.diff:
        if line.area is ImpactArea.LINT_SHADOW:
            assert line.before is not None
            assert line.before.isdigit()
            assert line.after is not None
            assert line.after.isdigit()
    assert (report["wider"], report["narrower"]) == (False, True)
    assert not impact.people

    caller.use("admin2")
    refused = await _promote(client, number)
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "owner_approval_missing"

    caller.use("sbrunner")
    version = await _version(client, number)
    approved = await client.post(
        f"/config/lint/versions/{number}/approve-owner",
        json={
            "compiledSha256": version["compiledSha256"],
            "impactSha256": report["reportSha256"],
            "note": "the CISO office agrees: one more rule for scripts",
        },
    )
    assert approved.status_code == 200, approved.text
    caller.use("admin2")
    promoted = await _promote(client, number)
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["status"] == "in_prod"


def _flow(flow_id: str, path: str, stem: str | None = None) -> db.Flow:
    return db.Flow(id=flow_id, repository_path=path, notebook_stem=stem)


def test_a_flows_notebook_is_read_at_its_prod_commit(repo: Repo) -> None:
    repo.write("flows/asset-context/flow.ipynb", json.dumps(NOTEBOOK).encode())
    commit = repo.commit("a flow")
    content = LocalGitRepository(repo.path, subdir="flows")
    [item] = lint_impact.flow_items(
        content, [(_flow("asset-context", "flows/asset-context/"), commit)]
    )
    assert item.item_id == "asset-context"
    assert item.content.kind.value == "legacy_flow"
    assert item.content.units


def test_an_unreadable_item_refuses_the_report(repo: Repo) -> None:
    commit = repo.commit("nothing")
    content = LocalGitRepository(repo.path, subdir="flows")
    with pytest.raises(RepositoryError):
        lint_impact.flow_items(content, [(_flow("gone", "flows/gone/"), commit)])


def test_every_action_script_of_a_connector_and_never_its_tests(repo: Repo, tmp_path: Path) -> None:
    repo.write("connectors/defender-endpoint/connector.yaml", b"id: defender-endpoint\n")
    repo.write("connectors/defender-endpoint/actions/endpoint_isolate.py", SCRIPT.encode())
    repo.write("connectors/defender-endpoint/actions/test_endpoint_isolate.py", b"x = 1\n")
    commit = repo.commit("a connector")
    baseline = tmp_path / "baseline"
    (baseline / "entra-id" / "actions").mkdir(parents=True)
    (baseline / "entra-id" / "connector.yaml").write_bytes(b"id: entra-id\n")
    (baseline / "entra-id" / "actions" / "user_disable.py").write_bytes(SCRIPT.encode())
    content = LocalGitRepository(repo.path, subdir="flows")
    items = lint_impact.script_items(
        content, baseline, [("defender-endpoint", commit), ("entra-id", None)]
    )
    assert [(i.item_id, i.content.kind.value) for i in items] == [
        ("defender-endpoint.endpoint_isolate", "action_script"),
        ("entra-id.user_disable", "action_script"),
    ]


PRODUCT = "acme-edr"
"""A fictional product connector with one action script, in PROD from the shipped folder."""


async def _product_in_prod(session: AsyncSession) -> None:
    await session.execute(text("RESET ROLE"))
    try:
        compiled = {"id": PRODUCT, "version": 1}
        digest = hashlib.sha256(json.dumps(compiled).encode()).hexdigest()
        session.add(
            db.ConnectorVersion(
                id=uuid.uuid4(),
                connector_id=PRODUCT,
                version=1,
                origin=ConnectorVersionOrigin.BASELINE,
                commit_sha=None,
                content_sha256=hashlib.sha256(b"acme-edr v1").hexdigest(),
                compiled=compiled,
                compiled_sha256=digest,
                script_hashes=[],
                schema_version=1,
                reads_changed=False,
                actions_changed=False,
                owner_approval_required=False,
                status=ConnectorVersionStatus.IN_PROD,
                author_id="knots",
                contributor_ids=[],
                committed_at=NOW,
                synced_at=NOW,
            )
        )
        await session.flush()
    finally:
        await session.execute(text("SET LOCAL ROLE app_rw"))


def _shipped(tmp_path: Path, script: str) -> Path:
    folder = tmp_path / "shipped-connectors" / PRODUCT
    (folder / "actions").mkdir(parents=True, exist_ok=True)
    (folder / "connector.yaml").write_bytes(b"id: acme-edr\n")
    (folder / "actions" / "host_isolate.py").write_text(script)
    return folder.parent


async def _approve(client: httpx.AsyncClient, caller: Caller, number: int) -> None:
    caller.use("sbrunner")
    version = await _version(client, number)
    report = await _impact(client, number)
    approved = await client.post(
        f"/config/lint/versions/{number}/approve-owner",
        json={
            "compiledSha256": version["compiledSha256"],
            "impactSha256": report["reportSha256"],
            "note": "the CISO office agrees with the shadow report as computed",
        },
    )
    assert approved.status_code == 200, approved.text


async def test_a_prod_item_changed_after_the_report_refuses_the_promotion(
    client: httpx.AsyncClient,
    caller: Caller,
    repo: Repo,
    session: AsyncSession,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await _product_in_prod(session)
    shipped = _shipped(tmp_path, SCRIPT)
    monkeypatch.setenv("VIBESOAR_CONNECTOR_BASELINE_DIR", str(shipped))
    number = await _deploy(client, caller, repo)
    report = AccessImpact.model_validate(await _impact(client, number))
    assert report.shadow_coverage is not None
    scripts = next(k for k in report.shadow_coverage.kinds if k.kind == "action_script")
    assert scripts.read >= 1
    assert scripts.not_covered == 0
    found = [line for line in report.diff if line.area is ImpactArea.LINT_SHADOW]
    assert ("content.action_script.acme-edr.host_isolate.warning", "0", "1") in {
        (line.path, line.before, line.after) for line in found
    }, "BL-6 finds json.loads in the shipped script"
    await _approve(client, caller, number)

    (shipped / PRODUCT / "actions" / "host_isolate.py").write_text(SCRIPT + "\n\nLIMIT = 1\n")
    caller.use("admin2")
    stale = await _promote(client, number)
    assert stale.status_code == 409, stale.text
    assert stale.json()["details"]["reason"] == "impact_stale"

    caller.use("admin1")
    caller.later(minutes=5)
    again = await client.post(f"/config/lint/versions/{number}/impact")
    assert again.status_code == 200, again.text
    await _approve(client, caller, number)
    caller.use("admin2")
    promoted = await _promote(client, number)
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["status"] == "in_prod"


def test_a_request_notebook_is_read_at_its_commit_or_from_the_shipped_folder(
    repo: Repo, tmp_path: Path
) -> None:
    data = json.dumps(NOTEBOOK).encode()
    repo.write("capabilities/detection/bronze/bronze-acme-edr.ipynb", data)
    commit = repo.commit("a Bronze notebook")
    shipped = tmp_path / "shipped-notebooks" / "ticketing" / "act"
    shipped.mkdir(parents=True)
    (shipped / "act-acme-edr-host-isolate.ipynb").write_bytes(data)
    folders = lint_impact.Folders(tmp_path / "none", tmp_path / "shipped-notebooks")
    found = lint_impact.ContentSet()
    lint_impact.notebook_items(
        LocalGitRepository(repo.path, subdir="flows"),
        folders,
        [
            ("detection--bronze-acme-edr", commit),
            ("ticketing--act-acme-edr-host-isolate", None),
            ("nowhere--not-a-notebook", None),
        ],
        found,
    )
    assert [i.item_id for i in found.items] == [
        "detection--bronze-acme-edr",
        "ticketing--act-acme-edr-host-isolate",
    ]
    assert [(g.kind, g.count, g.reason) for g in found.gaps()] == [
        ("notebook", 1, "notebook_chain_unknown")
    ]


PLAYBOOK_TEXT = """id: privileged-checkout
version: 1
title: Check out a privileged account
appliesTo: [incident]
inputs:
  - {name: account, title: Privileged account, type: entity_id}
steps:
  - id: checkout
    type: action
    title: Check out the account
    actionId: pam.checkout_account
    params: {accountId: "{{ inputs.account }}"}
"""


def test_the_playbooks_prod_runs_are_read_with_the_facts_of_their_actions(
    tmp_path: Path,
) -> None:
    library = tmp_path / "library"
    library.mkdir()
    (library / "privileged-checkout.yaml").write_text(PLAYBOOK_TEXT)
    found = lint_impact.ContentSet()
    lint_impact.playbook_items(library, found)
    [item] = found.items
    assert item.item_id == "privileged-checkout"
    assert item.content.kind.value == "playbook"
    facts = item.content.context.actions
    assert facts is not None
    assert facts["pam.checkout_account"].destructive is True
    assert found.gaps() == []


def test_the_shipped_library_is_read_when_no_folder_is_given() -> None:
    found = lint_impact.ContentSet()
    lint_impact.playbook_items(None, found)
    assert {i.item_id for i in found.items} >= {"ioc-block", "phishing-purge"}


def test_a_library_that_cannot_be_located_is_counted_as_not_covered(tmp_path: Path) -> None:
    found = lint_impact.ContentSet()
    lint_impact.playbook_items(tmp_path / "missing", found)
    assert found.items == []
    assert [(g.kind, g.count, g.reason) for g in found.gaps()] == [
        ("playbook", 1, "playbook_library_unavailable")
    ]


def test_a_playbook_that_is_not_plain_yaml_refuses_the_report(tmp_path: Path) -> None:
    library = tmp_path / "library"
    library.mkdir()
    (library / "anchored.yaml").write_text("a: &x 1\nb: *x\n")
    with pytest.raises(RepositoryError):
        lint_impact.playbook_items(library, lint_impact.ContentSet())
