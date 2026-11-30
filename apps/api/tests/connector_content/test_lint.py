"""AN-071: which files of a connector version the content lint reads, and its findings.

Each ``actions/<name>.py`` (never its ``test_<name>.py``, never a file elsewhere) is one
content item, bound to its own hash; a script that swallows every error is blocking."""

import httpx
from knots.lint import Severity
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content.files import ConnectorFiles
from vibesoar_api.connector_content.lint import is_action_script, script_inputs
from vibesoar_api.content_lint import engine
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.lint import LintContentKind
from vibesoar_policy.config.fence import fenced

from .conftest import Caller, Repo
from .helpers import READ_AFTER, READ_BEFORE, XDR, complete_shadow, to_test

SCRIPT = (
    b"from knots.connector import ActionContext\n\n\n"
    b"def run(ctx: ActionContext) -> dict[str, str]:\n"
    b"    try:\n        value = 1\n    except Exception:\n        value = 0\n"
    b'    return {"value": str(value)}\n'
)


def test_only_the_action_scripts_are_linted() -> None:
    """A script has no context: its lint item carries the script's own hash."""
    found = ConnectorFiles(
        "defender-endpoint",
        {
            "connector.yaml": b"id: defender-endpoint\n",
            "actions/isolate.py": SCRIPT,
            "actions/test_isolate.py": b"def test_it() -> None:\n    assert True\n",
            "actions/helpers/x.py": b"x = 1\n",
            "fixtures/a.json": b"{}",
        },
    )
    [item] = script_inputs(found)
    assert (item.kind, item.path) == (
        LintContentKind.ACTION_SCRIPT,
        "connectors/defender-endpoint/actions/isolate.py",
    )
    assert item.sha256 == engine.sha256(SCRIPT)
    assert not is_action_script("actions/test_isolate.py")
    assert not is_action_script("scenarios/isolate.py")


def test_a_script_that_swallows_an_error_is_blocking() -> None:
    [item] = script_inputs(ConnectorFiles("defender-endpoint", {"actions/isolate.py": SCRIPT}))
    found, ran = engine.run(item, None)
    assert ran is False
    assert [(f.rule_id, f.severity) for f in found] == [("KL-16", Severity.BLOCKING)]


async def test_without_the_bank_rules_the_connector_gate_refuses(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """AN-074 wired: with the ``lint`` domain down, the gate refuses by name, fail closed."""
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    number = await to_test(client, session, caller, repo, XDR)
    await complete_shadow(session, XDR, number, caller.now)
    caller.use("admin2")
    path = f"/connectors/{XDR}/versions/{number}/promotion-gate"
    allowed = (await client.get(path)).json()
    assert allowed["allowed"] is True
    with fenced({ConfigDomainId.LINT}):
        refused = (await client.get(path)).json()
        report = (await client.get(f"/connectors/{XDR}/versions/{number}/lint")).json()
    [lint] = [c for c in refused["checks"] if c["name"] == "lint"]
    assert (refused["allowed"], lint["passed"], lint["refusal"]) == (
        False,
        False,
        "lint_config_unavailable",
    )
    assert (report["available"], report["note"]) == (False, "bank_rules_unavailable")
