"""The content lint of a connector version's action scripts (AN-071).

Each ``actions/<name>.py`` of the definition folder (not its ``test_<name>.py``) is one
content item: the sync stores its findings per script hash (``content_lint.store``) and the
gate reads them (``content_lint.facts.lint_facts``). A version whose files cannot be read at
its commit has no lint facts: the gate refuses ``lint_unavailable`` (fail closed).
"""

from datetime import UTC, datetime
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content.files import ConnectorFiles
from vibesoar_api.content_lint.engine import LintInput
from vibesoar_api.content_lint.facts import lint_facts
from vibesoar_contracts.lint import LintContentKind
from vibesoar_db import models as db
from vibesoar_policy.lint import LintFacts

ACTIONS: Final = "actions/"
TEST_PREFIX: Final = "test_"


def is_action_script(relative: str) -> bool:
    name = relative.removeprefix(ACTIONS)
    return (
        relative.startswith(ACTIONS)
        and "/" not in name
        and name.endswith(".py")
        and not name.startswith(TEST_PREFIX)
    )


def script_inputs(found: ConnectorFiles) -> list[LintInput]:
    return [
        LintInput(LintContentKind.ACTION_SCRIPT, found.content_path(path), data)
        for path, data in found.files.items()
        if is_action_script(path)
    ]


def version_ref(row: db.ConnectorVersion) -> str:
    return str(row.id)


async def facts_of(
    session: AsyncSession, row: db.ConnectorVersion, found: ConnectorFiles | None
) -> LintFacts:
    return await lint_facts(
        session,
        version_ref=version_ref(row),
        inputs=None if found is None else script_inputs(found),
        now=datetime.now(UTC),
    )


__all__ = ["facts_of", "is_action_script", "script_inputs", "version_ref"]
