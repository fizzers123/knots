"""The content lint of a legacy flow version (AN-071).

A version of ``flows/<id>/`` is linted as ``vs-lint check flows/<id>`` lints the folder: the
notebook with its scenarios (``scenarios/*.yaml``) and its detection rule files
(``rules/*.yaml``, compared with the parameters cell), and every rule file with the
scenarios as its tests. The sync stores the findings (``content_lint.store.record_sync``)
and the gate reads them (``content_lint.facts.lint_facts``); both read the folder here, so
their content hashes agree.

A repository that cannot list the folder (not a git repository) gives the notebook without
context: the rules that need the scenarios or the rule files are not evaluated, as the
engine decides for an unknown context.
"""

import asyncio
from datetime import UTC, datetime

from knots.repository import FlowRepository, LocalGitRepository, RepositoryError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.content_lint.engine import LintInput, sha256
from vibesoar_api.content_lint.facts import lint_facts
from vibesoar_contracts.lint import LintContentKind
from vibesoar_db import models as db
from vibesoar_policy.lint import LintFacts

NOTEBOOK = "flow.ipynb"
SCENARIOS = "scenarios"
RULES = "rules"


def version_ref(row: db.FlowVersion) -> str:
    return f"{row.flow_id}:{row.version}"


def _yaml(
    repository: LocalGitRepository, commit: str, folder: str
) -> list[tuple[str, bytes]] | None:
    """The ``*.yaml`` files directly in ``folder``, in file name order; ``None`` without
    the folder."""
    try:
        paths = repository.list_paths(commit, folder)
    except RepositoryError:
        return None
    if not paths:
        return None
    names = sorted(
        p for p in paths if p.endswith(".yaml") and "/" not in p.removeprefix(folder + "/")
    )
    return [(name, repository.read_path(commit, name)) for name in names]


def read_inputs(
    repository: FlowRepository, subdir: str, flow_id: str, commit: str, notebook: bytes
) -> list[LintInput]:
    """The lint inputs of the flow at ``commit`` (blocking: call it in a thread). Raises
    ``RepositoryError`` when a listed file cannot be read."""
    base = f"{subdir}/{flow_id}"
    path = f"{base}/{NOTEBOOK}"
    if not isinstance(repository, LocalGitRepository):
        return [LintInput(LintContentKind.LEGACY_FLOW, path, notebook)]
    scenarios = tuple(data for _, data in _yaml(repository, commit, f"{base}/{SCENARIOS}") or [])
    rules = _yaml(repository, commit, f"{base}/{RULES}")
    rule_files = None if rules is None else tuple(data for _, data in rules)
    items = [
        LintInput(
            LintContentKind.LEGACY_FLOW, path, notebook, scenarios=scenarios, rule_files=rule_files
        )
    ]
    items.extend(
        LintInput(LintContentKind.DETECTION_RULE, name, data, scenarios=scenarios)
        for name, data in rules or []
    )
    return items


async def inputs_at(
    repository: FlowRepository, subdir: str, row: db.FlowVersion
) -> list[LintInput] | None:
    """The version's lint inputs, or ``None`` when its notebook at the commit is not the
    version's (fail closed: the gate refuses ``lint_unavailable``)."""
    try:
        notebook = await asyncio.to_thread(repository.read, row.commit_sha, row.flow_id, NOTEBOOK)
        if sha256(notebook) != row.notebook_sha256:
            return None
        return await asyncio.to_thread(
            read_inputs, repository, subdir, row.flow_id, row.commit_sha, notebook
        )
    except RepositoryError:
        return None


async def facts_of(
    session: AsyncSession, repository: FlowRepository, subdir: str, row: db.FlowVersion
) -> LintFacts:
    return await lint_facts(
        session,
        version_ref=version_ref(row),
        inputs=await inputs_at(repository, subdir, row),
        now=datetime.now(UTC),
    )


__all__ = ["facts_of", "inputs_at", "read_inputs", "version_ref"]
