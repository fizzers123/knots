"""The shadow report of a ``lint`` version: its rules over PROD's content (AN-074).

The configuration pipeline adds these lines to the impact report of a ``lint`` version,
after its structural diff (``diff_report(..., extra_lines=..., shadow_coverage=...)``), as
``detection`` adds the replay of its standing rules and ``response`` the replay of its
playbook values. The content set is every content item PROD runs that a bank rule reads
(notebooks, legacy flows, action scripts):

- every flow version in PROD (``in_prod`` or ``degraded``): its notebook at the version's
  commit, a flow kind's ``capabilities/<capability>/<folder>/<stem>.ipynb`` (Silver, Gold,
  Decide, Enrich) or a legacy flow's ``flows/<id>/flow.ipynb``, item ``<flow id>``;
- every connector version in PROD of a **request notebook** (Bronze intake, Bronze
  requests, Act: the chain ``<capability>--<stem>``, ND13): the notebook at the version's
  commit (its kind's folder, else the flat path of before FT-012) or, for a baseline
  version, the release's shipped notebook (``VIBESOAR_NOTEBOOKS_BASELINE_DIR``), item
  ``<capability>--<stem>``;
- every connector version in PROD of a **product connector**: each action script of its
  definition (``connectors/<id>/actions/<name>.py``, the tests excepted) at the version's
  commit, or from the shipped baseline (``VIBESOAR_CONNECTOR_BASELINE_DIR``) for a version
  without one, item ``<connector id>.<name>``.

- every **playbook** PROD runs: the library the worker runs
  (``vibesoar_worker/playbooks/library``, located as ``connector_content.dependencies``
  does, until CF-055 makes the playbooks content), with the facts of the actions they run
  from the connector SDK's action kinds (risk floor, dry run), item ``<file stem>``.

What a bank rule could read but the report could not is **not covered**, counted in the
report's coverage with its reason, never left out silently: a chain whose id names no
notebook (``notebook_chain_unknown``), and the playbook library when this process cannot
locate it (``playbook_library_unavailable``, counted as one). Detection rules are no kind a
bank rule reads (LNT7), so they are not part of the content set.

Each item is linted with PROD's bank rules and with the candidate's
(``vibesoar_policy.config.lint.shadow``); the lines carry content ids and counts only. The
coverage records the content set's digest (kind, id and SHA-256 of every item read): at
promotion :func:`current_digest` reads the set again and the gate refuses
``impact_stale`` when it changed.

**Fail closed.** More items than ``MAX_SHADOW_ITEMS``, or an item that cannot be read from
the content repository or the shipped folders, refuses the report (:class:`LintShadowError`):
the pipeline stores no report, so the gate has none to count and stays shut. At promotion
the same refusal answers 409, so a digest that cannot be computed never passes.

**No sensitive-read audit record.** The items are code (notebook cells and scripts, which
hold no client, personal or incident data by the rules of ADR 0011, ADR 0021 and K12), and
the report keeps only their ids, hashes and counts. The computation is part of the deploy
to TEST, the refresh of the impact report or the promotion, each of which writes its own
audit record and activity entry; reading code that a person already reviewed at its own
promotion is not a read of sensitive data (NFR-06).
"""

import asyncio
import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from knots.lint import (
    ActionFacts,
    LintContext,
    YamlRefusedError,
    notebook_bytes_content,
    parse_yaml,
    playbook_content,
    script_bytes_content,
)
from knots.repository import ContentRepository, RepositoryError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk.kinds import ACTION_KINDS
from vibesoar_contracts.config import ImpactDiffLine, ShadowCoverage
from vibesoar_contracts.connector_content import CONNECTOR_IN_PROD_STATUSES
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import IN_PROD_STATUSES
from vibesoar_contracts.notebooks import (
    kind_of_stem,
    legacy_notebook_path,
    notebook_file,
    notebook_path,
)
from vibesoar_db import models as db
from vibesoar_policy.config.lint.compiled import CompiledLint
from vibesoar_policy.config.lint.shadow import (
    NotCovered,
    ShadowItem,
    ShadowTooLargeError,
    digest_of,
    shadow_report,
)
from vibesoar_policy.config.lint.vocabulary import MAX_SHADOW_ITEMS

FLOW_NOTEBOOK: Final = "flow.ipynb"
CHAIN_SEPARATOR: Final = "--"
SCRIPT: Final = re.compile(r"^actions/([a-z][a-z0-9_]{0,63})\.py$")
CHAIN_UNKNOWN: Final = "notebook_chain_unknown"
LIBRARY_UNAVAILABLE: Final = "playbook_library_unavailable"
MAX_PLAYBOOK_BYTES: Final = 256 * 1024
TOO_LARGE: Final = "lint_shadow_too_large"
UNREADABLE: Final = "lint_shadow_unreadable"


class LintShadowError(ValueError):
    """The content set cannot be read in full: ``reason`` is ``lint_shadow_too_large`` or
    ``lint_shadow_unreadable``."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Folders:
    """Where the shipped content of a baseline version is (the release's folders)."""

    connectors: Path
    notebooks: Path
    playbooks: Path | None = None
    """``None``: the library of the installed worker (``shipped_library``)."""


@dataclass
class ContentSet:
    items: list[ShadowItem] = field(default_factory=list)
    not_covered: dict[str, int] = field(default_factory=dict)
    library_missing: bool = False

    def gaps(self) -> list[NotCovered]:
        found: list[NotCovered] = []
        unknown = sum(self.not_covered.values())
        if unknown:
            found.append(NotCovered("notebook", unknown, CHAIN_UNKNOWN))
        if self.library_missing:
            found.append(NotCovered("playbook", 1, LIBRARY_UNAVAILABLE))
        return found


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _flow_path(flow: db.Flow) -> str:
    path = flow.repository_path
    return path if path.endswith(".ipynb") else path + FLOW_NOTEBOOK


def flow_items(
    repository: ContentRepository, rows: Sequence[tuple[db.Flow, str]]
) -> list[ShadowItem]:
    items: list[ShadowItem] = []
    for flow, commit in rows:
        data = repository.read_path(commit, _flow_path(flow))
        content = notebook_bytes_content(data, flow.notebook_stem)
        items.append(ShadowItem(flow.id, content, _sha256(data)))
    return items


def chain_notebook(chain: str) -> tuple[Capability, str] | None:
    """The capability and stem of a request notebook's chain ``<capability>--<stem>``, or
    ``None`` when the id names none (``vibesoar_api.notebooks.storage``, ND13)."""
    head, separator, stem = chain.partition(CHAIN_SEPARATOR)
    if not separator or kind_of_stem(stem) is None:
        return None
    try:
        return Capability(head), stem
    except ValueError:
        return None


def _read_shipped(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        msg = "no shipped notebook"
        raise RepositoryError(msg)
    try:
        return path.read_bytes()
    except OSError:
        msg = "shipped notebook unreadable"
        raise RepositoryError(msg) from None


def _notebook_at(
    repository: ContentRepository, capability: Capability, stem: str, commit: str
) -> bytes:
    try:
        return repository.read_path(commit, notebook_path(capability, stem))
    except RepositoryError:
        return repository.read_path(commit, legacy_notebook_path(capability, stem))


def notebook_items(
    repository: ContentRepository,
    folders: Folders,
    rows: Sequence[tuple[str, str | None]],
    found: ContentSet,
) -> None:
    """The request notebooks among ``rows`` (chains ``<capability>--<stem>``) into
    ``found``; a chain that names no readable notebook is counted as not covered."""
    for chain, commit in rows:
        named = chain_notebook(chain)
        if named is None:
            found.not_covered[chain] = found.not_covered.get(chain, 0) + 1
            continue
        capability, stem = named
        data = (
            _read_shipped(folders.notebooks / capability.value / notebook_file(stem))
            if commit is None
            else _notebook_at(repository, capability, stem, commit)
        )
        content = notebook_bytes_content(data, stem)
        found.items.append(ShadowItem(chain, content, _sha256(data)))


def script_items(
    repository: ContentRepository, baseline: Path, rows: Sequence[tuple[str, str | None]]
) -> list[ShadowItem]:
    """Imported here: ``connector_content`` imports ``vibesoar_api.config``, so this
    package never imports it at import time."""
    from vibesoar_api.connector_content import files as connector_files

    items: list[ShadowItem] = []
    for connector_id, commit in rows:
        found = (
            connector_files.baseline_files(baseline, connector_id)
            if commit is None
            else connector_files.read_files(repository, connector_id, commit)
        )
        for path, data in found.files.items():
            match = SCRIPT.fullmatch(path)
            if match is None or match.group(1).startswith("test_"):
                continue
            item_id = f"{connector_id}.{match.group(1)}"
            items.append(ShadowItem(item_id, script_bytes_content(data), _sha256(data)))
    return items


def action_facts() -> dict[str, ActionFacts]:
    """What a playbook rule knows of each action: its kind's risk floor and whether it has
    a dry run (as the worker's playbook loader lints its library)."""
    return {
        kind.id: ActionFacts(kind.risk_floor.value, destructive=bool(kind.dry_run_modes))
        for kind in ACTION_KINDS.values()
    }


def playbook_items(library: Path | None, found: ContentSet) -> None:
    """The library's playbooks into ``found``; a library this process cannot locate is
    counted as not covered. Imported here: ``connector_content`` imports this package."""
    from vibesoar_api.connector_content.dependencies import shipped_library

    folder = library if library is not None else shipped_library()
    if folder is None or folder.is_symlink() or not folder.is_dir():
        found.library_missing = True
        return
    context = LintContext(actions=action_facts())
    for path in sorted(folder.glob("*.yaml")):
        data = _read_shipped(path)
        if len(data) > MAX_PLAYBOOK_BYTES:
            msg = "playbook too large"
            raise RepositoryError(msg)
        try:
            document = parse_yaml(data)
        except YamlRefusedError:
            msg = "playbook not plain YAML"
            raise RepositoryError(msg) from None
        content = playbook_content(document, context)
        found.items.append(ShadowItem(path.stem, content, _sha256(data)))


async def read_content_set(
    session: AsyncSession, repository: ContentRepository, folders: Folders
) -> ContentSet:
    """Every PROD content item a bank rule reads; :class:`LintShadowError` when the set
    cannot be read in full."""
    flows = (
        await session.execute(
            select(db.Flow, db.FlowVersion.commit_sha)
            .join(db.FlowVersion, db.FlowVersion.flow_id == db.Flow.id)
            .where(db.FlowVersion.status.in_(sorted(IN_PROD_STATUSES)))
            .order_by(db.Flow.id)
            .limit(MAX_SHADOW_ITEMS + 1)
        )
    ).all()
    connectors = (
        await session.execute(
            select(db.ConnectorVersion.connector_id, db.ConnectorVersion.commit_sha)
            .where(db.ConnectorVersion.status.in_(sorted(CONNECTOR_IN_PROD_STATUSES)))
            .order_by(db.ConnectorVersion.connector_id)
            .limit(MAX_SHADOW_ITEMS + 1)
        )
    ).all()
    if len(flows) + len(connectors) > MAX_SHADOW_ITEMS:
        raise LintShadowError(TOO_LARGE)
    chains = [(c, commit) for c, commit in connectors if CHAIN_SEPARATOR in c]
    products = [(c, commit) for c, commit in connectors if CHAIN_SEPARATOR not in c]

    def read() -> ContentSet:
        found = ContentSet(flow_items(repository, [(f, commit) for f, commit in flows]))
        notebook_items(repository, folders, chains, found)
        found.items.extend(script_items(repository, folders.connectors, products))
        playbook_items(folders.playbooks, found)
        return found

    try:
        found = await asyncio.to_thread(read)
    except (RepositoryError, ValueError):
        raise LintShadowError(UNREADABLE) from None
    if len(found.items) > MAX_SHADOW_ITEMS:
        raise LintShadowError(TOO_LARGE)
    return found


async def lint_lines(
    session: AsyncSession,
    prod: CompiledLint,
    candidate: CompiledLint,
    *,
    repository: ContentRepository,
    folders: Folders,
) -> tuple[list[ImpactDiffLine], ShadowCoverage]:
    """The shadow report's lines and coverage; :class:`LintShadowError` when it cannot be
    complete."""
    found = await read_content_set(session, repository, folders)
    try:
        report = shadow_report(prod, candidate, found.items, found.gaps())
    except ShadowTooLargeError:
        raise LintShadowError(TOO_LARGE) from None
    except ValueError:
        raise LintShadowError(UNREADABLE) from None
    return report.lines(), report.coverage


async def current_digest(
    session: AsyncSession, repository: ContentRepository, folders: Folders
) -> str:
    """The digest of PROD's content set now, for the gate (``current_content_digest``)."""
    return digest_of((await read_content_set(session, repository, folders)).items)
