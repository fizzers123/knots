"""The read shadow waiver's facts and views (AN-048, ADR 0018 K7 amendment of 2026-11-20).

The read shadow (K7) runs a Bronze candidate on the PROD instance. A version that changes
its endpoint can never fill it there: on one endpoint one of the two versions is always
refused. The user decided an audited waiver, four eyes; its rules are
``vibesoar_policy.notebooks`` (``shadow_waiver_*``), its steps ``waiver_steps``.

**The endpoint pair** (:func:`endpoints`) is what a waiver compares and binds to:

- the **API root**: the base path of the compiled block the notebook reads from (the
  ``source`` block of an intake notebook, the ``connector`` block of a requests notebook),
  the candidate's against PROD's (the version it is compared with, ``comparison_row``);
- the **instance**: the endpoint of the source's instance in the ``connectors`` version
  PROD runs (the environment's mock world before that domain's first activation, K9), and
  for the candidate the instance of the ``connectors`` version in TEST if it has one, else
  PROD's. A ``connectors`` version in TEST that cannot be verified gives no pair (fail
  closed: no waiver applies).

Each side is a canonical form hashed with SHA-256 (``EndpointPair``); the API answers and
the audit records carry the hashes and the two flags (API root changed, instance changed),
never the URL.

**The reason and the decision note** are Markdown, stored as given (the contract trims and
bounds them) and rendered with ``vibesoar_markdown.render`` (markdown-it with HTML disabled,
then nh3) for every answer; the web sanitises the HTML again. They are never logged and
never in an audit record: the record has their SHA-256.
"""

import hashlib
from collections.abc import Sequence
from typing import Final
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config_runtime.core.verify import canonical_text, sha256_hex
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.config import IN_PROD_STATUSES, ConfigDomainId, ConfigVersionStatus
from vibesoar_contracts.notebooks import (
    SHADOW_KINDS,
    SHADOW_WAIVER_KINDS,
    NotebookKind,
    ShadowWaiver,
    ShadowWaiverEndpoints,
    ShadowWaiverStatus,
)
from vibesoar_db import models as db
from vibesoar_markdown import deny_all, render
from vibesoar_policy.config.connectors.compiled import CompiledConnectors
from vibesoar_policy.config.connectors.vocabulary import MOCK_WORLD
from vibesoar_policy.config.domains import spec_for
from vibesoar_policy.config.refusals import ConfigRefusedError
from vibesoar_policy.notebooks import EndpointPair, ShadowWaiverFacts, endpoint_pair

ENV_INSTANCE: Final = f"deployment:{MOCK_WORLD}"
"""The instance before the ``connectors`` domain's first activation: the environment's
mock world (``connector_runtime.instances.env_instance``, K9)."""
NO_INSTANCE: Final = "none"
"""The ``connectors`` version has no instance of the source: it is not called."""
MAX_ROWS: Final = 50


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def api_root(compiled: CompiledDefinition | None, kind: NotebookKind) -> str | None:
    """The base path the notebook's reads start at, or ``None`` without that block."""
    if compiled is None:
        return None
    block = compiled.source if kind is NotebookKind.BRONZE_INTAKE else compiled.connector
    return None if block is None else block.base_path


def _instance_label(compiled: CompiledConnectors, source_id: str) -> str:
    found = compiled.instance(source_id)
    if found is None:
        return NO_INSTANCE
    if found.endpoint.deployment is not None:
        return f"deployment:{found.endpoint.deployment}"
    return found.endpoint.url or NO_INSTANCE


def _connectors(row: db.ConfigVersion) -> CompiledConnectors | None:
    """The version's compiled value, verified as every load verifies it: the canonical
    text of the stored value hashes to ``compiled_sha256`` (``config_runtime.core.verify``)
    and the domain's own load runs its guardrails (``spec_for``). ``None`` when either
    fails (fail closed)."""
    if row.compiled is None or row.compiled_sha256 is None:
        return None
    text = canonical_text(row.compiled)
    if sha256_hex(text) != row.compiled_sha256:
        return None
    try:
        value = spec_for(ConfigDomainId.CONNECTORS).load(text)
    except ConfigRefusedError:
        return None
    return value if isinstance(value, CompiledConnectors) else None


async def _connectors_row(
    session: AsyncSession, statuses: frozenset[ConfigVersionStatus]
) -> db.ConfigVersion | None:
    """The ``connectors`` version in PROD (``in_prod`` or ``degraded``) or in TEST: at most
    one each (the unique indexes of ``config_versions``)."""
    return await session.scalar(
        select(db.ConfigVersion)
        .where(
            db.ConfigVersion.domain == ConfigDomainId.CONNECTORS,
            db.ConfigVersion.status.in_(sorted(statuses)),
        )
        .execution_options(populate_existing=True)
    )


async def instances(session: AsyncSession, source_id: str) -> tuple[str, str] | None:
    """PROD's and the candidate's instance endpoint of ``source_id``, or ``None`` when a
    ``connectors`` version cannot be verified (fail closed). Read without the
    ``vibesoar_api.config`` package: the worker reaches this module (AN-049's scope)."""
    prod_row = await _connectors_row(session, frozenset(IN_PROD_STATUSES))
    test_row = await _connectors_row(session, frozenset({ConfigVersionStatus.IN_TEST}))
    prod = ENV_INSTANCE
    if prod_row is not None:
        compiled = _connectors(prod_row)
        if compiled is None:
            return None
        prod = _instance_label(compiled, source_id)
    candidate = prod
    if test_row is not None:
        compiled = _connectors(test_row)
        if compiled is None:
            return None
        if compiled.instance(source_id) is not None:
            candidate = _instance_label(compiled, source_id)
    return prod, candidate


async def endpoints(
    session: AsyncSession,
    kind: NotebookKind,
    source_id: str | None,
    candidate: CompiledDefinition,
    prod: CompiledDefinition | None,
) -> EndpointPair | None:
    """The pair a waiver compares, or ``None`` (no PROD version, no source, or a
    ``connectors`` version that cannot be verified): no waiver applies then."""
    if prod is None or source_id is None or kind not in SHADOW_WAIVER_KINDS:
        return None
    found = await instances(session, source_id)
    if found is None:
        return None
    prod_instance, candidate_instance = found
    return endpoint_pair(
        prod_instance=prod_instance,
        candidate_instance=candidate_instance,
        prod_api_root=api_root(prod, kind),
        candidate_api_root=api_root(candidate, kind),
    )


async def rows(session: AsyncSession, version_id: UUID) -> list[db.NotebookShadowWaiver]:
    """The version row's waivers, newest first."""
    return list(
        await session.scalars(
            select(db.NotebookShadowWaiver)
            .where(db.NotebookShadowWaiver.version_id == version_id)
            .order_by(
                db.NotebookShadowWaiver.requested_at.desc(), db.NotebookShadowWaiver.id.desc()
            )
            .limit(MAX_ROWS)
            .execution_options(populate_existing=True)
        )
    )


def facts_of(row: db.NotebookShadowWaiver) -> ShadowWaiverFacts:
    return ShadowWaiverFacts(
        waiver_id=str(row.id),
        status=ShadowWaiverStatus(row.status),
        version_row_id=str(row.version_id),
        deployed_at=row.deployed_at,
        prod_version_id=str(row.prod_version_id),
        prod_endpoint_sha256=row.prod_endpoint_sha256,
        candidate_endpoint_sha256=row.candidate_endpoint_sha256,
        requested_by=row.requested_by,
        decided_by=row.decided_by,
        decided_at=row.decided_at,
    )


def all_facts(found: Sequence[db.NotebookShadowWaiver]) -> tuple[ShadowWaiverFacts, ...]:
    return tuple(facts_of(r) for r in found)


def view(
    row: db.NotebookShadowWaiver,
    *,
    notebook_id: str,
    version: int,
    kind: NotebookKind,
    prod_version: int,
    binding: bool | None,
) -> ShadowWaiver:
    """The waiver as the routes answer it: the texts rendered sanitised (NFR-11)."""
    return ShadowWaiver(
        id=str(row.id),
        notebook_id=notebook_id,
        version=version,
        shadow_kind=SHADOW_KINDS[kind],
        prod_version=prod_version,
        endpoints=ShadowWaiverEndpoints(
            prod_sha256=row.prod_endpoint_sha256,
            candidate_sha256=row.candidate_endpoint_sha256,
            api_root_changed=row.api_root_changed,
            instance_changed=row.instance_changed,
        ),
        status=ShadowWaiverStatus(row.status),
        requested_by=row.requested_by,
        requested_at=row.requested_at,
        reason=row.reason,
        reason_html=render(row.reason, deny_all),
        decided_by=row.decided_by,
        decided_at=row.decided_at,
        decision_note=row.decision_note,
        decision_note_html=render(row.decision_note, deny_all) if row.decision_note else "",
        binding=binding,
    )


async def prod_numbers(session: AsyncSession, ids: set[UUID]) -> dict[UUID, int]:
    """The version number of each PROD row a waiver names."""
    if not ids:
        return {}
    found = await session.execute(
        select(db.ConnectorVersion.id, db.ConnectorVersion.version).where(
            db.ConnectorVersion.id.in_(sorted(ids))
        )
    )
    return {i: n for i, n in found}


__all__ = [
    "ENV_INSTANCE",
    "NO_INSTANCE",
    "all_facts",
    "api_root",
    "endpoints",
    "facts_of",
    "instances",
    "prod_numbers",
    "rows",
    "sha256",
    "view",
]
