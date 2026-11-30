"""What a lint waiver binds to, for each kind of version: a capability notebook, a legacy
flow, a connector definition.

A :class:`Target` is everything the waiver steps need of one version, read the way its
own gate reads it: the version row (``version_ref``), whether it is in TEST, the content
items it is made of now (``None`` when they cannot be read: fail closed), who never
approves one of its waivers (the author, the contributors, the deployer), the caller's
own four-eyes refusal from that gate, and the aggregate its audit records name.

The rights are the life cycle's own: reading the version (``*.read``), requesting with the
deploy right and the ``platform_admin`` role (as AN-048), deciding with the promotion's
four eyes.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field

from knots.repository import ContentRepository, FlowRepository
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import common as connector_common
from vibesoar_api.connector_content import lint as connector_lint
from vibesoar_api.connector_content import store as connector_store
from vibesoar_api.connector_content.lifecycle import moved_to_notebooks as connector_moved
from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.content_lint.engine import LintInput
from vibesoar_api.flows import lint as flow_lint
from vibesoar_api.flows import service as flow_service
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.notebooks import facts as notebook_facts
from vibesoar_api.notebooks import lifecycle as notebook_lifecycle
from vibesoar_api.notebooks.settings import NotebookSettings
from vibesoar_api.notebooks.storage import FlowNotebook, require
from vibesoar_contracts.connector_content import ConnectorVersionStatus
from vibesoar_contracts.enums import Capability, ErrorCode
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.lint import LintRefusal, LintSubjectKind
from vibesoar_contracts.notebooks import NotebookGateCheckName
from vibesoar_policy.connectors import ConnectorVersionFacts
from vibesoar_policy.connectors import four_eyes_check as connector_four_eyes
from vibesoar_policy.content_tests import four_eyes_check as flow_four_eyes
from vibesoar_policy.lint import four_eyes_refusal
from vibesoar_policy.model import Action
from vibesoar_policy.notebooks import lint_excluded, notebook_promotion_allowed


@dataclass(frozen=True)
class Target:
    kind: LintSubjectKind
    subject_id: str
    version: int
    version_ref: str
    in_test: bool
    inputs: tuple[LintInput, ...] | None
    excluded: frozenset[str]
    four_eyes: LintRefusal | None
    """The caller's refusal of the version's own four-eyes check, or ``None``."""
    read: Action
    deploy: Action
    promote: Action
    aggregate_type: str
    aggregate_id: str
    base: Mapping[str, JsonValue] = field(default_factory=dict)
    """Ids and hashes of the version for the audit records; never content."""


def _people(author: str, contributors: list[str], deployer: str | None) -> frozenset[str]:
    found = {author, *contributors}
    if deployer is not None:
        found.add(deployer)
    return frozenset(found)


def conflict(message: str, reason: str) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason})


async def notebook_target(
    session: AsyncSession,
    principal: Principal,
    flows: FlowApiSettings,
    content: ConnectorContentSettings,
    settings: NotebookSettings,
    capability: Capability,
    stem: str,
    number: int,
    repository: ContentRepository,
    *,
    lock: bool = False,
) -> Target:
    found = await require(session, capability, stem, lock=lock)
    row = found.version(number)
    if row.commit_sha is None:
        raise conflict("The version has no lint: it is the baseline", "not_validated")
    facts = await notebook_lifecycle.version_facts(
        session, principal, flows, content, settings, found, number, repository, strict=False
    )
    if isinstance(found, FlowNotebook):
        flow_row = found.version(number)
        in_test = flow_row.status is FlowVersionStatus.IN_TEST
        version_ref = notebook_facts.flow_version_ref(flow_row)
        notebook_sha = flow_row.notebook_sha256
        compiled: str | None = None
    else:
        request_row = found.version(number)
        in_test = request_row.status is ConnectorVersionStatus.IN_TEST
        version_ref = str(request_row.id)
        notebook_sha = request_row.content_sha256
        compiled = request_row.compiled_sha256
    at = await notebook_facts.version_files(
        repository, capability, stem, row.commit_sha, notebook_sha, compiled
    )
    inputs = notebook_facts.lint_inputs(at)
    check = notebook_promotion_allowed(principal, facts).check(NotebookGateCheckName.FOUR_EYES)
    return Target(
        kind=LintSubjectKind.NOTEBOOK,
        subject_id=found.notebook_id,
        version=number,
        version_ref=version_ref,
        in_test=in_test,
        inputs=None if inputs is None else tuple(inputs),
        excluded=lint_excluded(facts),
        four_eyes=None if check.refusal is None else four_eyes_refusal(check.refusal.value),
        read=Action.NOTEBOOK_READ,
        deploy=Action.NOTEBOOK_DEPLOY,
        promote=Action.NOTEBOOK_PROMOTE,
        aggregate_type="notebook_version",
        aggregate_id=f"{found.notebook_id}:{number}",
        base={
            "notebookId": found.notebook_id,
            "kind": found.kind.value,
            "commitSha": row.commit_sha,
            "notebookSha256": notebook_sha,
            "author": row.author_id,
        },
    )


async def flow_target(
    session: AsyncSession,
    principal: Principal,
    settings: FlowApiSettings,
    flow_id: str,
    number: int,
    repository: FlowRepository,
    *,
    mutating: bool = False,
) -> Target:
    flow = await flow_service.flow_row(session, flow_id, lock=mutating)
    if mutating:
        flow_service.moved_to_notebooks(flow)
    row = await flow_service.version_row(session, flow_id, number, lock=mutating)
    facts = await flow_service.gate_facts(session, row)
    check = flow_four_eyes(principal, facts)
    return Target(
        kind=LintSubjectKind.FLOW,
        subject_id=flow_id,
        version=number,
        version_ref=flow_lint.version_ref(row),
        in_test=row.status is FlowVersionStatus.IN_TEST,
        inputs=_tuple(await flow_lint.inputs_at(repository, settings.folder, row)),
        excluded=_people(row.author_id, list(row.contributor_ids), row.deployed_by),
        four_eyes=None if check.refusal is None else four_eyes_refusal(check.refusal.value),
        read=Action.FLOW_READ,
        deploy=Action.FLOW_DEPLOY,
        promote=Action.FLOW_PROMOTE,
        aggregate_type="flow_version",
        aggregate_id=f"{flow_id}:{number}",
        base={
            "flowId": flow_id,
            "commitSha": row.commit_sha,
            "notebookSha256": row.notebook_sha256,
            "author": row.author_id,
        },
    )


async def connector_target(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    number: int,
    repository: ContentRepository,
    *,
    mutating: bool = False,
) -> Target:
    if mutating:
        connector_moved(connector_id)
    row = await connector_store.version_row(session, connector_id, number, lock=mutating)
    if row.commit_sha is None or row.compiled_sha256 is None:
        raise conflict(
            "The version has no lint: it did not compile or is the baseline", "not_validated"
        )
    found = await connector_common.files_or_none(repository, settings, row)
    people = ConnectorVersionFacts(
        connector_id=row.connector_id,
        version=row.version,
        status=row.status,
        commit_sha=row.commit_sha,
        content_sha256=row.content_sha256,
        author_id=row.author_id,
        contributor_ids=frozenset(row.contributor_ids),
        deployed_by=row.deployed_by,
    )
    check = connector_four_eyes(principal, people)
    return Target(
        kind=LintSubjectKind.CONNECTOR,
        subject_id=connector_id,
        version=number,
        version_ref=connector_lint.version_ref(row),
        in_test=row.status is ConnectorVersionStatus.IN_TEST,
        inputs=None if found is None else tuple(connector_lint.script_inputs(found)),
        excluded=_people(row.author_id, list(row.contributor_ids), row.deployed_by),
        four_eyes=None if check.refusal is None else four_eyes_refusal(check.refusal.value),
        read=Action.CONNECTOR_READ,
        deploy=Action.CONNECTOR_DEPLOY,
        promote=Action.CONNECTOR_PROMOTE,
        aggregate_type="connector_version",
        aggregate_id=f"{connector_id}:{number}",
        base={
            "connectorId": connector_id,
            "commitSha": row.commit_sha,
            "contentSha256": row.content_sha256,
            "author": row.author_id,
        },
    )


def _tuple(items: list[LintInput] | None) -> tuple[LintInput, ...] | None:
    return None if items is None else tuple(items)
