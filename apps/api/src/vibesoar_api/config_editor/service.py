"""A proposal of the matrix editor (CF-031, ADR 0017 C2): validate, commit, sync.

1. **Who.** Only who may author configuration: the pipeline's ``config.sync`` rule (G17,
   ``platform_admin``). Deny by default.
2. **Base.** The documents were edited from ``baseCommitSha``; if the branch moved, 409
   ``stale_base`` (with ``headCommitSha``) and nothing is written.
3. **Validate first.** The domain's files at the base with the proposed documents in place
   run exactly the sync's validation (schema, compile with its guardrails, the guardrail
   sweep, the access suite against PROD's). If any check fails the answer is ``refused``
   with the checks, their schema paths and case ids, and **nothing is written**: the
   editor cannot produce a document the compiler refuses without showing where.
4. **Commit** through the writer as the signed-in person (author ``<login>@<domain>`` of
   ``VIBESOAR_FLOWS_AUTHOR_DOMAINS``, so sync maps it back), committer ``knots-api``.
5. **Sync** (CF-020's ``config.sync``, in the same transaction and under its lock): the
   commit becomes a version like any commit. A proposal never deploys or promotes.

Audit: exactly one ``config.change_proposed`` record per proposal, refused or written,
with ids, hashes, paths, reason codes and the commit message; no activity entry (no work
item, BD-001). The sync it triggers writes its own ``config.versions_synced``, as any sync
does. Requests answered 403, 404, 409, 422 or 429 write nothing.
"""

import asyncio
import hashlib
import uuid
from datetime import datetime

from knots.repository import ContentRepository, RepositoryError, author_login
from pydantic import JsonValue
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config import content, rules, service, store, validation
from vibesoar_api.config.content import DomainFiles
from vibesoar_api.config.rules import ConfigAction
from vibesoar_api.config.settings import ConfigApiSettings
from vibesoar_api.config_editor.writer import ProposalWriter, WriteRefusedError
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.config import (
    AUDIT_CHANGE_PROPOSED,
    ConfigDomainId,
    ConfigProposal,
    ConfigProposalOutcome,
    ConfigProposalResult,
    ConfigVersionRef,
)
from vibesoar_contracts.enums import ErrorCode
from vibesoar_db import models as db
from vibesoar_policy.config.domains import SuiteSet, spec_for

MAX_LOGGED_FAILURES = 20


def _unavailable() -> ApiError:
    return ApiError(503, ErrorCode.INTERNAL, "The content repository is not available")


def _invalid(reason: str) -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_FAILED, "Invalid proposal", {"reason": reason})


def document_names(domain: ConfigDomainId) -> frozenset[str]:
    """The documents a proposal may change: the domain's own (for ``rbac`` the four of the
    shipped baseline), never its access suite or any other file."""
    return frozenset(spec_for(domain).baseline_documents())


def _check_paths(domain: ConfigDomainId, body: ConfigProposal) -> None:
    prefix = content.folder(domain) + "/"
    names = document_names(domain)
    for document in body.documents:
        name = document.path.removeprefix(prefix)
        if name == document.path or name.removesuffix(".yaml") not in names:
            raise _invalid("not_a_document")


async def _prod_suites(
    repository: ContentRepository, row: db.ConfigVersion | None, domain: ConfigDomainId
) -> SuiteSet:
    """PROD's access suite, which a candidate may not shrink (as the sync reads it)."""
    if row is None or row.commit_sha is None:
        return SuiteSet(domain)
    try:
        files = await content.files_at(repository, row.domain, row.commit_sha)
    except RepositoryError:
        return SuiteSet(domain)
    if files.content_sha256 != row.content_sha256:
        return SuiteSet(domain)
    return validation.suites_or_empty(files.suites, domain)


def _author(principal: Principal, flows: FlowApiSettings) -> tuple[str, str]:
    """The git author of the signed-in person, which sync maps back to the same login."""
    domains = sorted(d.lower() for d in flows.author_domains)
    if not domains:
        raise store.conflict("Commit authors are not mapped to people", "author_unmapped")
    email = f"{principal.user_id}@{domains[0]}"
    if author_login(email, flows.author_domains) != principal.user_id:
        raise store.conflict("Your login cannot author a commit", "author_unmapped")
    name = principal.display_name if principal.display_name.isprintable() else ""
    name = name.replace("<", "").replace(">", "").strip()[:100]
    return name or principal.user_id, email


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


async def propose(
    session: AsyncSession,
    principal: Principal,
    writer: ProposalWriter,
    repository: ContentRepository,
    flows: FlowApiSettings,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    body: ConfigProposal,
    now: datetime,
) -> ConfigProposalResult:
    """Commit a proposal on the content branch and sync it.

    The sync's own advisory lock is held from the check of the base to the end of the
    sync: no other sync registers the commit in between, and the sync below cannot be
    refused with ``sync_running`` after the commit exists (advisory locks are re-entrant).
    """
    rules.require(principal, ConfigAction.SYNC, settings.owner_group)
    _check_paths(domain, body)
    author_name, author_email = _author(principal, flows)
    locked = await session.scalar(
        text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": service.SYNC_LOCK}
    )
    if not locked:
        raise store.conflict("A sync is running", "sync_running")
    try:
        head = await asyncio.to_thread(repository.head)
    except RepositoryError:
        raise _unavailable() from None
    if head != body.base_commit_sha:
        raise store.conflict(
            "The branch moved since the documents were loaded",
            "stale_base",
            headCommitSha=head,
        )
    try:
        base = await content.files_at(repository, domain, head)
    except RepositoryError:
        raise _unavailable() from None
    proposed_bytes = {d.path: d.text.encode() for d in body.documents}
    if all(base.files.get(path) == data for path, data in proposed_bytes.items()):
        raise store.conflict("The documents are unchanged", "no_change")
    proposed = DomainFiles(domain, {**base.files, **proposed_bytes})
    prod_suites = await _prod_suites(repository, await store.prod_row(session, domain), domain)
    result = await asyncio.to_thread(
        validation.validate, proposed.documents, proposed.suites, prod_suites, now, domain
    )
    await ensure_caller(session, principal)
    proposal_id = str(uuid.uuid4())
    payload: dict[str, JsonValue] = {
        "proposalId": proposal_id,
        "domain": domain.value,
        "baseCommitSha": head,
        "author": principal.user_id,
        "documents": [
            {"path": path, "sha256": _sha256(data)} for path, data in sorted(proposed_bytes.items())
        ],
        "contentSha256": proposed.content_sha256,
        "commitMessage": body.commit_message,
    }
    checks = list(result.checks)
    if not result.passed:
        _emit(
            session,
            principal,
            domain,
            payload
            | {
                "outcome": ConfigProposalOutcome.REFUSED.value,
                "failures": [
                    f.model_dump(mode="json", by_alias=True, exclude_none=True)
                    for f in result.failures()[:MAX_LOGGED_FAILURES]
                ],
            },
        )
        await session.flush()
        return ConfigProposalResult(
            id=proposal_id,
            domain=domain,
            outcome=ConfigProposalOutcome.REFUSED,
            base_commit_sha=head,
            checks=checks,
            proposed_at=now,
        )
    try:
        written = await asyncio.to_thread(
            lambda: writer.write(
                base_commit=head,
                documents=proposed_bytes,
                existing=frozenset(base.files),
                message=body.commit_message,
                author_name=author_name,
                author_email=author_email,
                proposal_id=proposal_id,
                at=now,
            )
        )
    except WriteRefusedError as refused:
        if refused.reason == "stale_base":
            raise store.conflict(
                "The branch moved since the documents were loaded",
                "stale_base",
                headCommitSha=refused.head,
            ) from None
        if refused.reason == "no_change":
            raise store.conflict("The documents are unchanged", "no_change") from None
        if refused.reason == "path_refused":
            raise _invalid("not_a_document") from None
        raise _unavailable() from None
    written_payload = payload | {"commitSha": written.commit_sha, "compiledSha256": None}
    if result.compiled is not None:
        written_payload["compiledSha256"] = result.compiled.sha256()
    if written.merge_request_iid is not None:
        _emit(
            session,
            principal,
            domain,
            written_payload
            | {
                "outcome": ConfigProposalOutcome.MERGE_REQUEST.value,
                "mergeRequestIid": written.merge_request_iid,
            },
        )
        await session.flush()
        return ConfigProposalResult(
            id=proposal_id,
            domain=domain,
            outcome=ConfigProposalOutcome.MERGE_REQUEST,
            base_commit_sha=head,
            commit_sha=written.commit_sha,
            merge_request_iid=written.merge_request_iid,
            checks=checks,
            proposed_at=now,
        )
    _emit(
        session,
        principal,
        domain,
        written_payload | {"outcome": ConfigProposalOutcome.COMMITTED.value},
    )
    await session.flush()
    synced = await service.sync(session, principal, repository, flows, settings, domain, now)
    version = _version_of(synced.registered, written.commit_sha)
    return ConfigProposalResult(
        id=proposal_id,
        domain=domain,
        outcome=ConfigProposalOutcome.COMMITTED,
        base_commit_sha=head,
        commit_sha=written.commit_sha,
        checks=checks,
        sync=synced,
        version=version,
        proposed_at=now,
    )


def _version_of(registered: list[ConfigVersionRef], commit_sha: str) -> ConfigVersionRef:
    """The registered version of ``commit_sha``. A commit on the branch that the sync did
    not register is only possible if the repository changed under the lock: the request
    fails, and the next sync registers it."""
    for ref in registered:
        if ref.commit_sha == commit_sha:
            return ref
    raise _unavailable()


def _emit(
    session: AsyncSession,
    principal: Principal,
    domain: ConfigDomainId,
    payload: dict[str, JsonValue],
) -> None:
    emit(
        session,
        event_type=AUDIT_CHANGE_PROPOSED,
        aggregate_type="config_domain",
        aggregate_id=domain.value,
        actor_id=principal.user_id,
        payload=payload,
    )
