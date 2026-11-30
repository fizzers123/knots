"""HTTP routes of insider risk cases. Paths, operation ids and models come from the contract.

Every mutating route starts with ``InsiderDep`` (503 ``insider_config_unavailable`` while no
``insider`` version is loaded, after authentication); the reads never read the domain.
"""

from typing import Annotated

from fastapi import APIRouter, Path, Query, Request, Response

from vibesoar_api.config.insider import InsiderDep
from vibesoar_api.insider_cases import follow, service
from vibesoar_api.insider_cases.subject_key import SubjectKeysDep
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.common import Page
from vibesoar_contracts.ids import Uuid
from vibesoar_contracts.insider import (
    CaseDecision,
    CaseSubject,
    CollectionRequest,
    CollectionRequestCreate,
    InsiderActivityEntry,
    InsiderActivityQuery,
    InsiderCase,
    InsiderCaseCreate,
    InsiderCaseEvidence,
    InsiderCaseId,
    InsiderCaseRaiseCreate,
    InsiderClosure,
    InsiderCommentCreate,
    InsiderExtension,
    InsiderExtensionCreate,
    InsiderReferral,
    RevealDecision,
    RevealRequest,
    RevealRequestCreate,
    StartApproval,
    StartApprovalDecision,
    TicketStub,
)
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

CaseIdPath = Annotated[InsiderCaseId, Path(alias="ticketId")]
RevealIdPath = Annotated[Uuid, Path(alias="revealId")]
CollectionIdPath = Annotated[Uuid, Path(alias="collectionId")]
ExtensionIdPath = Annotated[Uuid, Path(alias="extensionId")]
StartApprovalIdPath = Annotated[Uuid, Path(alias="approvalId")]
AttachmentIdPath = Annotated[Uuid, Path(alias="attachmentId")]


@contract_route(router, "openInsiderCase")
async def open_insider_case(
    insider: InsiderDep,
    body: InsiderCaseCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    keys: SubjectKeysDep,
) -> InsiderCase:
    return await service.open_case(session, principal, body, now, insider, keys)


@contract_route(router, "getInsiderCase")
async def get_insider_case(
    case_id: CaseIdPath, request: Request, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> InsiderCase:
    return await service.get_case(session, principal, case_id, now, request)


@contract_route(router, "getInsiderCaseStub")
async def get_insider_case_stub(
    case_id: CaseIdPath, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> TicketStub:
    return await service.get_stub(session, principal, case_id, now)


@contract_route(router, "startInsiderCaseInvestigation")
async def start_insider_case_investigation(
    insider: InsiderDep,
    case_id: CaseIdPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> InsiderCase:
    del insider
    return await service.start_investigation(session, principal, case_id, now)


@contract_route(router, "referInsiderCase")
async def refer_insider_case(
    insider: InsiderDep,
    case_id: CaseIdPath,
    body: InsiderReferral,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> InsiderCase:
    del insider
    return await service.refer(session, principal, case_id, body, now)


@contract_route(router, "closeInsiderCase")
async def close_insider_case(
    insider: InsiderDep,
    case_id: CaseIdPath,
    body: InsiderClosure,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> InsiderCase:
    return await service.close(session, principal, case_id, body, now, insider)


@contract_route(router, "raiseInsiderCaseClassification")
async def raise_insider_case_classification(
    insider: InsiderDep,
    case_id: CaseIdPath,
    body: InsiderCaseRaiseCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> InsiderCase:
    del insider
    return await follow.raise_case(session, principal, case_id, body, now)


@contract_route(router, "listInsiderCaseActivity")
async def list_insider_case_activity(
    case_id: CaseIdPath,
    query: Annotated[InsiderActivityQuery, Query()],
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> Page[InsiderActivityEntry]:
    return await service.activity(session, principal, case_id, query, now, request)


@contract_route(router, "addInsiderCaseComment")
async def add_insider_case_comment(
    insider: InsiderDep,
    case_id: CaseIdPath,
    body: InsiderCommentCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> InsiderActivityEntry:
    del insider
    return await service.comment(session, principal, case_id, body, now)


@contract_route(router, "getInsiderCaseEvidence")
async def get_insider_case_evidence(
    case_id: CaseIdPath, request: Request, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> InsiderCaseEvidence:
    return await service.evidence(session, principal, case_id, now, request)


@contract_route(router, "downloadInsiderCaseFile")
async def download_insider_case_file(
    case_id: CaseIdPath,
    attachment_id: AttachmentIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> Response:
    """AN-061: a case file for a holder of a running reveal of the owning team; every
    download is one ``insider.file_read`` audit record and one activity entry."""
    return await service.download_file(session, principal, case_id, attachment_id, now, request)


@contract_route(router, "requestSubjectReveal")
async def request_subject_reveal(
    insider: InsiderDep,
    case_id: CaseIdPath,
    body: RevealRequestCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> RevealRequest:
    return await service.request_reveal(session, principal, case_id, body, now, insider)


@contract_route(router, "decideSubjectReveal")
async def decide_subject_reveal(
    insider: InsiderDep,
    case_id: CaseIdPath,
    reveal_id: RevealIdPath,
    body: RevealDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> RevealRequest:
    del insider
    return await service.decide_reveal(session, principal, case_id, reveal_id, body, now)


@contract_route(router, "getCaseSubject")
async def get_case_subject(
    case_id: CaseIdPath, request: Request, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> CaseSubject:
    return await service.subject(session, principal, case_id, now, request)


@contract_route(router, "requestCollection")
async def request_collection(
    insider: InsiderDep,
    case_id: CaseIdPath,
    body: CollectionRequestCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> CollectionRequest:
    return await service.request_collection(session, principal, case_id, body, now, insider)


@contract_route(router, "decideCollection")
async def decide_collection(
    insider: InsiderDep,
    case_id: CaseIdPath,
    collection_id: CollectionIdPath,
    body: CaseDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> CollectionRequest:
    return await service.decide_collection(
        session, principal, case_id, collection_id, body, now, insider
    )


@contract_route(router, "requestInsiderExtension")
async def request_insider_extension(
    insider: InsiderDep,
    case_id: CaseIdPath,
    body: InsiderExtensionCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> InsiderExtension:
    return await service.request_extension(session, principal, case_id, body, now, insider)


@contract_route(router, "extendInsiderCase")
async def extend_insider_case(
    insider: InsiderDep,
    case_id: CaseIdPath,
    extension_id: ExtensionIdPath,
    body: CaseDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> InsiderExtension:
    return await service.decide_extension(
        session, principal, case_id, extension_id, body, now, insider
    )


@contract_route(router, "requestInsiderStartApproval")
async def request_insider_start_approval(
    insider: InsiderDep,
    case_id: CaseIdPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> StartApproval:
    del insider
    return await service.request_start_approval(session, principal, case_id, now)


@contract_route(router, "decideInsiderStartApproval")
async def decide_insider_start_approval(
    insider: InsiderDep,
    case_id: CaseIdPath,
    approval_id: StartApprovalIdPath,
    body: StartApprovalDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> StartApproval:
    del insider
    return await service.decide_start_approval(session, principal, case_id, approval_id, body, now)
