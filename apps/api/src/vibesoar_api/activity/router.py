"""Routes ``listActivity``, ``createComment``, ``updateComment``, ``getAttachment`` and
``previewMarkdown``."""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, Response
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity import service
from vibesoar_api.activity.attachments import get_documents_accepted
from vibesoar_api.activity.policy import ActivityPolicy, get_activity_policy
from vibesoar_api.activity.ratelimit import COMMENT, PREVIEW, RateLimiter, get_rate_limiter
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_contracts.activity import (
    ATTACHMENT_MEDIA_TYPES,
    ActivityEntry,
    ActivityQuery,
    CommentCreate,
    CommentUpdate,
    MarkdownPreviewRequest,
    MarkdownPreviewResponse,
)
from vibesoar_contracts.common import Page
from vibesoar_contracts.ids import TicketId, Uuid
from vibesoar_contracts.routes import API_PREFIX


def get_now() -> datetime:
    """FastAPI dependency for the clock, so tests can move time."""
    return datetime.now(UTC)


router = APIRouter(prefix=API_PREFIX, tags=["activity"])

MENTIONS_NOT_NOTIFIED = "X-Mentions-Not-Notified"
"""Response header of ``createComment`` and ``updateComment``: how many people the
comment mentions who got no notification (they cannot read the ticket without the
mention, or the comment is a requester reply). A count only, never who."""

SessionDep = Annotated[AsyncSession, Depends(get_session, scope="function")]
PrincipalDep = Annotated[Principal, Depends(get_principal)]
PolicyDep = Annotated[ActivityPolicy, Depends(get_activity_policy)]
NowDep = Annotated[datetime, Depends(get_now)]
LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]
TicketIdPath = Annotated[TicketId, Path(alias="ticketId")]
EntryIdPath = Annotated[Uuid, Path(alias="entryId")]
AttachmentIdPath = Annotated[Uuid, Path(alias="attachmentId")]
DocumentsAcceptedDep = Annotated[bool, Depends(get_documents_accepted)]


@router.get(
    "/tickets/{ticketId}/activity",
    operation_id="listActivity",
    summary="Activity feed",
    response_model=Page[ActivityEntry],
)
async def list_activity(
    ticket_id: TicketIdPath,
    query: Annotated[ActivityQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    policy: PolicyDep,
) -> Page[ActivityEntry]:
    return await service.list_activity(session, ticket_id, query, principal, policy)


def _charge_comment(limiter: RateLimiter, principal: Principal, body: CommentCreate) -> None:
    """A comment with files counts as one comment, and its files against the byte budget."""
    limiter.check(principal.user_id, COMMENT)
    limiter.charge_bytes(principal.user_id, sum(a.size for a in body.attachments))


@router.post(
    "/tickets/{ticketId}/comments",
    operation_id="createComment",
    summary="Add a comment",
    response_model=ActivityEntry,
    status_code=201,
)
async def create_comment(
    ticket_id: TicketIdPath,
    body: CommentCreate,
    session: SessionDep,
    principal: PrincipalDep,
    policy: PolicyDep,
    now: NowDep,
    limiter: LimiterDep,
    documents_accepted: DocumentsAcceptedDep,
    response: Response,
) -> ActivityEntry:
    _charge_comment(limiter, principal, body)
    written = await service.create_comment(
        session, ticket_id, body, principal, policy, now, documents_accepted=documents_accepted
    )
    response.headers[MENTIONS_NOT_NOTIFIED] = str(written.mentions_not_notified)
    return written.entry


@router.patch(
    "/tickets/{ticketId}/comments/{entryId}",
    operation_id="updateComment",
    summary="Edit a comment within 15 minutes",
    response_model=ActivityEntry,
)
async def update_comment(
    ticket_id: TicketIdPath,
    entry_id: EntryIdPath,
    body: CommentUpdate,
    session: SessionDep,
    principal: PrincipalDep,
    policy: PolicyDep,
    now: NowDep,
    response: Response,
) -> ActivityEntry:
    written = await service.update_comment(
        session, ticket_id, entry_id, body, principal, policy, now
    )
    response.headers[MENTIONS_NOT_NOTIFIED] = str(written.mentions_not_notified)
    return written.entry


@router.get(
    "/tickets/{ticketId}/attachments/{attachmentId}",
    operation_id="getAttachment",
    summary="Download a comment's file",
    response_class=Response,
    responses={
        200: {
            "description": "The stored bytes",
            "content": {media_type: {} for media_type in ATTACHMENT_MEDIA_TYPES},
        }
    },
)
async def get_attachment(
    ticket_id: TicketIdPath,
    attachment_id: AttachmentIdPath,
    session: SessionDep,
    principal: PrincipalDep,
    policy: PolicyDep,
) -> Response:
    download = await service.read_attachment(session, ticket_id, attachment_id, principal, policy)
    return Response(content=download.content, headers=download.headers)


@router.post(
    "/markdown/preview",
    operation_id="previewMarkdown",
    summary="Render markdown as stored",
    response_model=MarkdownPreviewResponse,
)
async def preview_markdown(
    body: MarkdownPreviewRequest,
    session: SessionDep,
    principal: PrincipalDep,
    policy: PolicyDep,
    limiter: LimiterDep,
) -> MarkdownPreviewResponse:
    limiter.check(principal.user_id, PREVIEW)
    return await service.preview(session, body, principal, policy)
