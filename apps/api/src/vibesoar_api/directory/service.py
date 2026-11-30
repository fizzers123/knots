"""Active people of the directory cache by ID and display name, and direct reports.

``listUsers`` is for staff (a business role, ``vibesoar_policy.has_business_role``):
the people pickers and the display names of assignees. A portal-only caller
(``employee``) and ``platform_admin`` without a business role answer 403; an employee
gets only their direct reports, through ``getMe``. Names and IDs only: no roles, teams
or managers, so the directory cannot be used to map who may approve what.
"""

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.org import UserQuery, UserSummary
from vibesoar_db.models import GroupMember
from vibesoar_db.models import User as UserRow
from vibesoar_policy.classification import has_business_role

MAX_DIRECT_REPORTS = 200


def _like(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


async def list_users(
    session: AsyncSession, principal: Principal, query: UserQuery
) -> tuple[list[UserSummary], str | None]:
    if not has_business_role(principal):
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})
    stmt = select(UserRow.id, UserRow.display_name).where(UserRow.active.is_(True))
    if query.q is not None:
        pattern = _like(query.q)
        stmt = stmt.where(
            or_(
                UserRow.id.ilike(pattern, escape="\\"),
                UserRow.display_name.ilike(pattern, escape="\\"),
            )
        )
    if query.group_id is not None:
        stmt = stmt.where(
            UserRow.id.in_(
                select(GroupMember.user_id).where(GroupMember.group_id == query.group_id)
            )
        )
    if query.cursor is not None:
        stmt = stmt.where(UserRow.id > query.cursor)
    rows = (await session.execute(stmt.order_by(UserRow.id).limit(query.limit + 1))).all()
    items = [UserSummary(id=row.id, display_name=row.display_name) for row in rows]
    page = items[: query.limit]
    following = page[-1].id if len(items) > query.limit else None
    return page, following


async def direct_reports(session: AsyncSession, user_id: str) -> list[UserSummary]:
    """Active people whose line manager ``user_id`` is (``users.manager_id``)."""
    rows = await session.execute(
        select(UserRow.id, UserRow.display_name)
        .where(UserRow.manager_id == user_id, UserRow.active.is_(True))
        .order_by(UserRow.display_name, UserRow.id)
        .limit(MAX_DIRECT_REPORTS)
    )
    return [UserSummary(id=row.id, display_name=row.display_name) for row in rows]
