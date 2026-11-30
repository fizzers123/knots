"""Routing of portal items: team, priority and approvers are set here, never by the
requester (ADR 0012). Classification is always ``internal``: an ``employee`` is held at
internal clearance and must keep seeing their own item.

Access requests are approved by the line manager of the person the access is for
(``users.manager_id``), then by the entitlement's owner (service owner or group owner).
Nobody approves a request they raised or that is for them, and one person never fills
both steps (``vibesoar_policy.four_eyes.ROUTED_REQUIREMENTS``). When the line manager is
the requester (a manager asking for a team member) or the owner, the step goes up the
management chain. An approver must be an active user who can decide in the portal
(``employee``) or is an ``approver``. The roles are the directory's, kept in step with
the IdP by every validated ID token (LV-040 RR-3); roles the IdP has not confirmed for
``STANDING_ROLES_MAX_UNCONFIRMED`` count as ``employee`` only (``standing_roles``).
"""

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.enums import Classification, ErrorCode, Priority, RiskClass, Role
from vibesoar_contracts.inventory import Environment
from vibesoar_contracts.portal import AffectedItem, SecurityReportCategory
from vibesoar_db.models import User as UserRow
from vibesoar_policy.roles import standing_roles

SOC_L1 = "soc-l1"
NETWORK_SECURITY = "network-security"
IAM = "iam"
CLASSIFICATION = Classification.INTERNAL
MAX_CHAIN = 5
DECIDING_ROLES = frozenset({Role.EMPLOYEE.value, Role.APPROVER.value})

_REPORT_PRIORITY: dict[SecurityReportCategory, Priority] = {
    SecurityReportCategory.PHISHING_MAIL: Priority.MEDIUM,
    SecurityReportCategory.SUSPICIOUS_CALL: Priority.LOW,
    SecurityReportCategory.MALWARE: Priority.HIGH,
    SecurityReportCategory.LOST_DEVICE: Priority.HIGH,
    SecurityReportCategory.LOST_BADGE: Priority.MEDIUM,
    SecurityReportCategory.ACCOUNT_COMPROMISE: Priority.HIGH,
    SecurityReportCategory.DATA_LEAK: Priority.HIGH,
    SecurityReportCategory.OTHER: Priority.LOW,
}
_SENSITIVE = frozenset({AffectedItem.CLIENT_DATA, AffectedItem.PAYMENTS})
_ORDER = (Priority.LOW, Priority.MEDIUM, Priority.HIGH)


def report_priority(
    category: SecurityReportCategory, affected: tuple[AffectedItem, ...]
) -> Priority:
    """By category; client data or payments affected raise it one level (never critical:
    triage decides that)."""
    base = _REPORT_PRIORITY[category]
    if _SENSITIVE & set(affected):
        return _ORDER[min(_ORDER.index(base) + 1, len(_ORDER) - 1)]
    return base


def access_priority(risk: RiskClass) -> Priority:
    if risk is RiskClass.LOW:
        return Priority.LOW
    if risk is RiskClass.MEDIUM:
        return Priority.MEDIUM
    return Priority.HIGH


def firewall_priority(environment: Environment) -> Priority:
    return Priority.MEDIUM if environment is Environment.PROD else Priority.LOW


@dataclass(frozen=True)
class Person:
    id: str
    display_name: str
    manager_id: str | None
    roles: frozenset[str]
    active: bool


async def person(session: AsyncSession, user_id: str) -> Person | None:
    row = await session.scalar(select(UserRow).where(UserRow.id == user_id))
    if row is None:
        return None
    return Person(
        id=row.id,
        display_name=row.display_name,
        manager_id=row.manager_id,
        roles=standing_roles(row.roles, row.roles_synced_at, datetime.now(UTC)),
        active=row.active,
    )


def _not_for(field: str) -> ApiError:
    """One answer for unknown, inactive and unrelated people: nothing to enumerate."""
    return ApiError(
        422,
        ErrorCode.VALIDATION_FAILED,
        "You can request access only for yourself or the people you manage",
        {"field": field, "reason": "not_requestable_for"},
    )


async def beneficiary(session: AsyncSession, caller_id: str, for_user_id: str) -> Person:
    """The person access is requested for: the caller, or a person whose line manager
    the caller is (``users.manager_id``). Anyone else answers the same ``422``."""
    target = await person(session, for_user_id)
    if target is None or not target.active:
        raise _not_for("forUserId")
    if target.id == caller_id or target.manager_id == caller_id:
        return target
    raise _not_for("forUserId")


def _no_approver(reason: str, message: str) -> ApiError:
    return ApiError(
        422, ErrorCode.VALIDATION_FAILED, message, {"field": "entitlementId", "reason": reason}
    )


def _can_decide(candidate: Person | None) -> bool:
    return candidate is not None and candidate.active and bool(candidate.roles & DECIDING_ROLES)


async def approvers(
    session: AsyncSession, *, requester_id: str, target: Person, owner_id: str
) -> tuple[str, str]:
    """(line manager step, owner step), or ``422`` when no eligible person exists."""
    parties = {requester_id, target.id}
    owner = await person(session, owner_id)
    if owner_id in parties or not _can_decide(owner):
        raise _no_approver("no_service_owner", "This entitlement cannot be approved for you")
    excluded = parties | {owner_id}
    candidate_id = target.manager_id
    seen: set[str] = set()
    for _ in range(MAX_CHAIN):
        if candidate_id is None or candidate_id in seen:
            break
        seen.add(candidate_id)
        candidate = await person(session, candidate_id)
        if candidate is None:
            break
        if candidate_id not in excluded and _can_decide(candidate):
            return candidate_id, owner_id
        candidate_id = candidate.manager_id
    raise _no_approver("no_line_manager", "No line manager can approve this request")
