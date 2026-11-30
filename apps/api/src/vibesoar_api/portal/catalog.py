"""The entitlement catalog of the staff portal (data, not code).

Two kinds of entitlement (``vibesoar_contracts.portal.EntitlementKind``):

- **Application roles** of inventory services (``services``, KN-012). A role is listed
  only while its service exists in the inventory; the service's responsible person
  (``services.owner_id``) is the service owner who approves the second step.
- **Directory groups** of the identity module (``vibesoar_api.identity.store``). A group
  is listed only while it exists in the entity graph and has an owner (its provenance
  ``business_owner_id``); that owner approves the second step.

Segregation of duties is declared here (``sod_conflicts_with``) and applied in both
directions. Add an entitlement or a conflict here, not in the services.
"""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.identity.store import load_groups
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.portal import Entitlement, EntitlementKind
from vibesoar_db.models import Service as ServiceRow


@dataclass(frozen=True)
class CatalogEntry:
    id: str
    kind: EntitlementKind
    risk_class: RiskClass
    name: str = ""
    """Application roles only; a directory group shows its directory name."""
    description: str = ""
    service_id: str | None = None
    group_id: str | None = None
    sod_conflicts_with: tuple[str, ...] = ()


_ROLE = EntitlementKind.APPLICATION_ROLE
_GROUP = EntitlementKind.DIRECTORY_GROUP

PAYMENTS_HUB = "AA-1301"
FINANCE_FILES = "AA-1107"

ENTRIES: tuple[CatalogEntry, ...] = (
    CatalogEntry(
        "payments-entry",
        _ROLE,
        RiskClass.HIGH,
        name="Payments Hub: enter payments",
        description="Capture outgoing payments for release.",
        service_id=PAYMENTS_HUB,
        sod_conflicts_with=("payments-release",),
    ),
    CatalogEntry(
        "payments-release",
        _ROLE,
        RiskClass.HIGH,
        name="Payments Hub: release payments",
        description="Second signature on outgoing payments.",
        service_id=PAYMENTS_HUB,
        sod_conflicts_with=("payments-entry",),
    ),
    CatalogEntry(
        "payments-viewer",
        _ROLE,
        RiskClass.LOW,
        name="Payments Hub: read only",
        description="View payments and their status.",
        service_id=PAYMENTS_HUB,
    ),
    CatalogEntry(
        "finance-files-archive-read",
        _ROLE,
        RiskClass.MEDIUM,
        name="Finance file service: archive read",
        description="Read the closed accounting periods.",
        service_id=FINANCE_FILES,
    ),
    CatalogEntry("gg-zh-office-users", _GROUP, RiskClass.LOW, group_id="gg-zh-office-users"),
    CatalogEntry("gg-zh-finance", _GROUP, RiskClass.MEDIUM, group_id="gg-zh-finance"),
    CatalogEntry(
        "gg-fs-zh01-finance-rw",
        _GROUP,
        RiskClass.MEDIUM,
        service_id=FINANCE_FILES,
        group_id="gg-fs-zh01-finance-rw",
    ),
    CatalogEntry(
        "gg-zh-client-advisory",
        _GROUP,
        RiskClass.MEDIUM,
        group_id="gg-zh-client-advisory",
        sod_conflicts_with=("payments-release",),
    ),
    CatalogEntry("gg-zh-soc", _GROUP, RiskClass.HIGH, group_id="gg-zh-soc"),
    CatalogEntry(
        "gg-zh-network-security", _GROUP, RiskClass.HIGH, group_id="gg-zh-network-security"
    ),
)

BY_ID: dict[str, CatalogEntry] = {e.id: e for e in ENTRIES}


def _conflicts() -> dict[str, tuple[str, ...]]:
    """``sod_conflicts_with`` in both directions, sorted."""
    pairs: dict[str, set[str]] = {e.id: set(e.sod_conflicts_with) for e in ENTRIES}
    for entry in ENTRIES:
        for other in entry.sod_conflicts_with:
            pairs[other].add(entry.id)
    return {key: tuple(sorted(value)) for key, value in pairs.items()}


CONFLICTS: dict[str, tuple[str, ...]] = _conflicts()
"""Entitlement id to every entitlement nobody may hold together with it."""


@dataclass(frozen=True)
class Resolved:
    """A catalog entry that is requestable now, with its owner."""

    entry: CatalogEntry
    entitlement: Entitlement
    owner_id: str
    technical_owner_group_id: str | None = None


async def resolve(session: AsyncSession, ids: list[str] | None = None) -> dict[str, Resolved]:
    """The requestable entitlements (all, or the given ids that exist in the catalog).

    An entry whose service or group is missing, or has no owner, is not requestable.
    """
    entries = [e for e in ENTRIES if ids is None or e.id in ids]
    service_ids = sorted({e.service_id for e in entries if e.service_id is not None})
    services: dict[str, ServiceRow] = {}
    if service_ids:
        rows = await session.scalars(select(ServiceRow).where(ServiceRow.id.in_(service_ids)))
        services = {row.id: row for row in rows}
    group_ids = sorted({e.group_id for e in entries if e.group_id is not None})
    groups = await load_groups(session, group_ids) if group_ids else {}

    found: dict[str, Resolved] = {}
    for entry in entries:
        service = services.get(entry.service_id) if entry.service_id is not None else None
        if entry.kind is EntitlementKind.APPLICATION_ROLE:
            if service is None:
                continue
            owner: str | None = service.owner_id
            name = entry.name
            technical: str | None = None
        else:
            group = groups.get(entry.group_id or "")
            if group is None:
                continue
            owner = group.owner_id
            name = group.display_name
            technical = group.technical_owner_group_id
        if owner is None:
            continue
        found[entry.id] = Resolved(
            entry=entry,
            entitlement=Entitlement(
                id=entry.id,
                name=name[:200],
                description=entry.description,
                kind=entry.kind,
                service_id=entry.service_id,
                group_id=entry.group_id,
                risk_class=entry.risk_class,
                sod_conflicts_with=list(CONFLICTS.get(entry.id, ())),
            ),
            owner_id=owner,
            technical_owner_group_id=technical,
        )
    return found
