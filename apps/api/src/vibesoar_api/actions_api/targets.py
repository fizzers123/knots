"""Human labels for run targets (``ActionRun.targetDetails``, UX-0).

The dry-run preview lists what a run would touch; an analyst decides on "LAPTOP-ZH-0412"
or "the mailbox of J. Meier", not on an entity id. Labels come from the entity graph
within what the caller may see of it: a business role (the graph is staff data) and the
entity visibility rule (classification up to the caller's clearance, or a grant). A
hidden or unknown entity keeps its id only, so a label never confirms that it exists.

- ``label``: the entity's display name.
- ``ownerName``: for a mail, the mailbox owner (a visible user with a ``received`` edge
  to it); for a device, a visible user with an ``owns`` edge to it.
"""

from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.entities.visibility import ClassificationVisibility
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.actions import ActionRun, ActionTarget
from vibesoar_contracts.enums import EdgeKind, EntityKind
from vibesoar_contracts.ids import entity_kind_of
from vibesoar_db.models import Edge, Entity
from vibesoar_policy.classification import has_business_role

OWNER_EDGES = {EntityKind.MAIL: EdgeKind.RECEIVED, EntityKind.DEVICE: EdgeKind.OWNS}
"""Edge from the owning user to a target of this kind."""


async def _labels(
    session: AsyncSession, principal: Principal, entity_ids: Sequence[str]
) -> tuple[dict[str, str], dict[str, str]]:
    """Display names and owner names of the visible ``entity_ids``."""
    if not entity_ids or not has_business_role(principal):
        return {}, {}
    visible = ClassificationVisibility().entities(principal)
    ids = sorted(set(entity_ids))
    names = {
        entity_id: name
        for entity_id, name in await session.execute(
            select(Entity.id, Entity.display_name).where(Entity.id.in_(ids), visible)
        )
    }
    owned = [i for i in names if entity_kind_of(i) in OWNER_EDGES]
    owners: dict[str, str] = {}
    if owned:
        rows = await session.execute(
            select(Edge.to_id, Edge.kind, Entity.display_name)
            .join(Entity, Entity.id == Edge.from_id)
            .where(
                Edge.to_id.in_(owned),
                Edge.kind.in_(list(OWNER_EDGES.values())),
                Entity.kind == EntityKind.USER,
                visible,
            )
            .order_by(Edge.to_id, Entity.id)
        )
        for target, kind, name in rows:
            if OWNER_EDGES.get(EntityKind(entity_kind_of(target))) is kind:
                owners.setdefault(target, name)
    return names, owners


async def with_target_details(
    session: AsyncSession, principal: Principal, runs: Sequence[ActionRun]
) -> list[ActionRun]:
    """``runs`` with ``targetDetails`` filled for the caller."""
    names, owners = await _labels(session, principal, [t for r in runs for t in r.targets])
    return [
        run.model_copy(
            update={
                "target_details": [
                    ActionTarget(
                        entity_id=t,
                        kind=EntityKind(entity_kind_of(t)),
                        label=None if t not in names else names[t][:300],
                        owner_name=None if t not in owners else owners[t][:200],
                    )
                    for t in run.targets
                ]
            }
        )
        for run in runs
    ]
