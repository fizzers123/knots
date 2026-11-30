"""Reference data: workflows, assignment groups and SLA policies.

Any authenticated caller may read them; they hold no business data.
"""

from sqlalchemy import select

from vibesoar_api.tickets.deps import PrincipalDep, SessionDep
from vibesoar_api.tickets.routes import contract_route
from vibesoar_api.tickets.sla import policies_in_force, policy_from_row
from vibesoar_contracts.org import AssignmentGroup
from vibesoar_contracts.tickets import SlaPolicy
from vibesoar_contracts.workflows import WORKFLOWS, WorkflowDefinition
from vibesoar_db.models import AssignmentGroup as GroupRow
from vibesoar_db.models import GroupMember
from vibesoar_db.models import SlaPolicy as SlaPolicyRow


@contract_route("listWorkflows")
async def list_workflows(_: PrincipalDep) -> list[WorkflowDefinition]:
    return list(WORKFLOWS)


@contract_route("listAssignmentGroups")
async def list_assignment_groups(_: PrincipalDep, session: SessionDep) -> list[AssignmentGroup]:
    members: dict[str, list[str]] = {}
    for group_id, user_id in await session.execute(
        select(GroupMember.group_id, GroupMember.user_id).order_by(GroupMember.user_id)
    ):
        members.setdefault(group_id, []).append(user_id)
    groups = await session.scalars(select(GroupRow).order_by(GroupRow.id))
    return [
        AssignmentGroup(
            id=g.id,
            name=g.name,
            capability=g.capability,
            topic=g.topic,
            members=members.get(g.id, []),
        )
        for g in groups
    ]


@contract_route("listSlaPolicies")
async def list_sla_policies(_: PrincipalDep, session: SessionDep) -> list[SlaPolicy]:
    of_loaded_sla_version = policies_in_force()
    if of_loaded_sla_version is not None:
        return of_loaded_sla_version
    rows = await session.scalars(select(SlaPolicyRow).order_by(SlaPolicyRow.id))
    policies = (policy_from_row(r.id, r.name, r.priority, r.targets) for r in rows)
    return [p for p in policies if p is not None]
