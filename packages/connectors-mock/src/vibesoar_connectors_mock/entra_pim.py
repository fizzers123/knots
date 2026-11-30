"""Microsoft Entra Privileged Identity Management: eligible roles and just-in-time activation."""

from datetime import timedelta

from vibesoar_connector_sdk import (
    InventoryItem,
    PermanentConnectorError,
    SecretsProvider,
)
from vibesoar_connector_sdk.kinds import pim
from vibesoar_connector_sdk.kinds.pim import ActivateRoleParams as ActivateRoleParams
from vibesoar_connector_sdk.kinds.pim import (
    DeactivateRoleParams,
    OptionalUserQuery,
    UserQuery,
)
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.base import (
    ActionOutcome,
    Clock,
    MockConnector,
    Payload,
    inventory_item,
    iso,
    json_list,
    utcnow,
)
from vibesoar_contracts.enums import Capability

ROLES: dict[str, tuple[str, str]] = {
    "security-operator": ("Security Operator", "5f2222b1-57c3-48ba-8ad5-d4759f1fde6f"),
    "security-administrator": ("Security Administrator", "194ae4cb-b126-40b2-bd5b-6091b380977d"),
    "security-reader": ("Security Reader", "5d6b6bb7-de71-4623-b4af-96380a352509"),
}
"""slug -> (display name, role definition id)."""

ELIGIBLE: dict[str, dict[str, int]] = {
    "avogel": {"security-operator": 480, "security-administrator": 120},
    "rkeller": {"security-reader": 480, "security-operator": 240},
}
"""login -> {role: max activation minutes}."""


class EntraPimMock(MockConnector):
    connector_id = "entra-pim"
    product = "Microsoft Entra Privileged Identity Management"
    capabilities = (Capability.IDENTITY,)

    def __init__(self, *, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> None:
        super().__init__(secrets=secrets, now=now)
        self.active: dict[tuple[str, str], Payload] = {}

        self._add_action(
            self._kind_spec(pim.ACTIVATE_ROLE),
            ActivateRoleParams,
            self._activate,
        )
        self._add_action(
            self._kind_spec(pim.DEACTIVATE_ROLE),
            DeactivateRoleParams,
            self._deactivate,
        )
        self._add_query("eligible_roles", UserQuery, self._q_eligible)
        self._add_query("active_assignments", OptionalUserQuery, self._q_active)

    def _inventory(self) -> list[InventoryItem]:
        return [
            inventory_item(
                f"application:entra-role-{slug}",
                name,
                {
                    "roleDefinitionId": definition,
                    "eligibleUsers": json_list(
                        login for login, roles in ELIGIBLE.items() if slug in roles
                    ),
                },
            )
            for slug, (name, definition) in ROLES.items()
        ]

    def _state(self) -> Payload:
        return {"active": {f"{u}>{r}": a for (u, r), a in sorted(self.active.items())}}

    def _activate(self, params: ActivateRoleParams, dry_run: bool) -> ActionOutcome:
        if params.role not in ROLES:
            raise self._not_found(f"role {params.role}")
        maximum = ELIGIBLE.get(params.user_id, {}).get(params.role)
        if maximum is None:
            msg = f"HTTP 403 Forbidden: {params.user_id} is not eligible for {params.role}"
            raise PermanentConnectorError(msg)
        if params.duration_minutes > maximum:
            msg = f"HTTP 400 Bad Request: {params.role} allows at most {maximum} minutes"
            raise PermanentConnectorError(msg)
        name, definition = ROLES[params.role]
        if dry_run:
            return ActionOutcome(
                f"would activate {name} for {params.user_id} for {params.duration_minutes} min"
            )
        start = self._now()
        assignment: Payload = {
            "id": f"pim-req-{len(self.active) + 1:04d}",
            "action": "selfActivate",
            "principalId": params.user_id,
            "roleDefinitionId": definition,
            "roleDisplayName": name,
            "directoryScopeId": params.directory_scope_id or "/",
            "justification": params.justification,
            "ticketInfo": {"ticketNumber": params.ticket_id, "ticketSystem": "KNOTS"},
            "status": "Provisioned",
            "startDateTime": iso(start),
            "endDateTime": iso(start + timedelta(minutes=params.duration_minutes)),
            "mfaSatisfied": True,
        }
        self.active[(params.user_id, params.role)] = assignment
        self.emit(
            self._next_event_id("pim"),
            "role.activated",
            start,
            [demo.user_id(params.user_id)],
            assignment,
        )
        return ActionOutcome(f"{name} active for {params.user_id}", assignment)

    def _deactivate(self, params: DeactivateRoleParams, dry_run: bool) -> ActionOutcome:
        key = (params.user_id, params.role)
        if key not in self.active:
            return ActionOutcome(f"{params.role} is not active for {params.user_id}")
        scope = self.active[key].get("directoryScopeId")
        if params.directory_scope_id is not None and scope not in (params.directory_scope_id, "/"):
            return ActionOutcome("no assignment with that scope")
        if dry_run:
            return ActionOutcome(f"would deactivate {params.role} for {params.user_id}")
        del self.active[key]
        return ActionOutcome(f"{params.role} deactivated for {params.user_id}")

    def _q_eligible(self, params: UserQuery) -> list[Payload]:
        return [
            {
                "role": slug,
                "roleDisplayName": ROLES[slug][0],
                "roleDefinitionId": ROLES[slug][1],
                "maxActivationMinutes": minutes,
                "requiresMfa": True,
                "requiresTicket": True,
            }
            for slug, minutes in ELIGIBLE.get(params.user_id, {}).items()
        ]

    def _q_active(self, params: OptionalUserQuery) -> list[Payload]:
        return [
            a
            for (user, _), a in self.active.items()
            if params.user_id is None or user == params.user_id
        ]
