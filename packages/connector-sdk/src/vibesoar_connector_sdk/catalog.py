"""The action catalog: every action a connector offers, with a Pydantic params model (NFR-16)."""

from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from vibesoar_connector_sdk.errors import (
    DuplicateRegistrationError,
    InvalidParamsError,
    UnknownActionError,
)
from vibesoar_contracts.actions import ActionDefinition
from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import Capability, ConnectorImplementation, RiskClass
from vibesoar_contracts.ids import ActionId, ConnectorId

if TYPE_CHECKING:
    from vibesoar_connector_sdk.kinds import ActionKind

_JSON_OBJECT: TypeAdapter[dict[str, JsonValue]] = TypeAdapter(dict[str, JsonValue])


class ActionParams(ContractModel):
    """Base class of every params model: camelCase JSON, unknown fields rejected, immutable.

    Override ``targets()`` to return the entity IDs the action touches. Its length is
    compared with the blast-radius limit of the action.
    """

    def targets(self) -> list[str]:
        return []


class NoParams(ActionParams):
    """For actions without parameters."""


class ActionSpec(BaseModel):
    """One catalog entry. ``definition()`` is the public ``ActionDefinition`` contract."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: ActionId
    connector_id: ConnectorId
    capability: Capability
    title: str = Field(min_length=1, max_length=200)
    risk_class: RiskClass
    params_model: type[ActionParams] = NoParams
    supports_dry_run: bool
    blast_radius_limit: int | None = Field(default=None, ge=1)
    timeout_seconds: float = Field(default=30.0, gt=0, le=600)

    @classmethod
    def from_kind(
        cls,
        kind: "ActionKind",
        connector_id: ConnectorId,
        *,
        risk_class: RiskClass | None = None,
        blast_radius_limit: int | None = None,
        timeout_seconds: float | None = None,
        implementation: ConnectorImplementation | None = None,
    ) -> "ActionSpec":
        """The spec of an action kind (``vibesoar_connector_sdk.kinds``) for one connector.

        Refuses a risk class below the kind's floor, a blast radius above its ceiling, a
        timeout above its ceiling, and a non-code implementation of a tier-0 kind
        (``KindViolationError``, CG10, CG19).
        """
        return kind.spec(
            connector_id,
            risk_class=risk_class,
            blast_radius_limit=blast_radius_limit,
            timeout_seconds=timeout_seconds,
            implementation=implementation,
        )

    def definition(self) -> ActionDefinition:
        schema = _JSON_OBJECT.validate_python(
            self.params_model.model_json_schema(by_alias=True, mode="validation")
        )
        return ActionDefinition(
            id=self.id,
            capability=self.capability,
            title=self.title,
            risk_class=self.risk_class,
            params_schema=schema,
            supports_dry_run=self.supports_dry_run,
            blast_radius_limit=self.blast_radius_limit,
            connector_id=self.connector_id,
        )

    def parse_params(self, raw: Mapping[str, JsonValue]) -> ActionParams:
        """Validate raw JSON params. Errors carry location and message, never the input."""
        try:
            return self.params_model.model_validate(dict(raw))
        except ValidationError as error:
            details = [
                f"{'.'.join(str(part) for part in item['loc']) or '<root>'}: {item['msg']}"
                for item in error.errors(include_input=False, include_url=False)
            ]
            raise InvalidParamsError(self.id, details) from None

    def exceeds_blast_radius(self, params: ActionParams) -> bool:
        limit = self.blast_radius_limit
        return limit is not None and len(set(params.targets())) > limit


class ActionCatalog:
    """All registered actions by ID. Action IDs are unique across connectors."""

    def __init__(self, specs: Iterable[ActionSpec] = ()) -> None:
        self._specs: dict[str, ActionSpec] = {}
        for spec in specs:
            self.register(spec)

    def register(self, spec: ActionSpec) -> None:
        if spec.id in self._specs:
            msg = f"action {spec.id} is already registered"
            raise DuplicateRegistrationError(msg)
        self._specs[spec.id] = spec

    def get(self, action_id: str) -> ActionSpec:
        try:
            return self._specs[action_id]
        except KeyError:
            msg = f"unknown action {action_id!r}"
            raise UnknownActionError(msg) from None

    def __contains__(self, action_id: object) -> bool:
        return action_id in self._specs

    def __len__(self) -> int:
        return len(self._specs)

    def specs(self) -> list[ActionSpec]:
        return [self._specs[key] for key in sorted(self._specs)]

    def definitions(self) -> list[ActionDefinition]:
        """The catalog as served by ``GET /actions``, sorted by ID."""
        return [spec.definition() for spec in self.specs()]
