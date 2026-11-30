"""The building blocks of action and query kinds (ADR 0018 section 3, CN-010).

An **action kind** is the contract of one action in code: id, capability, the params model
with its validators and ``targets()``, the risk floor, the blast-radius ceiling, the
dry-run modes, the writes per target and the timeout ceiling, and ``tier0``. A **query
kind** is the contract of one query: the params model and, where KNOTS code consumes the
answer, the model of one result item. No definition (content) can change a kind; it can
only raise the risk class and lower the blast radius and the timeout (CG10).
"""

from collections.abc import Iterable, Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic.alias_generators import to_camel

from vibesoar_connector_sdk.catalog import ActionParams, ActionSpec
from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.connector_content import (
    ActionKindContract,
    DryRunMode,
    QueryKindId,
    risk_rank,
)
from vibesoar_contracts.enums import Capability, ConnectorImplementation, RiskClass
from vibesoar_contracts.ids import ActionId, ConnectorId

MAX_TIMEOUT_SECONDS = 600
"""No action kind may allow more than 600 s (CG5)."""
DEFAULT_TIMEOUT_SECONDS = 30
"""Today's default timeout of an ``ActionSpec``."""
MAX_QUERY_ITEMS = 200
"""Items one query answer carries; more are cut and ``truncated`` is set (the mocks' and the
mock world's rule today)."""
TIER0_NAMESPACES = frozenset({"pam", "pim"})
"""Kinds of these namespaces are tier 0: only a code connector implements them (K3, CG19)."""
QUERY_NAMESPACES: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "active-directory": frozenset({"directory"}),
        "entra-id": frozenset({"entra"}),
        "citrix": frozenset({"citrix"}),
    }
)
"""The namespaces a definition **without actions** resolves its ambiguous query kinds in
(``user``: ``directory`` or ``entra``; ``sessions``: ``citrix`` or ``pam``), by connector
id. A Bronze requests notebook (NB-020) declares no actions until its source's Act
notebooks (NB-050); a definition with actions resolves by its actions, as before."""
ALL_DRY_RUN_MODES: tuple[DryRunMode, ...] = (DryRunMode.NATIVE, DryRunMode.PREVIEW)

Namespace = QueryKindId
"""The area of a kind: the part of an action id before the dot (``endpoint``), and the
prefix of a query kind id (``endpoint.device``)."""


def user_entity(login: str) -> str:
    """The entity id of a directory login, ``user:<login>`` (``demo.user_id`` of the mocks)."""
    return f"user:{login}"


class KindRefusal(StrEnum):
    """Why a spec or an implementation was refused against its kind (CG10, CG19)."""

    RISK_BELOW_FLOOR = "risk_below_floor"
    BLAST_RADIUS_ABOVE_CEILING = "blast_radius_above_ceiling"
    TIMEOUT_ABOVE_CEILING = "timeout_above_ceiling"
    TIER0_NOT_CODE = "tier0_not_code"
    PARAMS_MODEL_MISMATCH = "params_model_mismatch"
    UNKNOWN_KIND = "unknown_kind"


class KindViolationError(ValueError):
    """A spec or an implementation does not stay within its kind. Carries the kind id and a
    reason code, never a parameter value."""

    def __init__(self, kind_id: str, reason: KindRefusal) -> None:
        super().__init__(f"{kind_id}: {reason.value}")
        self.kind_id = kind_id
        self.reason = reason


class QueryParams(ContractModel):
    """Base class of query parameter models: camelCase, unknown fields rejected."""


class ResultItem(BaseModel):
    """One item of a query answer, as far as KNOTS code reads it (CG8).

    The fields are the ones the consumers in code read (the enrichment sections, the
    firewall gateway, JIT, UEBA, the inventory sync), with the types they expect. Every
    other field of the product passes through (``extra="allow"``). The consumers keep their
    own, stricter validation; this model is the floor every implementation must meet.
    """

    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        extra="allow",
        frozen=True,
    )


class SnakeResultItem(ResultItem):
    """A result item of a product with snake_case field names (the ServiceNow table API)."""

    model_config = ConfigDict(alias_generator=None)


class ActionKind(BaseModel):
    """The contract of one action (code). ``spec()`` builds a catalog entry within it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: ActionId
    capability: Capability
    title: str = Field(min_length=1, max_length=200)
    params_model: type[ActionParams]
    risk_floor: RiskClass
    blast_radius_ceiling: int | None = Field(default=None, ge=1)
    dry_run_modes: tuple[DryRunMode, ...] = Field(default=ALL_DRY_RUN_MODES, min_length=1)
    requires_dry_run: bool = True
    writes_per_target: int = Field(default=1, ge=1, le=100)
    timeout_ceiling_seconds: int = Field(
        default=DEFAULT_TIMEOUT_SECONDS, ge=1, le=MAX_TIMEOUT_SECONDS
    )
    tier0: bool = False

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if len(set(self.dry_run_modes)) != len(self.dry_run_modes):
            msg = "dry_run_modes must be unique"
            raise ValueError(msg)
        if self.tier0 != (self.namespace in TIER0_NAMESPACES):
            msg = f"exactly the kinds of {sorted(TIER0_NAMESPACES)} are tier 0"
            raise ValueError(msg)
        return self

    @property
    def namespace(self) -> str:
        return self.id.split(".", 1)[0]

    def contract(self) -> ActionKindContract:
        """The kind as data (``ConnectorActionDetail.kind``, the connector page)."""
        definition = self.spec("kinds").definition()
        return ActionKindContract(
            action_id=self.id,
            capability=self.capability,
            params_schema=definition.params_schema,
            risk_floor=self.risk_floor,
            blast_radius_ceiling=self.blast_radius_ceiling,
            dry_run_modes=list(self.dry_run_modes),
            requires_dry_run=self.requires_dry_run,
            writes_per_target=self.writes_per_target,
            timeout_ceiling_seconds=self.timeout_ceiling_seconds,
            tier0=self.tier0,
        )

    def check_implementation(self, implementation: ConnectorImplementation | None) -> None:
        """``None`` is a code connector. A tier-0 kind refuses every other one (CG19)."""
        if self.tier0 and implementation is not None:
            raise KindViolationError(self.id, KindRefusal.TIER0_NOT_CODE)

    def spec(
        self,
        connector_id: ConnectorId,
        *,
        risk_class: RiskClass | None = None,
        blast_radius_limit: int | None = None,
        timeout_seconds: float | None = None,
        implementation: ConnectorImplementation | None = None,
        params_model: type[ActionParams] | None = None,
    ) -> ActionSpec:
        """The catalog entry of this kind for one connector.

        Without arguments it is today's spec: the floor, the ceiling, the timeout ceiling.
        A higher risk class, a lower blast radius and a lower timeout are allowed; anything
        else raises ``KindViolationError`` (CG10). ``params_model`` lets a **code**
        connector refine ``targets()`` with a subclass whose JSON Schema is the kind's own
        (CyberArk resolves an account to its device); the contract stays the same.
        """
        self.check_implementation(implementation)
        risk = self.risk_floor if risk_class is None else risk_class
        if risk_rank(risk) < risk_rank(self.risk_floor):
            raise KindViolationError(self.id, KindRefusal.RISK_BELOW_FLOOR)
        ceiling = self.blast_radius_ceiling
        limit = ceiling if blast_radius_limit is None else blast_radius_limit
        if ceiling is not None and limit is not None and limit > ceiling:
            raise KindViolationError(self.id, KindRefusal.BLAST_RADIUS_ABOVE_CEILING)
        timeout = (
            float(self.timeout_ceiling_seconds) if timeout_seconds is None else timeout_seconds
        )
        if timeout > self.timeout_ceiling_seconds:
            raise KindViolationError(self.id, KindRefusal.TIMEOUT_ABOVE_CEILING)
        model = self.params_model if params_model is None else params_model
        if model is not self.params_model and not self._refines(model, implementation):
            raise KindViolationError(self.id, KindRefusal.PARAMS_MODEL_MISMATCH)
        return ActionSpec(
            id=self.id,
            connector_id=connector_id,
            capability=self.capability,
            title=self.title,
            risk_class=risk,
            params_model=model,
            supports_dry_run=bool(self.dry_run_modes),
            blast_radius_limit=limit,
            timeout_seconds=timeout,
        )

    def _refines(
        self, model: type[ActionParams], implementation: ConnectorImplementation | None
    ) -> bool:
        return (
            implementation is None
            and issubclass(model, self.params_model)
            and _schema(model) == _schema(self.params_model)
        )


def _schema(model: type[BaseModel]) -> dict[str, JsonValue]:
    schema: dict[str, JsonValue] = model.model_json_schema(by_alias=True, mode="validation")
    return schema


class QueryKind(BaseModel):
    """The contract of one query (code): its params model and, where KNOTS code consumes
    the answer, the model of one result item (CG8)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    namespace: Namespace
    name: QueryKindId
    """The kind as the connector answers it today (``query(kind, ...)``, ``queryKinds``)."""
    params_model: type[QueryParams]
    result_model: type[ResultItem] | None = None
    """``None``: no KNOTS code reads the items (playbooks and people only)."""
    max_items: int = Field(default=MAX_QUERY_ITEMS, ge=1, le=MAX_QUERY_ITEMS)
    """The ``truncated`` rule: at most this many items; with more, ``truncated`` is set."""
    tier0: bool = False

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.tier0 != (self.namespace in TIER0_NAMESPACES):
            msg = f"exactly the kinds of {sorted(TIER0_NAMESPACES)} are tier 0"
            raise ValueError(msg)
        return self

    @property
    def id(self) -> str:
        """``<namespace>.<name>``, for example ``endpoint.device_timeline``. The name alone is
        not unique: Active Directory and Entra ID both answer ``user``."""
        return f"{self.namespace}.{self.name}"

    def check_implementation(self, implementation: ConnectorImplementation | None) -> None:
        if self.tier0 and implementation is not None:
            raise KindViolationError(self.id, KindRefusal.TIER0_NOT_CODE)


def action_registry(kinds: Iterable[ActionKind]) -> Mapping[str, ActionKind]:
    """An immutable mapping by id. Duplicate ids are a programming error."""
    found: dict[str, ActionKind] = {}
    for kind in kinds:
        if kind.id in found:
            msg = f"action kind {kind.id} is defined twice"
            raise ValueError(msg)
        found[kind.id] = kind
    return MappingProxyType(dict(sorted(found.items())))


def query_registry(kinds: Iterable[QueryKind]) -> Mapping[str, QueryKind]:
    found: dict[str, QueryKind] = {}
    for kind in kinds:
        if kind.id in found:
            msg = f"query kind {kind.id} is defined twice"
            raise ValueError(msg)
        found[kind.id] = kind
    return MappingProxyType(dict(sorted(found.items())))
