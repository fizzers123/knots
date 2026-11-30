"""``BrokerChannel``, server side: what a sandboxed action script may ask the broker for
(ADR 0018 CG15, K12).

A script never reaches the network. Its ``ctx.request(name, **params)`` arrives here as a
``ChannelCall`` (CN-023 carries it over the sandbox's socket). The channel:

- accepts only the request names of the script's ``uses``;
- accepts only the request's **declared** params, each a string checked against its type
  (``hostname``, ``entity_id``, ``string``), its pattern and its length before rendering;
- sends through the run's ``BrokerSession``, so a script has exactly the guardrails of a
  declarative action: read mode in a dry run, the write budget, ``testing`` dry only,
  the purity proof, egress and pinning;
- answers with the redacted first page (``items``, ``body``, ``next``), or with a code
  from the catalog. No message, no rendered path, no header, no secret ever crosses.
"""

import re
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictStr, ValidationError

from vibesoar_connector_sdk.broker.broker import BrokerSession, error_code
from vibesoar_connector_sdk.broker.refusals import BrokerRefusal
from vibesoar_connector_sdk.broker.render import Inputs
from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.errors import ConnectorError
from vibesoar_connector_sdk.plan import (
    ParamName,
    RequestParamSpec,
    RequestParamType,
    ScriptImplementation,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import RequestName

_HOSTNAME: Final = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_ENTITY_ID: Final = re.compile(r"^[a-z_]+:[^\s/]{1,250}$")
_CONTROL: Final = re.compile(r"[\x00-\x1f\x7f]")


class ChannelCall(BaseModel):
    """One call of a script: a request name and its declared params, nothing else."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    call: Literal["request"] = "request"
    name: RequestName
    params: dict[ParamName, StrictStr] = Field(default_factory=dict, max_length=20)

    def __repr__(self) -> str:
        return f"ChannelCall({self.name!r}, params={sorted(self.params)})"


class ChannelAnswer(BaseModel):
    """The redacted first page, or a code from the catalog."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    items: list[dict[str, JsonValue]] = Field(default_factory=list)
    body: JsonValue = None
    next: str | None = None
    error: str | None = None

    def __repr__(self) -> str:
        return f"ChannelAnswer(items={len(self.items)}, error={self.error!r})"


def param_allowed(spec: RequestParamSpec, value: str) -> bool:
    """A script's value for a declared param: type, pattern and length from code."""
    if not value or len(value) > spec.max_length or _CONTROL.search(value):
        return False
    if spec.type is RequestParamType.HOSTNAME and not _HOSTNAME.fullmatch(value):
        return False
    if spec.type is RequestParamType.ENTITY_ID and not _ENTITY_ID.fullmatch(value):
        return False
    return spec.pattern is None or re.fullmatch(spec.pattern, value) is not None


class BrokerChannel:
    """The server side of one script run's channel."""

    def __init__(
        self,
        session: BrokerSession,
        implementation: ScriptImplementation,
        params: ActionParams,
        *,
        base_path: str,
    ) -> None:
        if session.action_id is None:
            msg = "a channel serves one action run"
            raise ValueError(msg)
        self._session = session
        self._uses = frozenset(implementation.uses)
        self._base_path = base_path
        self._inputs = Inputs(
            params=params.model_dump(mode="json"),
            action_id=session.action_id,
            action_params_type=type(params).__name__,
        )
        self.calls = 0

    def __repr__(self) -> str:
        return f"BrokerChannel(uses={len(self._uses)}, calls={self.calls})"

    async def handle(self, raw: object) -> ChannelAnswer:
        """One call from the sandbox. Never raises: every failure is a code."""
        self.calls += 1
        try:
            call = ChannelCall.model_validate(raw)
        except ValidationError:
            return ChannelAnswer(error=BrokerRefusal.INPUT_REFUSED.value)
        if call.name not in self._uses:
            return ChannelAnswer(error=BrokerRefusal.UNKNOWN_REQUEST.value)
        broker = self._session.broker
        spec = broker.request(call.name)
        for name, value in call.params.items():
            declared = spec.params.get(name)
            if declared is None or not param_allowed(declared, value):
                return ChannelAnswer(error=BrokerRefusal.INPUT_REFUSED.value)
        inputs = Inputs(
            params=self._inputs.params,
            action_id=self._inputs.action_id,
            action_params_type=self._inputs.action_params_type,
            declared=dict(call.params),
        )
        try:
            page = await self._session.first_page(call.name, inputs, base_path=self._base_path)
        except ConnectorError as error:
            return ChannelAnswer(error=error_code(error))
        return ChannelAnswer(items=page.items, body=page.body, next=page.next_link)


__all__ = ["BrokerChannel", "ChannelAnswer", "ChannelCall", "param_allowed"]
