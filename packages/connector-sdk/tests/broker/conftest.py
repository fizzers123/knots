"""Fixtures of the broker tests: compiled definitions built from ``plan`` types (CN-011's
compiler runs in parallel), a scripted product (``httpx.MockTransport``), and a log
capture over every test that fails on a marker value.

The token, the client secret, the access token, the payload values and the entity keys
of these tests carry marker strings (:data:`MARKERS`). No log line may show one (CG16).
"""

import json
import logging
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Final

import httpx
import pytest

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import (
    ConnectorInstance,
    DeclarativeConnector,
    EgressPolicy,
    RequestBroker,
)
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.plan import (
    AuthScheme,
    AuthSpec,
    CompiledDefinition,
    ConnectorPlan,
    DryRunMode,
    Envelope,
    EventsPlan,
    FieldMapping,
    Filter,
    ForEachImplementation,
    FromMapping,
    IdempotencyCarriage,
    IdempotencyKind,
    InventoryPlan,
    Limits,
    LiteralPart,
    Method,
    Paging,
    PagingStrategy,
    Placeholder,
    PointerMapping,
    RecordMapping,
    RecordTarget,
    RequestImplementation,
    RequestParamSpec,
    RequestParamType,
    RequestSpec,
    ResponseModel,
    ResponseSpec,
    ScriptImplementation,
    SourcePlan,
    Template,
)
from vibesoar_contracts.connector_content import RequestEffect
from vibesoar_contracts.enums import Capability

TOKEN: Final = "tok-MARKERTOKEN-" + "q" * 24
"""A bearer token that is also a valid error-code slug, so a product can echo it there."""
CLIENT_SECRET: Final = "cs-MARKERSECRET-" + "w" * 20
ACCESS_TOKEN: Final = "at-MARKERACCESS-" + "e" * 30
ENTITY_KEY: Final = "laptop-marker-0412"
PAYLOAD_VALUE: Final = "MARKER-PAYLOAD-value"
MARKERS: Final = ("MARKERTOKEN", "MARKERSECRET", "MARKERACCESS", "laptop-marker", "MARKER-PAYLOAD")
"""Values that must never reach a log line (CG1, CG16)."""

BASE_URL: Final = "http://mock-world"
EGRESS: Final = EgressPolicy(["mock-world", "auth.bank.example"])
XDR_BASE: Final = "/graph/defender-xdr/v1.0/security"
MDE_BASE: Final = "/mde/api"
ODATA: Final = Envelope(items_field="value", next_link_field="@odata.nextLink")

_PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_.]*)\s*(?:\|\s*([a-z0-9_]+)\s*)?\}\}")


def tpl(source: str) -> Template:
    """``"/x/{{ a.b | segment }}"`` as a ``Template`` (a test-only parser)."""
    parts: list[LiteralPart | Placeholder] = []
    position = 0
    for match in _PLACEHOLDER.finditer(source):
        if match.start() > position:
            parts.append(LiteralPart(text=source[position : match.start()]))
        name, filter_name = match.group(1), match.group(2)
        parts.append(
            Placeholder(
                ref=tuple(name.split(".")),
                filter=Filter(filter_name) if filter_name else None,
            )
        )
        position = match.end()
    if position < len(source):
        parts.append(LiteralPart(text=source[position:]))
    return Template(parts=tuple(parts))


def pointer(path: str) -> PointerMapping:
    return PointerMapping(pointer=path)


EVENT_RECORD: Final = RecordMapping(
    target=RecordTarget.EVENT,
    fields={
        "id": pointer("/@knots.event/id"),
        "kind": pointer("/@knots.event/kind"),
        "occurredAt": pointer("/@knots.event/occurredAt"),
        "entityIds": pointer("/@knots.event/entityIds"),
        "payload": FromMapping(pointer="", drop=("/@knots.event",)),
    },
)
ENTITY_FIELDS: Final[dict[str, FieldMapping]] = {
    "entityId": pointer("/@knots.entity/entityId"),
    "kind": pointer("/@knots.entity/kind"),
    "displayName": pointer("/@knots.entity/displayName"),
    "attributes": FromMapping(pointer="", drop=("/@knots.entity",)),
}

HEALTH = RequestSpec(
    name="health",
    effect=RequestEffect.READ,
    method=Method.GET,
    path=tpl("/health"),
    response=ResponseSpec(model=ResponseModel.HEALTH_REPORT),
)


def alerts_request(**changes: object) -> RequestSpec:
    spec = RequestSpec(
        name="alerts",
        effect=RequestEffect.READ,
        method=Method.GET,
        path=tpl("/alerts_v2"),
        query={"since": tpl("{{ cursor.since | iso8601 }}"), "top": tpl("{{ page.size }}")},
        response=ResponseSpec(envelope=ODATA),
        paging=Paging(strategy=PagingStrategy.NEXT_LINK, keep=("since", "until", "skip", "top")),
    )
    return spec.model_copy(update=changes) if changes else spec


def xdr_definition(**requests: RequestSpec) -> CompiledDefinition:
    """``defender-xdr`` version 1 of ADR 0018 section 4 (today's wire profile)."""
    found = {"health": HEALTH, "alerts": alerts_request(), **requests}
    return CompiledDefinition(
        id="defender-xdr",
        product="Microsoft Defender XDR",
        capabilities=(Capability.DETECTION,),
        auth=AuthSpec(scheme=AuthScheme.BEARER, slot="api-token"),
        headers={"X-Mock-World-Tenant": tpl("{{ instance.tenant }}")},
        requests=found,
        source=SourcePlan(
            base_path=XDR_BASE,
            health="health",
            events=EventsPlan(request="alerts", record=EVENT_RECORD),
            inventory=(
                InventoryPlan(
                    request="machines",
                    record=RecordMapping(target=RecordTarget.INVENTORY_ITEM, fields=ENTITY_FIELDS),
                )
                if "machines" in found
                else None
            ),
        ),
    )


ACTION = RequestSpec(
    name="action",
    effect=RequestEffect.WRITE,
    method=Method.POST,
    path=tpl("/actions/{{ action.id | segment }}"),
    body={
        "parameters": tpl("{{ params | json }}"),
        "parametersType": tpl("{{ action.paramsType }}"),
    },
    native_dry_run_pointer="/dryRun",
    idempotency=IdempotencyCarriage(kind=IdempotencyKind.HEADER, header="Idempotency-Key"),
    response=ResponseSpec(model=ResponseModel.EXECUTION_RESULT),
)
QUERY = RequestSpec(
    name="query",
    effect=RequestEffect.READ,
    method=Method.POST,
    path=tpl("/query/{{ query.kind | segment }}"),
    body=tpl("{{ params | json }}"),
    response=ResponseSpec(
        envelope=Envelope(
            items_field="value",
            next_link_field="@odata.nextLink",
            truncated_pointer="/@knots.truncated",
        )
    ),
)
ISOLATE_ONE = RequestSpec(
    name="isolate_one",
    effect=RequestEffect.WRITE,
    method=Method.POST,
    path=tpl("/machines/{{ item | segment }}/isolate"),
    body={"Comment": tpl("{{ params.comment }}")},
)
MACHINE_ISOLATE = RequestSpec(
    name="machine_isolate",
    effect=RequestEffect.WRITE,
    method=Method.POST,
    path=tpl("/machines/{{ machineId | segment }}/isolate"),
    params={"machineId": RequestParamSpec()},
    body={"Comment": tpl("{{ params.comment }}")},
)
MACHINES_BY_NAME = RequestSpec(
    name="machines_by_name",
    effect=RequestEffect.READ,
    method=Method.GET,
    path=tpl("/machines"),
    params={"name": RequestParamSpec(type=RequestParamType.HOSTNAME)},
    query={"$filter": tpl("computerDnsName eq {{ name | odata_string }}"), "$top": tpl("2")},
    response=ResponseSpec(envelope=ODATA),
)


def endpoint_definition(
    *,
    actions: dict[str, RequestImplementation | ForEachImplementation | ScriptImplementation]
    | None = None,
    queries: dict[str, str] | None = None,
    extra: dict[str, RequestSpec] | None = None,
    limits: Limits | None = None,
) -> CompiledDefinition:
    """``defender-endpoint`` version 1 (declarative actions, ADR 0018 section 4)."""
    requests = {
        "health": HEALTH,
        "action": ACTION,
        "query": QUERY,
        "isolate_one": ISOLATE_ONE,
        "machine_isolate": MACHINE_ISOLATE,
        "machines_by_name": MACHINES_BY_NAME,
        **(extra or {}),
    }
    return CompiledDefinition(
        id="defender-endpoint",
        product="Microsoft Defender for Endpoint",
        capabilities=(Capability.DETECTION,),
        auth=AuthSpec(scheme=AuthScheme.BEARER, slot="api-token"),
        headers={"X-Mock-World-Tenant": tpl("{{ instance.tenant }}")},
        requests=requests,
        connector=ConnectorPlan(
            base_path=MDE_BASE,
            health="health",
            actions=actions
            if actions is not None
            else {
                "endpoint.isolate": RequestImplementation(
                    request="action", dry_run_mode=DryRunMode.NATIVE
                ),
                "endpoint.release_isolation": RequestImplementation(request="action"),
                "endpoint.block_ioc": RequestImplementation(
                    request="action", dry_run_mode=DryRunMode.NATIVE
                ),
            },
            queries=queries if queries is not None else {"device": "query", "alerts": "query"},
        ),
        limits=limits or Limits(),
    )


Answer = httpx.Response | Callable[[httpx.Request], httpx.Response]


class Product:
    """A scripted product: answers in order (the last one repeats) and records requests."""

    def __init__(self, *answers: Answer) -> None:
        self.answers: list[Answer] = list(answers) or [httpx.Response(200, json={})]
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        return answer(request) if callable(answer) else answer

    def bodies(self) -> list[object]:
        return [json.loads(r.content) if r.content else None for r in self.requests]


@pytest.fixture
def provider(tmp_path: Path) -> DevFileSecretsProvider:
    path = tmp_path / "secrets.json"
    path.write_text(
        json.dumps(
            {
                "defender-xdr/api-token": TOKEN,
                "defender-endpoint/api-token": TOKEN,
                "edr/client-secret": CLIENT_SECRET,
            }
        )
    )
    return DevFileSecretsProvider(path)


def instance(connector_id: str, **changes: object) -> ConnectorInstance:
    base = ConnectorInstance(
        connector_id=connector_id,
        base_url=BASE_URL,
        attributes={"tenant": "prod"},
        secret_refs={"api-token": f"{connector_id}/api-token"},
    )
    return base.model_copy(update=changes) if changes else base


def transport(
    provider: DevFileSecretsProvider, product: Product, *, retries: int = 0
) -> HttpTransport:
    async def no_sleep(_seconds: float) -> None:
        return None

    return HttpTransport(
        BASE_URL,
        provider,
        service="mock-world",
        policy=HttpPolicy(max_retries=retries),
        transport=httpx.MockTransport(product),
        sleep=no_sleep,
        egress=EGRESS,
    )


def broker(
    definition: CompiledDefinition,
    provider: DevFileSecretsProvider,
    product: Product,
    *,
    proven: frozenset[str] = frozenset(),
    read_only: bool = False,
    retries: int = 0,
    **instance_changes: object,
) -> RequestBroker:
    return RequestBroker(
        instance(definition.id, **instance_changes),
        definition,
        provider,
        transport(provider, product, retries=retries),
        proven=proven,
        read_only=read_only,
    )


def connector(
    definition: CompiledDefinition,
    provider: DevFileSecretsProvider,
    product: Product,
    *,
    proven: frozenset[str] | None = None,
    read_only: bool = False,
    retries: int = 0,
) -> DeclarativeConnector:
    """``proven`` defaults to the definition's ``query`` and ``action`` requests."""
    if proven is None:
        proven = frozenset({"query", "action"} & set(definition.requests))
    return DeclarativeConnector(
        definition,
        broker(definition, provider, product, proven=proven, read_only=read_only, retries=retries),
    )


@pytest.fixture(autouse=True)
def no_values_in_logs(caplog: pytest.LogCaptureFixture) -> Iterator[None]:
    """Fails a test whose log lines show a token, a secret, a payload value or an entity
    key (CG16). The broker's own line per call must be there for every request sent."""
    caplog.set_level(logging.DEBUG)
    yield
    lines = [record.getMessage() for record in caplog.records]
    lines += [repr(record.args) for record in caplog.records]
    leaked = sorted({marker for marker in MARKERS for line in lines if marker in line})
    assert not leaked, f"values in logs: {leaked}"
