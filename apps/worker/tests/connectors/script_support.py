"""Helpers of the script tests: the template definition with a script of the test's choice,
a scripted product (``httpx.MockTransport``) behind a real broker, and one script run."""

import json
import platform
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import httpx
from knots.sandbox import MIN_RUN_LANDLOCK_ABI, landlock_abi

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import ConnectorInstance, EgressPolicy, RequestBroker
from vibesoar_connector_sdk.content.folder import DefinitionFolder, read_folder
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.kinds import action_kind
from vibesoar_connector_sdk.kinds.endpoint import IsolateParams
from vibesoar_connector_sdk.models import ExecutionResult
from vibesoar_connector_sdk.plan import CompiledDefinition, ScriptImplementation
from vibesoar_worker.connectors.scripts import SandboxScriptRunner, ScriptSettings

ROOT: Final = Path(__file__).resolve().parents[4]
TEMPLATE: Final = ROOT / "infra" / "notebooks" / "template" / "connectors" / "defender-endpoint"
SCRIPT: Final = "actions/endpoint_isolate.py"
TEST: Final = "actions/test_endpoint_isolate.py"
BASE_URL: Final = "http://mock-world"
BASE_PATH: Final = "/mde/api"
LAPTOP: Final = "device:laptop-zh-0412"
MACHINE: Final = "4f2a9c0d1e8b7a6f5c4d3e2f1a0b9c8d7e6f5a4b"
TOKEN: Final = "tok-MARKERTOKEN-" + "q" * 24
MARKER: Final = "MARKER-PAYLOAD-value"


def sandbox_available() -> bool:
    return (
        sys.platform == "linux"
        and platform.machine() in ("x86_64", "AMD64")
        and landlock_abi() >= MIN_RUN_LANDLOCK_ABI
    )


def template_files() -> dict[str, bytes]:
    return {
        path.relative_to(TEMPLATE).as_posix(): path.read_bytes()
        for path in sorted(TEMPLATE.rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts
    }


def definition(
    script: str | None = None, *, test: str | None = None
) -> tuple[DefinitionFolder, CompiledDefinition]:
    """The template, with ``script`` (and ``test``) instead of its own."""
    files = template_files()
    if script is not None:
        files[SCRIPT] = script.encode("utf-8")
    if test is not None:
        files[TEST] = test.encode("utf-8")
    folder = read_folder("defender-endpoint", files)
    return folder, folder.compile().compiled


Answer = httpx.Response | Callable[[httpx.Request], httpx.Response]


class Product:
    """A scripted product: answers ``GET`` with ``lookup`` and anything else with
    ``action``; records every request."""

    def __init__(self, lookup: Answer | None = None, action: Answer | None = None) -> None:
        self.lookup = lookup or httpx.Response(200, json={"value": [{"id": MACHINE}]})
        self.action = action or httpx.Response(200, json={"status": "Pending"})
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.lookup if request.method == "GET" else self.action
        return answer(request) if callable(answer) else answer

    @property
    def writes(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.method != "GET"]


def provider(tmp_path: Path) -> DevFileSecretsProvider:
    path = tmp_path / "test-secrets.json"
    path.write_text(json.dumps({"defender-endpoint/api-token": TOKEN}))
    return DevFileSecretsProvider(path)


def broker(compiled: CompiledDefinition, product: Product, tmp_path: Path) -> RequestBroker:
    secrets = provider(tmp_path)
    transport = HttpTransport(
        BASE_URL,
        secrets,
        service="mock-world",
        policy=HttpPolicy(max_retries=0),
        transport=httpx.MockTransport(product),
        egress=EgressPolicy(["mock-world"]),
    )
    instance = ConnectorInstance(
        connector_id="defender-endpoint",
        base_url=BASE_URL,
        attributes={"tenant": "prod"},
        secret_refs={"api-token": "defender-endpoint/api-token"},
    )
    return RequestBroker(instance, compiled, secrets, transport)


@dataclass
class Run:
    """One script run against a scripted product."""

    tmp_path: Path
    script: str | None = None
    product: Product | None = None
    devices: tuple[str, ...] = (LAPTOP,)
    settings: ScriptSettings | None = None

    def __post_init__(self) -> None:
        self.folder, self.compiled = definition(self.script)
        self.product = self.product or Product()

    @property
    def seen(self) -> Product:
        assert self.product is not None
        return self.product

    @property
    def implementation(self) -> ScriptImplementation:
        plan = self.compiled.connector
        assert plan is not None
        found = plan.actions["endpoint.isolate"]
        assert isinstance(found, ScriptImplementation)
        return found

    def runner(self, scripts: dict[str, bytes] | None = None) -> SandboxScriptRunner:
        settings = self.settings or ScriptSettings()
        if scripts is not None:
            return SandboxScriptRunner(scripts, settings=settings)
        return SandboxScriptRunner.for_folder(self.folder, settings=settings)

    async def __call__(
        self,
        *,
        dry_run: bool = False,
        testing: bool = False,
        seconds: float = 20.0,
        runner: SandboxScriptRunner | None = None,
    ) -> ExecutionResult:
        params = IsolateParams(device_ids=list(self.devices), comment="Contain SEC-INC-48213")
        session = broker(self.compiled, self.seen, self.tmp_path).action_session(
            action_kind("endpoint.isolate"),
            params,
            dry_run=dry_run,
            idempotency_key="key-0001",
            testing=testing,
        )
        return await (runner or self.runner()).run_script(
            session, self.implementation, params, base_path=BASE_PATH, timeout_seconds=seconds
        )
