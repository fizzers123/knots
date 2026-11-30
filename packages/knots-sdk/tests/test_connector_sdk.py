"""``knots.connector`` in process: the SDK's surface, the loader's import allowlist and
builtins, the error summary, the replay broker's guardrails and the action mode of the
sandbox (CN-023). The confinement itself is tested in the worker
(``apps/worker/tests/connectors/test_scripts.py``)."""

from pathlib import Path

import knots.connector
import pytest
from knots import sandbox
from knots.connector import ActionContext, Refused, Unavailable
from knots.connector._runner import (
    ImportGuard,
    ImportRefused,
    exception_name,
    load_script,
    summary,
)
from knots.connector.protocol import ALLOWED_MODULES, ActionMode, JsonObject
from knots.connector.rules import entity_key, result_refusal, taint
from knots.connector.testing import (
    Manifest,
    ParamRule,
    ReplayBroker,
    ReplayExhausted,
    ReplayRefused,
    RequestInfo,
)
from knots.protocol import Mode
from knots.sandbox import Config, Limits, SandboxError

LAPTOP = "device:laptop-zh-0412"
MACHINE = "4f2a9c0d1e8b7a6f5c4d3e2f1a0b9c8d7e6f5a4b"
PARAMS: JsonObject = {"deviceIds": [LAPTOP], "isolationType": "Full", "comment": "contain"}
MANIFEST = Manifest(
    action_id="endpoint.isolate",
    uses={
        "machines_by_name": RequestInfo(
            effect="read",
            params={"name": ParamRule(type="hostname")},
            items="value",
            next="@odata.nextLink",
        ),
        "machine_isolate": RequestInfo(
            effect="write",
            params={
                "machineId": ParamRule(pattern="^[0-9a-f]{40}$"),
                "comment": ParamRule(max_length=1000),
                "isolationType": ParamRule(pattern="^(Full|Selective)$"),
            },
        ),
    },
    timeout_seconds=10.0,
)
ISOLATE = """
from knots.connector import ActionContext, Refused


def run(ctx: ActionContext) -> None:
    done = []
    for device in ctx.params["deviceIds"]:
        found = ctx.request("machines_by_name", name=ctx.entity_key(device))
        if len(found.items) != 1:
            raise Refused("device_not_unique")
        for _ in range(WRITES):
            ctx.request(
                "machine_isolate",
                machineId=found.items[0]["id"],
                comment=ctx.params["comment"],
                isolationType=ctx.params["isolationType"],
            )
        done.append(device)
    ctx.result(targets=done, message="isolated")
"""


class NoBackend:
    """A context's backend for a script that must not get as far as a call."""

    def request(self, name: str, params: dict[str, str]) -> JsonObject:
        raise AssertionError(name)

    def wait(self, seconds: float) -> None:
        raise AssertionError(seconds)

    def result(self, targets: list[str], message: str | None, data: JsonObject) -> None:
        raise AssertionError(message)


def write(tmp_path: Path, source: str, name: str = "endpoint_isolate.py") -> Path:
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    return path


def replay(tmp_path: Path, source: str = ISOLATE, *, writes: int = 1) -> ReplayBroker:
    path = write(tmp_path, source.replace("WRITES", str(writes)))
    broker = ReplayBroker(script=path, manifest=MANIFEST)
    broker.answer("machines_by_name", {"value": [{"id": MACHINE}]})
    for _ in range(writes):
        broker.answer("machine_isolate", {"status": "Pending"})
    return broker


def test_the_sdk_offers_only_the_adrs_calls() -> None:
    assert set(knots.connector.__all__) == {"ActionContext", "Refused", "Response", "Unavailable"}
    public = {name for name in dir(ActionContext) if not name.startswith("_")}
    assert public == {"dry_run", "entity_key", "has_result", "params", "request", "result", "wait"}


def test_reason_codes_come_from_the_catalog() -> None:
    assert Refused("device_not_unique").code == "device_not_unique"
    assert Unavailable("product_busy").code == "product_busy"
    with pytest.raises(ValueError, match="catalog"):
        Refused("IBAN CH93 0076 2011 6238 5295 7")
    with pytest.raises(ValueError, match="catalog"):
        Unavailable("device_not_unique")


def test_the_entity_key() -> None:
    assert entity_key(LAPTOP) == "laptop-zh-0412"
    with pytest.raises(ValueError, match="entity id"):
        entity_key("laptop-zh-0412")


@pytest.mark.parametrize(
    ("source", "allowed"),
    [
        ("import json, re, math, datetime, collections.abc, urllib.parse", True),
        ("from urllib import parse", True),
        ("from collections import abc, OrderedDict", True),
        ("from knots.connector import ActionContext, Refused, Unavailable, Response", True),
        ("import os", False),
        ("import sys", False),
        ("import socket", False),
        ("import subprocess", False),
        ("import ctypes", False),
        ("import importlib", False),
        ("import time", False),
        ("import io", False),
        ("import builtins", False),
        ("import urllib.request", False),
        ("from urllib import request", False),
        ("import knots", False),
        ("import knots.connector", False),
        ("from knots import connector", False),
        ("from knots.connector import testing", False),
        ("from knots.connector import _channel", False),
        ("from knots.connector import *", False),
        ("from knots import sandbox", False),
        ("import vibesoar_connector_sdk", False),
        ("from . import sibling", False),
    ],
)
def test_the_import_allowlist(tmp_path: Path, source: str, allowed: bool) -> None:
    guard = ImportGuard()
    path = write(tmp_path, f"{source}\n\n\ndef run(ctx):\n    return None\n")
    if allowed:
        load_script(path, guard)
        assert not guard.refused
    else:
        with pytest.raises(ImportRefused):
            load_script(path, guard)
        assert guard.refused


def test_a_caught_refusal_is_still_remembered(tmp_path: Path) -> None:
    guard = ImportGuard()
    source = "try:\n    import os\nexcept ImportError:\n    pass\n\n\ndef run(ctx):\n    pass\n"
    load_script(write(tmp_path, source), guard)
    assert guard.refused


def test_the_allowlist_is_pure_standard_library() -> None:
    assert not {"os", "sys", "io", "socket", "time", "ctypes", "subprocess"} & ALLOWED_MODULES


@pytest.mark.parametrize("name", ["open", "exec", "eval", "compile", "input", "breakpoint"])
def test_a_script_has_no_open_exec_or_eval(tmp_path: Path, name: str) -> None:
    path = write(tmp_path, f"def run(ctx):\n    {name}\n")
    run = load_script(path, ImportGuard())
    with pytest.raises(NameError):
        run(ActionContext(NoBackend(), {}, dry_run=True))


def test_a_script_defines_run(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match="run"):
        load_script(write(tmp_path, "RUN = 1\n"), ImportGuard())


def test_the_summary_is_type_line_and_code(tmp_path: Path) -> None:
    path = write(tmp_path, "def run(ctx):\n    x = 1\n    raise ValueError('IBAN CH93 0076')\n")
    guard = ImportGuard()
    run = load_script(path, guard)
    with pytest.raises(ValueError, match="IBAN") as error:
        run(ActionContext(NoBackend(), {}, dry_run=True))
    assert summary(error.value, path, guard) == {
        "op": "error",
        "type": "ValueError",
        "line": 3,
        "code": "script_error",
    }
    assert summary(Refused("not_found"), path, guard)["code"] == "not_found"


def test_an_exception_named_after_a_value_or_a_builtin_is_error(tmp_path: Path) -> None:
    named = type("IBAN_CH9300762011623852957", (Exception,), {})
    impostor = type("ValueError", (Exception,), {})
    assert exception_name(named()) == "Error"
    assert exception_name(impostor()) == "Error"
    assert exception_name(KeyError()) == "KeyError"
    assert exception_name(Unavailable("timeout")) == "Unavailable"


def test_a_replayed_run(tmp_path: Path) -> None:
    broker = replay(tmp_path)
    result = broker.run(PARAMS)
    assert (result.dry_run, result.targets, result.message) == (False, [LAPTOP], "isolated")
    assert [(c.name, dict(c.params)) for c in broker.calls] == [
        ("machines_by_name", {"name": "laptop-zh-0412"}),
        ("machine_isolate", {"machineId": MACHINE, "comment": "contain", "isolationType": "Full"}),
    ]


@pytest.mark.parametrize(
    ("source", "mode", "code"),
    [
        ('    ctx.request("health")\n', "", "unknown_request"),
        ('    ctx.request("machines_by_name", name="a", top="9")\n', "", "input_refused"),
        ('    ctx.request("machines_by_name", name="a b/c")\n', "", "input_refused"),
        ('    ctx.request("machine_isolate", machineId="../x")\n', "", "input_refused"),
        (
            '    ctx.request("machine_isolate", machineId="' + MACHINE + '")\n',
            "dry_run",
            "write_in_read_mode",
        ),
        (
            '    ctx.request("machine_isolate", machineId="' + MACHINE + '")\n',
            "testing",
            "testing_dry_run_only",
        ),
        ("    ctx.wait(30)\n", "", "wait_refused"),
        ('    ctx.result(targets=["device:srv-fin-01"])\n', "", "result_target_refused"),
        ("    ctx.result(targets=[], data={'Bad-Key': 1})\n", "", "result_invalid"),
        ("    ctx.result(targets=[], message='x' * 300)\n", "", "result_invalid"),
    ],
)
def test_the_replay_stops_where_a_live_run_stops(
    tmp_path: Path, source: str, mode: str, code: str
) -> None:
    path = write(tmp_path, "def run(ctx):\n" + source)
    broker = ReplayBroker(script=path, manifest=MANIFEST).answer("machine_isolate", {})
    with pytest.raises(ReplayRefused) as stopped:
        broker.run(PARAMS, dry_run=mode == "dry_run", testing=mode == "testing")
    assert stopped.value.code == code


def test_the_write_budget(tmp_path: Path) -> None:
    with pytest.raises(ReplayRefused) as stopped:
        replay(tmp_path, writes=2).run(PARAMS)
    assert stopped.value.code == "write_budget_exceeded"


def test_the_request_budget(tmp_path: Path) -> None:
    source = "def run(ctx):\n    while True:\n        ctx.request('machines_by_name', name='a')\n"
    looping = ReplayBroker(script=write(tmp_path, source), manifest=MANIFEST, max_requests=3)
    for _ in range(5):
        looping.answer("machines_by_name", {"value": []})
    with pytest.raises(ReplayRefused) as budget:
        looping.run(PARAMS)
    assert budget.value.code == "request_budget_exceeded"


def test_a_result_never_carries_a_value_it_read(tmp_path: Path) -> None:
    source = (
        "def run(ctx):\n"
        "    found = ctx.request('machines_by_name', name='laptop-zh-0412')\n"
        "    ctx.result(targets=[], message='found ' + found.items[0]['id'])\n"
    )
    broker = ReplayBroker(script=write(tmp_path, source), manifest=MANIFEST)
    broker.answer("machines_by_name", {"value": [{"id": MACHINE}]})
    with pytest.raises(ReplayRefused) as stopped:
        broker.run(PARAMS)
    assert stopped.value.code == "result_carries_value"


def test_product_failures_become_refused_or_unavailable(tmp_path: Path) -> None:
    for code, expected in (("timeout", Unavailable), ("product_refused", Refused)):
        script = replay(tmp_path).script
        fresh = ReplayBroker(script=script, manifest=MANIFEST).fail("machines_by_name", code)
        with pytest.raises(expected) as error:
            fresh.run(PARAMS)
        assert error.value.code == code
    envelope = ReplayBroker(script=replay(tmp_path).script, manifest=MANIFEST)
    envelope.answer("machines_by_name", {"items": []})
    with pytest.raises(Refused) as refused:
        envelope.run(PARAMS)
    assert refused.value.code == "envelope_invalid"


def test_an_answer_too_few_and_a_missing_result_fail_the_test(tmp_path: Path) -> None:
    broker = ReplayBroker(script=replay(tmp_path).script, manifest=MANIFEST)
    with pytest.raises(ReplayExhausted):
        broker.run(PARAMS)
    silent = ReplayBroker(script=write(tmp_path, "def run(ctx):\n    pass\n"), manifest=MANIFEST)
    with pytest.raises(AssertionError, match="result"):
        silent.run(PARAMS)


def test_the_manifest_round_trips() -> None:
    assert Manifest.from_json(MANIFEST.to_json()) == MANIFEST


def test_without_the_harness_a_broker_needs_its_script() -> None:
    with pytest.raises(LookupError):
        ReplayBroker()


def test_taint_ignores_the_runs_own_params_and_short_strings() -> None:
    tainted = taint([{"id": MACHINE, "type": "Full"}], known=[{"comment": MACHINE}])
    assert tainted == frozenset()
    assert result_refusal([], "ok", {}, allowed_targets=[], tainted=frozenset({MACHINE})) is None


def test_the_action_config_round_trips() -> None:
    config = Config(
        ActionMode.ACTION,
        "/run/knots-x",
        ("/usr/lib",),
        Limits(),
        script="actions/endpoint_isolate.py",
        test="actions/test_endpoint_isolate.py",
    )
    assert Config.from_json(config.to_json()) == config
    assert Config.from_json(Config(Mode.RUN, "/r", (), Limits()).to_json()).mode is Mode.RUN


def test_the_action_mode_fails_closed_below_landlock_abi_6(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Checked before any limit, rule or filter is set."""
    calls: list[str] = []
    monkeypatch.setattr(sandbox, "landlock_abi", lambda: 5)
    monkeypatch.setattr(sandbox, "set_limits", lambda _limits: calls.append("limits"))
    monkeypatch.setattr(sandbox, "restrict_filesystem", lambda *_a: calls.append("landlock"))
    monkeypatch.setattr(sandbox, "install_seccomp", lambda **_k: calls.append("seccomp"))
    config = Config(ActionMode.ACTION, "/run/knots-x", (), Limits(), script="actions/x.py")
    with pytest.raises(SandboxError) as error:
        sandbox.confine(config)
    assert error.value.step == "landlock"
    assert calls == []


def test_the_action_mode_refuses_bind_and_listen(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[bool] = []
    monkeypatch.setattr(sandbox, "landlock_abi", lambda: 7)
    monkeypatch.setattr(sandbox, "set_limits", lambda _limits: None)
    monkeypatch.setattr(sandbox, "restrict_filesystem", lambda *_a: 7)
    monkeypatch.setattr(
        sandbox, "install_seccomp", lambda *, allow_listen: seen.append(allow_listen)
    )
    monkeypatch.setattr(sandbox, "self_check", lambda: None)
    config = Config(ActionMode.ACTION, "/run/knots-x", (), Limits(), script="actions/x.py")
    assert sandbox.confine(config) == 7
    assert seen == [False]
