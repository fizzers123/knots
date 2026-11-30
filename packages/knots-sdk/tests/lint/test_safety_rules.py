"""AN-072: the safety rules KL-12 to KL-19, each with bad examples it finds and good
examples that look close and are not findings (the false-positive side). The values in
here are fake: documentation addresses, ``.example`` domains, made-up tokens."""

import json

import pytest
from knots.lint import (
    KNOTS_RULES,
    ContentKind,
    Finding,
    Rule,
    Sample,
    Severity,
    lint_notebook_bytes,
    lint_sample,
    lint_script,
)
from knots.lint._indicators import indicator
from knots.lint._model import YAML_KINDS
from knots.lint._secrets import secret_name
from knots.notebook import Notebook

SAFETY = tuple(r for r in KNOTS_RULES.rules if 12 <= int(r.id.split("-")[1]) <= 20)

SILVER = json.dumps(
    {
        "kind": "silver",
        "capability": "detection",
        "source": "defender-xdr",
        "inputs": [{"dataset": "bronze.defender-xdr"}],
        "outputs": ["silver.signals"],
    }
)
DECIDE = json.dumps({"kind": "decide", "capability": "ueba", "decisionPoint": "sample_score"})
ACT = json.dumps(
    {
        "kind": "act",
        "capability": "detection",
        "source": "defender-endpoint",
        "action": "endpoint.isolate",
        "requests": {"action": {}},
    }
)


def silver(*cells: str) -> Sample:
    return Sample(ContentKind.NOTEBOOK, cells, SILVER, "silver-defender-xdr")


def decide(*cells: str) -> Sample:
    return Sample(ContentKind.NOTEBOOK, cells, DECIDE, "decide-sample-score")


def act(*cells: str) -> Sample:
    return Sample(ContentKind.NOTEBOOK, cells, ACT, "act-defender-endpoint-endpoint-isolate")


def flow(stage: str, *cells: str) -> Sample:
    meta = json.dumps({"name": "A flow", "stage": stage, "sourceId": "defender-xdr"})
    return Sample(ContentKind.LEGACY_FLOW, cells, meta)


def ids(findings: list[Finding]) -> list[str]:
    return [f.rule_id for f in findings]


def found(rule_id: str, sample: Sample) -> list[Finding]:
    return [f for f in lint_sample(sample) if f.rule_id == rule_id]


def script_found(rule_id: str, text: str) -> list[Finding]:
    return [f for f in lint_script(text) if f.rule_id == rule_id]


SCRIPT = "from knots.connector import ActionContext\n\n\ndef run(ctx: ActionContext) -> None:\n"


def test_the_safety_rules_are_kl_12_to_kl_20() -> None:
    assert [r.id for r in SAFETY] == [f"KL-{n}" for n in range(12, 21)]


def test_their_severities() -> None:
    severity = {r.id: r.severity for r in SAFETY}
    blocking = {"KL-12", "KL-13", "KL-14", "KL-15", "KL-16", "KL-17"}
    assert {i for i, s in severity.items() if s is Severity.BLOCKING} == blocking
    assert {i for i, s in severity.items() if s is Severity.WARNING} == {
        "KL-18",
        "KL-19",
        "KL-20",
    }


PYTHON_KINDS = frozenset(ContentKind) - YAML_KINDS
"""AN-073: every kind with Python in it. The YAML kinds (playbook, detection rule) carry no
code for these rules to read; their own rules are KL-21 to KL-32."""


@pytest.mark.parametrize("rule", SAFETY, ids=lambda r: r.id)
def test_a_safety_rule_is_waivable_and_applies_to_every_kind(rule: Rule) -> None:
    assert rule.waivable
    assert rule.applies_to == PYTHON_KINDS
    assert rule.script_example is not None


@pytest.mark.parametrize("rule", [r for r in SAFETY if r.id != "KL-20"], ids=lambda r: r.id)
def test_notebook_lint_never_sees_a_safety_finding(rule: Rule) -> None:
    """``Notebook.lint()`` is the kernel's floor: a safety finding blocks promotion only."""
    findings = lint_sample(rule.bad)
    mine = [f for f in findings if f.rule_id == rule.id]
    assert mine
    assert all(f.legacy is None and f.waivable for f in mine)
    floor = [str(f.legacy) for f in findings if f.legacy is not None and not f.waivable]
    assert Notebook.parse(rule.bad.data()).lint(rule.bad.stem) == floor


SECRET_BAD = (
    'password = "fake-pass"\n',
    'client.api_key = "fake-key-1"\n',
    'settings["selfToken"] = "x"\n',
    'headers = {"Authorization": "Basic ' + "ZmFr" * 5 + '"}\n',
    'knots.fetch("alerts", client_secret="fake")\n',
    "def connect(user, pwd='fake'):\n    return user\n",
    'if apiKey == "fake-key":\n    pass\n',
    'key = "' + "-" * 5 + "BEGIN RSA PRIVATE KEY" + "-" * 5 + '"\n',
    'dsn = "postgresql://svc:' + "fake" + '@db.example/app"\n',
    'conn = "Server=db.example;User Id=svc;Password=fake-pass;"\n',
    'jwt = "' + ".".join(("ey" + "J" + "f" * 10, "ey" + "J" + "a" * 10, "s" * 10)) + '"\n',
    'cloud = "AKIA' + "FAKE" * 4 + '"\n',
    'scm = "ghp_' + "f" * 36 + '"\n',
    'chat = "xox' + 'b-fake-0123456789"\n',
    'auth = f"Bearer ' + "f" * 20 + '{1}"\n',
)
SECRET_GOOD = (
    'alerts = knots.fetch("alerts", since=knots.cursor())\n',
    'knots.skip("item-1", "credential_missing", fields=["password", "token"])\n',
    'reason = "token_expired"\n',
    'url = "https://portal.example/login"\n',
    'mailbox = "postgresql://db.example/app"\n',
    'password = ""\n',
    "token_count = 3\n",
    'author = "SOC"\n',
    'passed = "yes"\n',
    'note = "the basic flow"\n',
    'kind = "password_reset"\n',
)


@pytest.mark.parametrize("code", SECRET_BAD)
def test_a_secret_is_found(code: str) -> None:
    [finding] = found("KL-12", silver("import knots\n\n" + code))
    assert finding.severity is Severity.BLOCKING
    assert "secrets provider" in finding.fix


@pytest.mark.parametrize("code", SECRET_GOOD)
def test_what_looks_like_a_secret_but_is_not(code: str) -> None:
    assert found("KL-12", silver("import knots\n\n" + code)) == []


@pytest.mark.parametrize(
    ("name", "secret"),
    [
        ("password", True),
        ("db_password", True),
        ("apiKey", True),
        ("API_KEY", True),
        ("clientSecret", True),
        ("x_auth_token", True),
        ("privateKey", True),
        ("author", False),
        ("passing", False),
        ("tokenize", False),
        ("secretary", False),
        ("keys", False),
    ],
)
def test_secret_names(name: str, secret: bool) -> None:
    assert secret_name(name) is secret


def test_a_secret_in_a_script_names_the_script_example() -> None:
    [finding] = script_found("KL-12", SCRIPT + '    token = "fake-token"\n')
    assert finding.example.endswith("endpoint_isolate.py")
    assert finding.location.key() == "line5"


def test_a_secret_in_a_docstring_is_still_a_secret() -> None:
    assert script_found("KL-12", '"""dsn: postgresql://svc:' + 'fake@db.example/app"""\n')


INDICATOR_BAD = (
    ('"203.0.113.47"', "an IP address or network"),
    ('"203.0.113.0/24"', "an IP address or network"),
    ('"2001:db8::1"', "an IP address or network"),
    ('"host 198.51.100.7 blocked"', "an IP address or network"),
    ('"c2.evil.example"', "a domain name"),
    ('"login.bank.ch"', "a domain name"),
    ('"phish@mail.example"', "a mail address"),
    ('"https://intranet/payload"', "a URL with a host"),
    ('"' + "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" + '"', "a file hash"),
    ('"d41d8cd98f00b204e9800998ecf8427e"', "a file hash"),
)
INDICATOR_GOOD = (
    '"report.csv"',
    '"7zFM.exe"',
    '"logins.json"',
    '"run.sh"',
    '"setup.py"',
    '"user.id"',
    '"silver.signals"',
    '"endpoint.isolate"',
    '"identity.jml.grant"',
    '"12:30:45"',
    '"::"',
    '"a.b"',
    '"v1.2.3"',
    '"550e8400-e29b-41d4-a716-446655440000"',
    '"deadbeef"',
)


@pytest.mark.parametrize(("literal", "label"), INDICATOR_BAD)
def test_an_indicator_in_a_decide_notebook(literal: str, label: str) -> None:
    sample = decide(f"import knots\n\nvalue = {literal}\n")
    [finding] = found("KL-13", sample)
    assert finding.message == f"a string literal in code that acts or decides holds {label}"
    assert finding.location.key() == "cell0:line3"


@pytest.mark.parametrize("literal", INDICATOR_GOOD)
def test_what_looks_like_an_indicator_but_is_not(literal: str) -> None:
    assert indicator(literal.strip('"')) is None
    assert found("KL-13", decide(f"import knots\n\nvalue = {literal}\n")) == []


def test_an_indicator_in_an_act_notebook_and_a_script() -> None:
    code = (
        "from knots.act import action\n"
        "\n"
        "ctx = action()\n"
        "if ctx.dry_run:\n"
        '    target = "203.0.113.47"\n'
    )
    assert ids(found("KL-13", act(code))) == ["KL-13"]
    assert ids(script_found("KL-13", SCRIPT + '    ctx.request("block", ip="203.0.113.47")\n')) == [
        "KL-13"
    ]


@pytest.mark.parametrize("stage", ["detect", "score", "assess", "triage"])
def test_an_indicator_in_a_decision_stage_of_a_legacy_flow(stage: str) -> None:
    assert ids(found("KL-13", flow(stage, 'blocked = "203.0.113.47"\n'))) == ["KL-13"]


@pytest.mark.parametrize("stage", ["normalise", "enrich", "correlate", "route"])
def test_a_data_stage_may_name_an_address(stage: str) -> None:
    assert found("KL-13", flow(stage, 'blocked = "203.0.113.47"\n')) == []


def test_silver_and_bronze_may_name_an_address() -> None:
    assert found("KL-13", silver('import knots\n\nproxy = "203.0.113.47"\n')) == []


def test_a_version_in_a_docstring_is_not_an_address() -> None:
    code = '"""Version 1.2.3.4 of the rules, see rules.example."""\n\nimport knots\n'
    assert found("KL-13", decide(code)) == []
    assert (
        script_found("KL-13", '"""Works with the API 1.2.3.4."""\n' + SCRIPT + "    pass\n") == []
    )


def test_a_cidr_in_a_parameter_default_is_a_parameter() -> None:
    code = (
        "import ipaddress\n\nimport knots\n\n\n"
        'def internal(address: str, networks: tuple[str, ...] = ("10.0.0.0/8",)) -> bool:\n'
        "    return any(ipaddress.ip_address(address) in ipaddress.ip_network(n) "
        "for n in networks)\n"
    )
    assert found("KL-13", decide(code)) == []
    assert (
        script_found(
            "KL-13", SCRIPT + '    pass\n\n\ndef f(*, net: str = "10.0.0.0/8") -> None:\n    pass\n'
        )
        == []
    )


def test_the_parameters_cell_is_a_parameter() -> None:
    cells = [
        {
            "cell_type": "code",
            "source": 'internal = ["10.0.0.0/8"]\nsinkhole = "sinkhole.bank.example"\n',
            "metadata": {"tags": ["parameters"]},
            "outputs": [],
        },
        {
            "cell_type": "code",
            "source": "import knots\n\nfor item in knots.batch():\n    pass\n",
            "metadata": {},
            "outputs": [],
        },
    ]
    data = json.dumps(
        {
            "cells": cells,
            "metadata": {"knots": json.loads(DECIDE)},
            "nbformat": 4,
            "nbformat_minor": 5,
        }
    ).encode()
    assert lint_notebook_bytes(data, "decide-sample-score") == []


LOOP_BAD = (
    'while True:\n    knots.fetch("alerts")\n',
    'while 1:\n    if knots.fetch("alerts"):\n        break\n',
    'import itertools\n\nfor page in itertools.count():\n    knots.fetch("alerts", page=page)\n',
    'from itertools import repeat\n\nfor _ in repeat(None):\n    knots.lookup_entity("user:a")\n',
    'def pages(n):\n    knots.fetch("alerts", page=n)\n    pages(n + 1)\n',
    'def a(n):\n    knots.fetch("alerts")\n    b(n)\n\n\ndef b(n):\n    a(n - 1)\n',
    (
        "def pages(depth):\n"
        "    if depth > 3:\n"
        "        return\n"
        '    knots.fetch("alerts")\n'
        "    pages(depth)\n"
    ),
)
LOOP_GOOD = (
    'alerts = knots.fetch("alerts", since=knots.cursor())\n',
    'for page in range(10):\n    knots.fetch("alerts", page=page)\n',
    "while knots.cursor() is None:\n    break\n",
    "while True:\n    break\n",
    'import itertools\n\nfor page in itertools.repeat(None, 3):\n    knots.fetch("alerts")\n',
    (
        "def pages(depth):\n"
        "    if depth <= 0:\n"
        "        return\n"
        '    knots.fetch("alerts")\n'
        "    pages(depth - 1)\n"
    ),
    (
        "def tree(node, depth=5):\n"
        "    if depth == 0:\n"
        "        return\n"
        '    knots.fetch("alerts")\n'
        "    tree(node, depth=depth - 1)\n"
    ),
    'while True:\n    def later():\n        knots.fetch("alerts")\n    break\n',
)


@pytest.mark.parametrize("code", LOOP_BAD)
def test_an_endless_request_is_found(code: str) -> None:
    hits = found("KL-14", Sample(ContentKind.LEGACY_FLOW, ("import knots\n\n" + code,)))
    assert hits
    assert all("cursor" in f.fix for f in hits)


@pytest.mark.parametrize("code", LOOP_GOOD)
def test_a_bounded_request_is_not(code: str) -> None:
    assert found("KL-14", Sample(ContentKind.LEGACY_FLOW, ("import knots\n\n" + code,))) == []


def test_a_script_request_in_an_endless_loop() -> None:
    [finding] = script_found("KL-14", SCRIPT + '    while True:\n        ctx.request("poll")\n')
    assert finding.location.key() == "line6"
    assert finding.message == "a request runs inside a while loop whose condition never changes"


def test_a_recursion_across_cells() -> None:
    sample = Sample(
        ContentKind.LEGACY_FLOW,
        (
            'import knots\n\n\ndef walk(n):\n    knots.fetch("alerts")\n    again(n)\n',
            "def again(n):\n    walk(n)\n",
        ),
    )
    [finding] = found("KL-14", sample)
    assert finding.location.key() == "cell0:line5"
    assert "recursion" in finding.message


@pytest.mark.parametrize("code", ["print(alert)\n", 'print("done")\n', "print()\n"])
def test_every_print_is_found(code: str) -> None:
    [finding] = found("KL-15", silver("alert = {}\n" + code))
    assert "knots.skip" in finding.fix
    assert "ctx.result" in finding.fix


def test_print_as_a_name_is_not_a_call() -> None:
    assert found("KL-15", silver('printed = "x"\nlabel = "print"\n')) == []


SWALLOW_BAD = (
    "try:\n    x = 1\nexcept:\n    pass\n",
    "try:\n    x = 1\nexcept Exception:\n    x = 0\n",
    "try:\n    x = 1\nexcept (ValueError, BaseException) as error:\n    x = str(error)\n",
    "for i in range(3):\n    try:\n        x = i\n    except Exception:\n        continue\n",
    "def f():\n    try:\n        return 1\n    finally:\n        return 2\n",
    "for i in range(3):\n    try:\n        x = i\n    finally:\n        break\n",
)
SWALLOW_GOOD = (
    "try:\n    x = int('1')\nexcept ValueError:\n    x = 0\n",
    "try:\n    x = 1\nexcept Exception:\n    raise\n",
    (
        "try:\n"
        "    x = 1\n"
        "except Exception as error:\n"
        "    if error:\n"
        "        raise RuntimeError('x') from error\n"
    ),
    "try:\n    x = 1\nfinally:\n    for i in range(2):\n        break\n",
    "try:\n    x = 1\nfinally:\n    x = 2\n",
    "try:\n    x = 1\nfinally:\n    def f():\n        return 3\n",
)


@pytest.mark.parametrize("code", SWALLOW_BAD)
def test_a_swallowed_error_is_found(code: str) -> None:
    hits = found("KL-16", silver(code))
    assert len(hits) == 1
    assert "raise" in hits[0].fix


@pytest.mark.parametrize("code", SWALLOW_GOOD)
def test_a_handled_error_is_not(code: str) -> None:
    assert found("KL-16", silver(code)) == []


def test_a_handler_that_raises_only_inside_a_nested_function_still_swallows() -> None:
    code = "try:\n    x = 1\nexcept Exception:\n    def later():\n        raise\n"
    assert ids(found("KL-16", silver(code))) == ["KL-16"]


@pytest.mark.parametrize(
    "code",
    ['eval("1")\n', 'exec("x = 1")\n', 'compile("1", "c", "eval")\n', '__import__("json")\n'],
)
def test_dynamic_code_is_found(code: str) -> None:
    assert ids(found("KL-17", silver(code))) == ["KL-17"]


def test_a_method_named_like_a_builtin_is_not() -> None:
    assert found("KL-17", silver('import re\n\npattern = re.compile("a+")\n')) == []


@pytest.mark.parametrize(
    "code",
    [
        "import time\n\ntime.sleep(1)\n",
        "from time import sleep\n\nsleep(1)\n",
        "import time as t\n\nt.sleep(1)\n",
    ],
)
def test_a_sleep_is_a_warning(code: str) -> None:
    [finding] = found("KL-18", silver(code))
    assert finding.severity is Severity.WARNING


def test_ctx_wait_is_the_paved_road() -> None:
    assert script_found("KL-18", SCRIPT + "    ctx.wait(5)\n") == []


def test_a_long_function_is_a_warning() -> None:
    body = "".join(f"    x{n} = {n}\n" for n in range(60))
    [finding] = found("KL-19", silver(f"def step():\n{body}"))
    assert finding.message == "a function is longer than 60 lines"
    assert finding.location.key() == "cell0:line1"
    assert found("KL-19", silver(f"def step():\n{body[: body.rindex('    x59')]}")) == []


def test_elif_chains_and_extracted_functions_are_not_nesting() -> None:
    code = (
        "for a in range(2):\n"
        "    if a == 0:\n"
        "        pass\n"
        "    elif a == 1:\n"
        "        pass\n"
        "    elif a == 2:\n"
        "        for b in range(2):\n"
        "            if b:\n"
        "                def inner():\n"
        "                    if a:\n"
        "                        if b:\n"
        "                            return 1\n"
    )
    assert found("KL-19", silver(code)) == []


def test_five_levels_are_found_once() -> None:
    [finding] = found("KL-19", KNOTS_RULES.rule("KL-19").bad)
    assert finding.message == "blocks are nested deeper than 4 levels"
    assert finding.location.key() == "cell0:line7"
