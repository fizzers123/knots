"""Notebooks of ADR 0021 as ``knots.notebook`` reads them: ``metadata.knots``, the file
prefix against the kind, and the lint of the names the SDK calls use (NB-010)."""

import json

import pytest
from knots import notebook as nb_module
from knots.notebook import LintProblem, Notebook, NotebookError, act_stem, kind_of_stem
from knots.protocol import KERNEL_KINDS, REFUSAL_CODES, REQUEST_KINDS, Kind, Refusal

from vibesoar_contracts import notebooks as contract
from vibesoar_contracts.enums import Capability

READ = {"effect": "read", "method": "GET", "path": "/alerts"}
INTAKE: dict[str, object] = {
    "kind": "bronze_intake",
    "capability": "detection",
    "source": "defender-xdr",
    "outputs": ["bronze.defender-xdr"],
    "requests": {"alerts": READ, "evidence": READ},
}
ACT: dict[str, object] = {
    "kind": "act",
    "capability": "detection",
    "source": "defender-endpoint",
    "action": "endpoint.isolate",
    "requests": {
        "machines_by_name": READ,
        "machine_isolate": {"effect": "write", "method": "POST", "path": "/isolate"},
    },
}
GOLD: dict[str, object] = {
    "kind": "gold",
    "capability": "firewall_policy",
    "inputs": [{"dataset": "silver.firewall_policies", "source": "fortigate"}],
    "outputs": ["gold.firewall_policy.zones"],
}


def document(*sources: str, knots: object) -> bytes:
    cells = [{"cell_type": "code", "source": s, "metadata": {}, "outputs": []} for s in sources]
    return json.dumps({"cells": cells, "metadata": {"knots": knots}, "nbformat": 4}).encode()


def problems(*sources: str, knots: object, stem: str | None = None) -> list[LintProblem]:
    return Notebook.parse(document(*sources, knots=knots)).problems(stem)


def test_the_copies_equal_the_contracts() -> None:
    assert {k.value for k in Kind} == {k.value for k in contract.NotebookKind}
    assert {k.value: p for k, p in nb_module.KIND_PREFIXES.items()} == {
        k.value: p for k, p in contract.KIND_PREFIXES.items()
    }
    assert {k.value for k in REQUEST_KINDS} == {k.value for k in contract.REQUEST_KINDS}
    assert {c.value for c in Capability} == nb_module.CAPABILITIES
    assert nb_module.REQUESTS_SUFFIX == contract.REQUESTS_SUFFIX
    refusals = {r.value for r in contract.NotebookRefusal}
    assert {r.value for r in Refusal} <= refusals
    assert {r.value for r in Refusal} <= REFUSAL_CODES
    assert {k.value for k in KERNEL_KINDS} == {"bronze_intake", "bronze_requests", "gold"}


@pytest.mark.parametrize(
    "stem",
    [
        "gold",
        "gold-x",
        "bronze-",
        "bronze-defender-xdr",
        "bronze-defender-xdr-requests",
        "bronze--requests",
        "bronze-requests",
        "silver-entra-id",
        "silver-",
        "decide-phishing-triage",
        "act-defender-endpoint-endpoint-isolate",
        "enrich-service-context",
        "flow",
    ],
)
def test_kind_of_stem_agrees_with_the_contract(stem: str) -> None:
    ours = kind_of_stem(stem)
    theirs = contract.kind_of_stem(stem)
    assert (ours.value if ours else None) == (theirs.value if theirs else None)


def test_act_stem_agrees_with_the_contract() -> None:
    assert act_stem("defender-endpoint", "endpoint.live_response") == contract.act_stem(
        "defender-endpoint", "endpoint.live_response"
    )


@pytest.mark.parametrize("meta", [INTAKE, ACT, GOLD])
def test_the_test_metadata_is_valid_for_the_contract(meta: dict[str, object]) -> None:
    contract.NotebookMeta.model_validate(meta)


def test_knots_meta_reads_the_declarations() -> None:
    nb = Notebook.parse(document("x = 1\n", knots=GOLD))
    assert nb.is_knots_notebook
    meta = nb.knots_meta()
    assert meta.kind is Kind.GOLD
    assert meta.inputs == (("silver.firewall_policies", "fortigate"),)
    declared = meta.declared()
    assert declared.reads("silver.firewall_policies", None)
    assert declared.reads("silver.firewall_policies", "fortigate")
    assert not declared.reads("silver.firewall_policies", "fortinac")
    assert declared.outputs == {"gold.firewall_policy.zones"}


def test_a_flow_is_not_a_knots_notebook_and_lints_as_before() -> None:
    nb = Notebook.parse(document("knots.fetch(name)\n", knots={"name": "x", "stage": "normalise"}))
    assert not nb.is_knots_notebook
    assert nb.lint("flow") == []


@pytest.mark.parametrize(
    ("meta", "path"),
    [
        ({"kind": "bronze"}, "metadata.knots.kind"),
        ({"kind": "gold", "capability": "payments"}, "metadata.knots.capability"),
        ({"kind": "gold", "capability": "ueba", "source": "Bad Id"}, "metadata.knots.source"),
        ({"kind": "gold", "capability": "ueba", "inputs": [{"dataset": "x"}]}, "inputs.0.dataset"),
        ({"kind": "gold", "capability": "ueba", "outputs": ["gold"]}, "outputs.0"),
        ({"kind": "gold", "capability": "ueba", "outputs": "x"}, "outputs is not a list"),
        ({"kind": "gold", "capability": "ueba", "requests": {"Bad Name": {}}}, "requests"),
        ({"kind": "gold", "capability": "ueba", "queryKinds": [1]}, "queryKinds.0"),
        ({"kind": "gold", "capability": "ueba", "decisionPoint": 3}, "decisionPoint"),
        ({"kind": "gold", "capability": "ueba", "action": 3}, "metadata.knots.action"),
    ],
)
def test_broken_metadata_names_its_path(meta: dict[str, object], path: str) -> None:
    nb = Notebook.parse(document("x = 1\n", knots=meta))
    with pytest.raises(NotebookError, match=path.replace(".", r"\.")):
        nb.knots_meta()
    assert path in nb.lint()[0]


@pytest.mark.parametrize(
    ("meta", "stem", "ok"),
    [
        (INTAKE, "bronze-defender-xdr", True),
        (INTAKE, "bronze-defender-xdr-requests", False),
        (INTAKE, "bronze-sentinel", False),
        (INTAKE, "silver-defender-xdr", False),
        (GOLD, "gold", True),
        (GOLD, "gold-zones", False),
        (ACT, "act-defender-endpoint-endpoint-isolate", True),
        (ACT, "act-defender-endpoint-endpoint-release", False),
    ],
)
def test_the_prefix_must_match_the_kind(meta: dict[str, object], stem: str, ok: bool) -> None:
    found = problems("x = 1\n", knots=meta, stem=stem)
    assert (found == []) is ok
    if not ok:
        assert [p.code for p in found] == ["kind_mismatch"]
        assert "(kind_mismatch)" in str(found[0])


def test_fetch_with_a_literal_declared_name_passes() -> None:
    assert (
        problems(
            "import knots\nitems = knots.fetch('alerts', since=knots.cursor())\n",
            "from knots import fetch\nfetch('evidence', alertId='a1')\n",
            knots=INTAKE,
            stem="bronze-defender-xdr",
        )
        == []
    )


def test_a_variable_request_name_is_refused_with_cell_and_line() -> None:
    found = problems(
        "import knots\n",
        "name = 'alerts'\n\nitems = knots.fetch(name)\n",
        knots=INTAKE,
    )
    assert [(p.code, p.cell, p.line) for p in found] == [("request_name_not_literal", 1, 3)]
    assert str(found[0]) == (
        "cell 1: line 3: knots.fetch needs a request name as a string literal "
        "(request_name_not_literal)"
    )


def test_an_undeclared_request_name_is_refused_with_cell_and_line() -> None:
    found = Notebook.parse(
        document("import knots\nx = 1\nknots.fetch('machines')\n", knots=INTAKE)
    ).lint("bronze-defender-xdr")
    assert found == [
        "cell 0: line 3: request machines is not declared in metadata.knots.requests "
        "(request_undeclared)"
    ]


@pytest.mark.parametrize(
    ("source", "line"),
    [
        ("import knots\nknots.fetch(f'al{1}erts')\n", 2),
        ("import knots\nargs = ['alerts']\nknots.fetch(*args)\n", 3),
        ("import knots\nknots.fetch()\n", 2),
        ("import knots as k\nk.fetch('al' + 'erts')\n", 2),
        ("from knots import fetch as get\nget(NAME)\n", 2),
        ("import knots\nsend = knots.fetch\nsend('alerts')\n", 2),
        ("from knots import fetch\nsend = fetch\n", 2),
        ("import knots\nsdk = knots\n", 2),
        ("import knots\ngetattr(knots, 'fe' + 'tch')('alerts')\n", 2),
        ("from knots import *\n", 1),
        ("import knots\ndef go(n):\n    return knots.fetch(n)\n", 3),
        ("import knots\ngo = lambda n: knots.fetch(n)\n", 2),
    ],
)
def test_evasions_count_as_a_name_that_is_not_a_literal(source: str, line: int) -> None:
    found = problems(source, knots=INTAKE)
    assert found, source
    assert {p.code for p in found} == {"request_name_not_literal"}
    assert found[0].line == line


def test_lint_messages_carry_no_value() -> None:
    marker = "ZH-MARKER-4711"
    found = problems(
        f"import knots\nknots.fetch('{marker}')\nknots.fetch('x', token='{marker}')\n"
        f"knots.read('{marker}')\nknots.emit('{marker}', {{}})\n",
        knots=GOLD,
    )
    assert found
    assert all(marker not in str(p) and marker.lower() not in str(p) for p in found)
    assert "(not a request name)" in str(found[0])


def test_an_act_notebook_requests_only_declared_names() -> None:
    found = problems(
        "from knots.act import action\nctx = action()\n"
        "ctx.request('machines_by_name', name='laptop-zh-0412')\n"
        "ctx.request('machine_release')\n"
        "name = 'machine_isolate'\nctx.request(name)\n",
        knots=ACT,
        stem="act-defender-endpoint-endpoint-isolate",
    )
    assert [(p.code, p.line) for p in found] == [
        ("request_undeclared", 4),
        ("request_name_not_literal", 6),
    ]
    assert "an action's request" in str(found[1])


def test_literal_datasets_must_be_declared() -> None:
    found = problems(
        "import knots\nfrom knots import emit as put\n"
        "rows = knots.read('silver.firewall_policies', source='fortigate')\n"
        "knots.read('silver.signals')\n"
        "knots.emit('gold.firewall_policy.zones', {})\n"
        "put('gold.firewall_policy.nac_hosts', {})\n"
        "name = 'silver.signals'\nknots.read(name)\n",
        knots=GOLD,
        stem="gold",
    )
    assert [(p.code, p.line) for p in found] == [
        ("input_undeclared", 4),
        ("output_undeclared", 6),
    ]


def test_syntax_errors_are_reported_once_by_the_flow_checks() -> None:
    nb = Notebook.parse(document("import knots\n", "%time x\n", knots=INTAKE))
    assert nb.lint("bronze-defender-xdr") == [
        "cell 1: line 1: not plain Python (syntax error, magic or shell escape)"
    ]


def test_platform_modules_are_not_for_notebooks() -> None:
    nb = Notebook.parse(document("import knots.kernel\nfrom knots import datasets\n", knots=GOLD))
    assert nb.lint("gold") == ["cell 0: line 1: import outside the allowed modules"]
