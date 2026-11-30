"""Reading a flow notebook: structure, metadata, parameters, static checks, coverage layout."""

import json

import pytest
from knots.notebook import Notebook, NotebookError, ParameterError, sha256


def document(*cells: dict[str, object], knots: object = None) -> bytes:
    meta: dict[str, object] = {}
    if knots is not None:
        meta["knots"] = knots
    return json.dumps(
        {"cells": list(cells), "metadata": meta, "nbformat": 4, "nbformat_minor": 5}
    ).encode()


def code(source: str | list[str], *tags: str) -> dict[str, object]:
    return {"cell_type": "code", "source": source, "metadata": {"tags": list(tags)}, "outputs": []}


def markdown(source: str) -> dict[str, object]:
    return {"cell_type": "markdown", "source": source, "metadata": {}}


META = {"name": "A flow", "stage": "normalise", "sourceId": "sentinel", "description": "d"}


def test_cells_parameters_and_metadata() -> None:
    nb = Notebook.parse(
        document(
            markdown("# Title"),
            code(["limit = 3\n", "names: list[str] = ['a']\n"], "parameters"),
            code("import knots\nx = limit\n"),
            knots=META,
        )
    )
    assert [c.cell_type for c in nb.cells] == ["markdown", "code", "code"]
    assert nb.parameter_defaults() == {"limit": 3, "names": ["a"]}
    meta = nb.flow_meta()
    assert (meta.name, meta.stage, meta.source_id) == ("A flow", "normalise", "sentinel")
    assert nb.check_parameters({"limit": 4}) == {"limit": 4}
    with pytest.raises(ParameterError, match="not declared"):
        nb.check_parameters({"other": 1})
    with pytest.raises(ParameterError, match="expected number"):
        nb.check_parameters({"limit": "4"})


@pytest.mark.parametrize(
    "data",
    [
        b"not json",
        json.dumps({"nbformat": 3, "cells": []}).encode(),
        document({"cell_type": "widget", "source": ""}),
        document({"cell_type": "code", "source": 7}),
        b"x" * (3 * 1024 * 1024),
    ],
)
def test_broken_notebooks_are_refused(data: bytes) -> None:
    with pytest.raises(NotebookError):
        Notebook.parse(data)


@pytest.mark.parametrize(
    "meta",
    [
        None,
        {"name": "", "stage": "normalise"},
        {"name": "x", "stage": "act"},
        {"name": "x", "stage": "enrich", "sourceId": "Bad Id"},
    ],
)
def test_metadata_is_required(meta: object) -> None:
    with pytest.raises(NotebookError):
        Notebook.parse(document(code("x = 1"), knots=meta)).flow_meta()


@pytest.mark.parametrize(
    "source",
    ["import os\nx = 1\n", "x = f(1)\n", "_private = 1\n", "x = {1, 2}\n"],
)
def test_the_parameters_cell_holds_only_json_literals(source: str) -> None:
    nb = Notebook.parse(document(code(source, "parameters")))
    with pytest.raises(NotebookError):
        nb.parameter_defaults()


def test_lint_allows_the_sdk_and_pure_modules_only() -> None:
    nb = Notebook.parse(
        document(
            code(
                "import json\nfrom pydantic import BaseModel\nimport knots\n"
                "from knots.normalise import title\n"
            ),
            code("import socket\nfrom knots.testing import Flow\nfrom . import x\n"),
            code("%time x = 1\n"),
            code("!curl http://example.com\n"),
        )
    )
    assert nb.lint() == [
        "cell 1: line 1: import outside the allowed modules",
        "cell 1: line 2: import outside the allowed modules",
        "cell 1: line 3: import outside the allowed modules",
        "cell 2: line 1: not plain Python (syntax error, magic or shell escape)",
        "cell 3: line 1: not plain Python (syntax error, magic or shell escape)",
    ]


def test_the_script_maps_every_line_to_its_cell() -> None:
    nb = Notebook.parse(document(markdown("x"), code("a = 1\nb = 2"), code(""), code("c = 3\n")))
    script = nb.script()
    assert script.text == "a = 1\nb = 2\n\nc = 3\n"
    assert [script.locate(n) for n in (1, 2, 3, 4)] == [(1, 1), (1, 2), (2, 1), (3, 1)]
    with pytest.raises(NotebookError):
        script.locate(9)
    assert nb.script_name().startswith("flow_")
    assert nb.script_name().endswith(".py")
    assert sha256(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
