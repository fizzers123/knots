"""Capability folders for the API's notebook sources, written from ``connectors/`` into a
temporary directory with the model of NB-011's ``_split`` generator
(``packages/connector-sdk/tests/content/declared_requests/test_notebook_compiler.py``):
the manifest's source plus one intake notebook for a definition's source block and one
requests notebook for its connector block's queries. No Act notebook (NB-050). Until
NB-020 ships ``capabilities/``, nothing of this is committed as content.
"""

import json
from pathlib import Path
from typing import Final

from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.content.safe_yaml import load_yaml
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import CODE_CONNECTORS

ROOT: Final = Path(__file__).resolve().parents[4]
CONNECTORS: Final = ROOT / "connectors"

type Json = dict[str, JsonValue]

REQUESTS_CODE: Final = (
    "import knots\n"
    "q = knots.request()\n"
    'fetched = knots.fetch("query")\n'
    "knots.answer([dict(i.data) for i in fetched], list(fetched), truncated=fetched.truncated)\n"
)
INTAKE_CODE: Final = "import knots\nknots.tick()\n"


def _mapping(value: JsonValue) -> Json:
    assert isinstance(value, dict)
    return value


def notebook(meta: Json, code: str) -> bytes:
    document: Json = {
        "nbformat": 4,
        "nbformat_minor": 5,
        "metadata": {"knots": meta},
        "cells": [
            {
                "cell_type": "code",
                "metadata": {},
                "source": code,
                "outputs": [],
                "execution_count": None,
            }
        ],
    }
    return json.dumps(document, indent=1).encode("utf-8")


def split(definition: Json) -> tuple[str, Json, dict[str, Json]]:
    """``(home capability, source manifest, {stem: metadata.knots})`` of one definition."""
    source_id = str(definition["id"])
    all_requests = _mapping(definition["requests"])
    capabilities = definition["capabilities"]
    assert isinstance(capabilities, list)
    home = str(capabilities[0])
    base_paths: Json = {}
    health: str | None = None
    notebooks: dict[str, Json] = {}

    def request(name: str, record: JsonValue = None) -> Json:
        found = _mapping(all_requests[name])
        return {**found, "record": record} if record is not None else dict(found)

    def reads(block: Json) -> Json:
        found: Json = {}
        for read in ("events", "inventory"):
            plan = block.get(read)
            if isinstance(plan, dict):
                found[str(plan["request"])] = request(str(plan["request"]), plan["record"])
        return found

    source = definition.get("source")
    if isinstance(source, dict):
        base_paths["source"] = source["basePath"]
        health = str(_mapping(source["health"])["request"])
        notebooks[f"bronze-{source_id}"] = {
            "kind": "bronze_intake",
            "capability": home,
            "source": source_id,
            "outputs": [f"bronze.{source_id}"],
            "requests": {health: request(health), **reads(source)},
        }
    connector = definition.get("connector")
    if isinstance(connector, dict):
        base_paths["connector"] = connector["basePath"]
        declared = reads(connector)
        if isinstance(connector.get("health"), dict):
            health = str(_mapping(connector["health"])["request"])
            declared[health] = request(health)
        queries = _mapping(connector.get("queries") or {})
        for ref in queries.values():
            name = str(_mapping(ref)["request"])
            declared[name] = request(name)
        if queries:
            notebooks[f"bronze-{source_id}-requests"] = {
                "kind": "bronze_requests",
                "capability": home,
                "source": source_id,
                "outputs": [f"bronze.{source_id}"],
                "requests": declared,
                "queryKinds": list[JsonValue](sorted(queries)),
            }
    manifest: Json = {
        "product": definition["product"],
        "capabilities": definition["capabilities"],
        "auth": definition["auth"],
        "headers": definition.get("headers", {}),
        "basePaths": base_paths,
        "limits": definition.get("limits", {}),
    }
    if health is not None:
        manifest["health"] = health
    return home, manifest, notebooks


def write_capabilities(root: Path, ids: list[str] | None = None) -> Path:
    """``root`` filled with one folder per home capability of the shipped definitions
    (``ids`` or all of them but the code connectors); returns ``root``."""
    folders: dict[str, tuple[Json, dict[str, Json]]] = {}
    chosen = ids if ids is not None else sorted(p.name for p in CONNECTORS.iterdir())
    for connector_id in chosen:
        path = CONNECTORS / connector_id / "connector.yaml"
        if connector_id in CODE_CONNECTORS or not path.is_file():
            continue
        definition = load_yaml(path.read_bytes())
        assert isinstance(definition, dict)
        home, manifest, notebooks = split(definition)
        sources, stems = folders.setdefault(home, ({}, {}))
        sources[connector_id] = manifest
        stems.update(notebooks)
    for capability, (sources, stems) in folders.items():
        folder = root / capability
        folder.mkdir(parents=True, exist_ok=True)
        text = json.dumps({"schemaVersion": 1, "capability": capability, "sources": sources})
        (folder / "capability.yaml").write_text(text, encoding="utf-8")
        for stem, meta in stems.items():
            code = REQUESTS_CODE if stem.endswith("-requests") else INTAKE_CODE
            (folder / file_of(stem)).parent.mkdir(exist_ok=True)
            (folder / file_of(stem)).write_bytes(notebook(meta, code))
    return root


def requests_sources(root: Path) -> set[str]:
    """The sources with a requests notebook in ``root``."""
    return {
        p.stem.removeprefix("bronze-").removesuffix("-requests")
        for p in root.glob("*/bronze/bronze-*-requests.ipynb")
    }
