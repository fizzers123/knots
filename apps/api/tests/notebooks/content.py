"""The content of the test repository: a Detection folder (``capabilities/detection/``) with
the CN-011 examples restated as ``capability.yaml`` plus ``metadata.knots`` (NB-011's test
content), and a UEBA folder with a Decide notebook. All data is synthetic: the mock world's
paths, the demo's slot name, no secret.
"""

import copy
import json
from pathlib import Path

from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.base import JsonValue

Json = dict[str, JsonValue]
ROOT = Path(__file__).resolve().parents[4]
FLOW_SCENARIOS = ROOT / "flows" / "defender-xdr" / "scenarios"
DET = "capabilities/detection"
UEBA = "capabilities/ueba"

XDR_SOURCE = """\
  defender-xdr:
    product: Microsoft Defender XDR
    capabilities: [detection]
    auth:
      scheme: bearer
      slot: api-token
    headers:
      X-Mock-World-Tenant: "{{ instance.tenant }}"
    basePaths: { source: /graph/defender-xdr/v1.0/security }
    health: health
    limits: { pageSize: 500, maxPages: 200 }
"""
MDE_SOURCE = """\
  defender-endpoint:
    product: Microsoft Defender for Endpoint
    capabilities: [detection]
    auth: { scheme: bearer, slot: api-token }
    headers: { X-Mock-World-Tenant: "{{ instance.tenant }}" }
    basePaths: { source: /mde/api, connector: /mde/api }
    health: health
"""
MANIFEST_HEAD = """\
schemaVersion: 1
capability: detection
ownerGroupId: ciso-office
datasets: [alerts, detection_events, indicators]
sources:
"""
UEBA_MANIFEST = """\
schemaVersion: 1
capability: ueba
datasets: [user_activity, peer_baselines]
"""

HEALTH: Json = {
    "effect": "read",
    "method": "GET",
    "path": "/health",
    "response": {"model": "health_report"},
}
ALERTS_V2: Json = {
    "effect": "read",
    "method": "GET",
    "path": "/alerts_v2",
    "query": {"since": "{{ cursor.since | iso8601 }}", "top": "{{ page.size }}"},
    "response": {"envelope": {"list": "value", "next": "@odata.nextLink"}},
    "paging": {"strategy": "next_link", "keep": ["since", "until", "skip", "top"]},
    "record": {
        "id": "/@knots.event/id",
        "kind": "/@knots.event/kind",
        "occurredAt": "/@knots.event/occurredAt",
        "entityIds": "/@knots.event/entityIds",
        "payload": {"from": "", "drop": ["/@knots.event"]},
    },
}
QUERY: Json = {
    "effect": "read",
    "method": "POST",
    "path": "/query/{{ query.kind | segment }}",
    "body": "{{ params | json }}",
    "response": {
        "envelope": {"list": "value", "next": "@odata.nextLink"},
        "truncated": "/@knots.truncated",
    },
}
ACTION: Json = {
    "effect": "write",
    "method": "POST",
    "path": "/actions/{{ action.id | segment }}",
    "body": {
        "parameters": "{{ params | json }}",
        "parametersType": "{{ action.paramsType }}",
    },
    "dryRun": {"native": "/dryRun"},
    "idempotency": {"header": "Idempotency-Key"},
    "response": {"model": "execution_result"},
}
QUERY_KINDS = ["device", "device_timeline", "alerts", "machine_actions", "indicators"]

INTAKE = "bronze-defender-xdr"
REQUESTS = "bronze-defender-endpoint-requests"
ISOLATE = "act-defender-endpoint-endpoint-isolate"
SILVER = "silver-defender-xdr"
GOLD = "gold"
DECIDE = "decide-ueba-user-risk"
CODE = "import knots\n"
TEST = b'"""The test of the notebook (replayed responses)."""\n'


def manifest_text(*replacements: str) -> str:
    """The Detection manifest, each ``old`` text (exactly once) replaced by ``new``."""
    text = MANIFEST_HEAD + XDR_SOURCE + MDE_SOURCE
    for old, new in zip(replacements[::2], replacements[1::2], strict=True):
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return text


def intake() -> Json:
    return {
        "kind": "bronze_intake",
        "capability": "detection",
        "source": "defender-xdr",
        "outputs": ["bronze.defender-xdr"],
        "requests": {"health": copy.deepcopy(HEALTH), "alerts_v2": copy.deepcopy(ALERTS_V2)},
    }


def requests() -> Json:
    return {
        "kind": "bronze_requests",
        "capability": "detection",
        "source": "defender-endpoint",
        "outputs": ["bronze.defender-endpoint"],
        "requests": {"health": copy.deepcopy(HEALTH), "query": copy.deepcopy(QUERY)},
        "queryKinds": [*QUERY_KINDS],
    }


def act() -> Json:
    return {
        "kind": "act",
        "capability": "detection",
        "source": "defender-endpoint",
        "action": "endpoint.isolate",
        "requests": {"action": copy.deepcopy(ACTION)},
    }


def silver() -> Json:
    return {
        "kind": "silver",
        "capability": "detection",
        "source": "defender-xdr",
        "inputs": [{"dataset": "bronze.defender-xdr"}],
        "outputs": ["silver.signals"],
    }


def gold() -> Json:
    return {
        "kind": "gold",
        "capability": "detection",
        "inputs": [{"dataset": "silver.signals"}],
        "outputs": ["gold.detection.alerts"],
        "schedule": {"everySeconds": 5},
    }


def decide() -> Json:
    return {"kind": "decide", "capability": "ueba", "decisionPoint": "ueba_user_risk"}


def notebook(meta: Json | None, code: str = CODE, markdown: str = "# A notebook\n") -> bytes:
    """An nbformat 4 notebook with ``metadata.knots``, a markdown and a code cell."""
    metadata: Json = {"kernelspec": {"name": "python3", "display_name": "Python 3"}}
    if meta is not None:
        metadata["knots"] = meta
    document: Json = {
        "nbformat": 4,
        "nbformat_minor": 5,
        "metadata": metadata,
        "cells": [
            {"cell_type": "markdown", "metadata": {}, "source": [markdown]},
            {
                "cell_type": "code",
                "metadata": {},
                "source": code,
                "outputs": [],
                "execution_count": None,
            },
        ],
    }
    return json.dumps(document, indent=1).encode("utf-8")


def notebook_test(folder: str, stem: str) -> str:
    return f"{folder}/tests/test_{stem.replace('-', '_')}.py"


DETECTION: dict[str, Json] = {
    INTAKE: intake(),
    REQUESTS: requests(),
    ISOLATE: act(),
    SILVER: silver(),
    GOLD: gold(),
}


def flow_scenarios(folder: str, stem: str) -> dict[str, bytes]:
    """The Defender XDR flow's two scenarios and their payloads, as a notebook's."""
    files: dict[str, bytes] = {}
    for path in sorted(FLOW_SCENARIOS.rglob("*")):
        if path.is_file():
            relative = path.relative_to(FLOW_SCENARIOS).as_posix()
            files[f"{folder}/scenarios/{stem}/{relative}"] = path.read_bytes()
    return files


def detection_files(**metas: Json | None) -> dict[str, bytes]:
    """The Detection folder: the manifest, the five notebooks with their tests and the
    flow kinds' scenarios. A keyword (stem with ``_`` for ``-``) replaces a notebook's
    metadata; ``None`` leaves it out."""
    chosen: dict[str, Json | None] = {k: copy.deepcopy(v) for k, v in DETECTION.items()}
    for key, meta in metas.items():
        chosen[key.replace("_", "-")] = meta
    files: dict[str, bytes] = {f"{DET}/capability.yaml": manifest_text().encode()}
    for stem, meta in chosen.items():
        if meta is None:
            continue
        files[f"{DET}/{file_of(stem)}"] = notebook(meta)
        files[notebook_test(DET, stem)] = TEST
        if stem in (SILVER, GOLD):
            files.update(flow_scenarios(DET, stem))
    return files


def ueba_files() -> dict[str, bytes]:
    files: dict[str, bytes] = {
        f"{UEBA}/capability.yaml": UEBA_MANIFEST.encode(),
        f"{UEBA}/{file_of(DECIDE)}": notebook(decide()),
        notebook_test(UEBA, DECIDE): TEST,
    }
    files.update(flow_scenarios(UEBA, DECIDE))
    return files


def flat_layout(files: dict[str, bytes]) -> dict[str, bytes]:
    """FT-012: the same files in the flat layout of before the move (every notebook at
    ``capabilities/<capability>/<stem>.ipynb``), as an installation from before it holds."""
    found: dict[str, bytes] = {}
    for path, data in files.items():
        parts = path.split("/")
        if path.endswith(".ipynb") and len(parts) == 4:
            path = "/".join((*parts[:2], parts[3]))
        found[path] = data
    return found
