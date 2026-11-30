"""Shared content of the declared-request tests (NB-011): a Detection folder whose sources
and notebooks restate the CN-011 examples (``../fixtures/*.yaml``) as ``capability.yaml``
plus ``metadata.knots``. Every refusal test changes one value of one of them. All data is
synthetic: the mock world's paths, the demo's slot name, no secret.
"""

import copy
import json
from collections.abc import Mapping

from vibesoar_connector_sdk.content.capability import (
    CapabilityFolder,
    read_capability,
    read_manifest,
)
from vibesoar_connector_sdk.content.guardrails import DEFAULT_KINDS, KindRegistry
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.content.notebooks import (
    NotebookCompilation,
    NotebookRefusedError,
    compile_notebook,
    read_notebook,
)
from vibesoar_connector_sdk.content.refusals import Guardrail, RefusalReason
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import NotebookRefusal

Json = dict[str, JsonValue]
Found = set[tuple[str, RefusalReason | NotebookRefusal, Guardrail | None]]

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
ownerGroupId: soc-l2
datasets: [alerts, detection_events, indicators]
sources:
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
MACHINES_BY_NAME: Json = {
    "effect": "read",
    "method": "GET",
    "path": "/machines",
    "params": {"name": "hostname"},
    "query": {"$filter": "computerDnsName eq {{ name | odata_string }}", "$top": "2"},
    "response": {"envelope": {"list": "value", "next": "@odata.nextLink"}},
}
MACHINE_ISOLATE: Json = {
    "effect": "write",
    "method": "POST",
    "path": "/machines/{{ machineId | segment }}/isolate",
    "params": {
        "machineId": {"pattern": "^[0-9a-f]{40}$"},
        "comment": {"maxLength": 1000},
        "isolationType": {"pattern": "^(Full|Selective)$"},
    },
    "body": {"Comment": "{{ comment }}", "IsolationType": "{{ isolationType }}"},
    "idempotency": "none",
}
QUERY_KINDS = ["device", "device_timeline", "alerts", "machine_actions", "indicators"]

INTAKE = "bronze-defender-xdr"
REQUESTS = "bronze-defender-endpoint-requests"
ISOLATE = "act-defender-endpoint-endpoint-isolate"
RELEASE = "act-defender-endpoint-endpoint-release-isolation"
CODE = "import knots\n\nknots.tick()\n"
TEST = b'"""The test of the notebook (replayed responses)."""\n'


def manifest_text(*replacements: str, xdr: str = XDR_SOURCE, mde: str = MDE_SOURCE) -> str:
    """The Detection manifest, each ``old`` text (exactly once) replaced by ``new``."""
    text = MANIFEST_HEAD + xdr + mde
    assert len(replacements) % 2 == 0
    for old, new in zip(replacements[::2], replacements[1::2], strict=True):
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return text


def _requests(**declared: Json) -> Json:
    found: Json = {name: copy.deepcopy(request) for name, request in declared.items()}
    return found


def intake() -> Json:
    """``bronze-defender-xdr``: defender-xdr v1's source block."""
    return {
        "kind": "bronze_intake",
        "capability": "detection",
        "source": "defender-xdr",
        "outputs": ["bronze.defender-xdr"],
        "requests": _requests(health=HEALTH, alerts_v2=ALERTS_V2),
    }


def requests() -> Json:
    """``bronze-defender-endpoint-requests``: defender-endpoint v1's queries."""
    return {
        "kind": "bronze_requests",
        "capability": "detection",
        "source": "defender-endpoint",
        "outputs": ["bronze.defender-endpoint"],
        "requests": _requests(health=HEALTH, query=QUERY),
        "queryKinds": [*QUERY_KINDS],
    }


def act(action: str = "endpoint.isolate", **declared: JsonValue) -> Json:
    """An Act notebook of defender-endpoint: v1's declarative ``action`` request, or the
    requests given (several: the script form of v2)."""
    return {
        "kind": "act",
        "capability": "detection",
        "source": "defender-endpoint",
        "action": action,
        "requests": dict(declared) if declared else {"action": copy.deepcopy(ACTION)},
    }


def script_act() -> Json:
    """v2's ``endpoint.isolate``: look up, then isolate, as the notebook's code."""
    return act(
        machines_by_name=copy.deepcopy(MACHINES_BY_NAME),
        machine_isolate=copy.deepcopy(MACHINE_ISOLATE),
    )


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


def notebook(meta: Json | None, code: str = CODE) -> bytes:
    """An nbformat 4 notebook with ``metadata.knots`` and one code cell."""
    metadata: Json = {"kernelspec": {"name": "python3", "display_name": "Python 3"}}
    if meta is not None:
        metadata["knots"] = meta
    document: Json = {
        "nbformat": 4,
        "nbformat_minor": 5,
        "metadata": metadata,
        "cells": [
            {"cell_type": "markdown", "metadata": {}, "source": ["# A notebook\n"]},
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


def compiled(
    stem: str,
    meta: Json,
    manifest: str | None = None,
    *,
    capability: Capability = Capability.DETECTION,
    code: str = CODE,
    test: bytes | None = TEST,
    namespaces: frozenset[str] = frozenset(),
    kinds: KindRegistry = DEFAULT_KINDS,
) -> NotebookCompilation:
    """One notebook read and compiled with its source of the (given) manifest."""
    file = read_manifest(capability, manifest if manifest is not None else manifest_text())
    read = read_notebook(capability, stem, notebook(meta, code))
    return compile_notebook(
        read, file.source(read.meta.source), test=test, namespaces=namespaces, kinds=kinds
    )


def refused(
    stem: str,
    meta: Json,
    manifest: str | None = None,
    *,
    capability: Capability = Capability.DETECTION,
    test: bytes | None = TEST,
    namespaces: frozenset[str] = frozenset(),
    kinds: KindRegistry = DEFAULT_KINDS,
) -> Found:
    """Every ``(path, reason, guardrail)`` the notebook (or its manifest) is refused with."""
    try:
        compiled(
            stem,
            meta,
            manifest,
            capability=capability,
            test=test,
            namespaces=namespaces,
            kinds=kinds,
        )
    except NotebookRefusedError as error:
        return {(r.path, r.reason, r.guardrail) for r in error.refusals}
    msg = "the notebook was not refused"
    raise AssertionError(msg)


def folder_files(**notebooks: Json | None) -> dict[str, bytes]:
    """The Detection folder: the manifest, the five notebooks and their tests. A keyword
    replaces a notebook's metadata (by stem with ``_`` for ``-``); ``None`` leaves it out."""
    metas: dict[str, Json | None] = {
        INTAKE: intake(),
        REQUESTS: requests(),
        ISOLATE: act(),
        "silver-defender-xdr": silver(),
        "gold": gold(),
    }
    for key, meta in notebooks.items():
        metas[key.replace("_", "-")] = meta
    files: dict[str, bytes] = {"capability.yaml": manifest_text().encode("utf-8")}
    for stem, meta in metas.items():
        if meta is None:
            continue
        files[file_of(stem)] = notebook(meta)
        files[f"tests/test_{stem.replace('-', '_')}.py"] = TEST
    return files


def folder(files: Mapping[str, bytes] | None = None) -> CapabilityFolder:
    return read_capability(Capability.DETECTION, files if files is not None else folder_files())
