"""The Bronze baseline of ``capabilities/`` (NB-020, ADR 0021 section 9 step 1): written once
from ``connectors/``, then compared with it.

Each of the 19 connector definitions (the 17 of CN-013, ``databricks-lakehouse`` and
``exabeam``, FT-021) becomes, in the folder of its home capability
(``vibesoar_contracts.capability_data``, ``home_sources``):

- ``sources.<id>`` in ``capability.yaml`` (ND1): the definition without ``requests``,
  ``actions`` and ``queries``, with the base path of each block it has. A product with a
  connector block only reads its own events and inventory there, so its ``source`` base
  path is the connector's (NB-011's layout rule), and the product's published rate
  limits (``rateLimits``, :data:`RATE_LIMITS`, NB-094): data a connector definition cannot
  hold;
- ``bronze/bronze-<id>.ipynb`` (an intake notebook, in its kind's folder since FT-012)
  when the definition reads events and inventory: the source block, or for a
  connector-only product the connector block's ``events`` and ``inventory`` reads, each
  with its record mapping (ND2), and ``health``.
  Its tick sends exactly that read: ``knots.fetch(<events request>, since=knots.cursor())``
  for ``events``, ``knots.fetch(<inventory request>)`` for ``inventory``. It never proposes a
  cursor: the intake keeps today's cursor (ND5). A product KNOTS only reads events from,
  without inventory (``exabeam``, FT-021), gets an events-only intake notebook;
- ``bronze/bronze-<id>-requests.ipynb`` (a requests notebook) when the connector block has
  queries: the connector block without its actions (its health, its reads, its query
  requests) and the query kinds. Each query fetches the request of its kind with the
  query's params (the broker renders them, as ``query(kind, params)`` today) and answers
  every sealed item it got, citing at most 64 of them;
- ``tests/test_bronze_<id>[_requests].py``, ``fixtures/<id>/<request>.json`` (the
  definition's fixtures) and ``scenarios/<stem>/<id>.yaml`` (the definition's scenarios
  that only read: ``fetch`` steps to the intake notebook, ``query`` steps to the requests
  notebook; a scenario with an ``action`` step belongs to the Act notebooks of NB-050).

The actions stay in ``connectors/`` until NB-050 (``act-*`` notebooks).

``write`` writes the files (and refuses to overwrite a folder that differs, unless
``--force``); from then on they are content and a change is a new version through the life
cycle (NB-015), never a re-run of this script. ``check`` compiles every folder with NB-011's
rules and compares each notebook's compiled requests, blocks and query kinds with its
connector definition's (the same request specs, record mappings, queries, limits, auth,
headers and product; the capabilities may add the home), and that the files are the ones
this script writes. Problems name the file and the field, never a value.

    uv run python scripts/capabilities_baseline.py write
    uv run python scripts/capabilities_baseline.py check
"""

import argparse
import json
import re
import sys
import textwrap
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from vibesoar_connector_sdk.content import compile_definition
from vibesoar_connector_sdk.content.capability import read_capability_directory
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.content.notebooks import NotebookRefusedError
from vibesoar_connector_sdk.content.safe_yaml import load_yaml
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.config import DEFAULT_OWNER_GROUP
from vibesoar_contracts.connector_content import CODE_CONNECTORS
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import NotebookKind

ROOT: Final = Path(__file__).resolve().parents[1]
CONNECTORS: Final = ROOT / "connectors"
CAPABILITIES: Final = ROOT / "capabilities"
MAX_REFS: Final = 64
"""Sealed items an answer cites at most (``knots.protocol.MAX_REFS``)."""
SINCE: Final = "2026-10-28T07:00:00+00:00"
"""The cursor of the generated intake tests."""
SOURCE_NAMESPACES: Final[Mapping[str, frozenset[str]]] = {
    "active-directory": frozenset({"directory"}),
    "entra-id": frozenset({"entra"}),
    "citrix": frozenset({"citrix"}),
}
"""The action namespaces a source's ambiguous query kinds (``user``, ``sessions``) resolve
in while it has no Act notebook (NB-011, ``vibesoar_worker.notebooks.folder``)."""

Json = dict[str, JsonValue]

RATE_LIMITS: Final[Mapping[str, Mapping[str, Json]]] = {
    "defender-endpoint": {
        "list-alerts": {
            "windows": [{"calls": 100, "seconds": 60}, {"calls": 1500, "seconds": 3600}],
            "requests": ["alerts"],
            "queryKinds": ["alerts"],
        },
        "list-machines": {
            "windows": [{"calls": 100, "seconds": 60}, {"calls": 1500, "seconds": 3600}],
            "requests": ["machines"],
        },
    },
    "defender-office": {
        "activity-feed": {
            "windows": [{"calls": 2000, "seconds": 60}],
            "requests": ["subscriptions_content"],
        },
    },
    "defender-xdr": {
        "security-alerts": {"windows": [{"calls": 150, "seconds": 60}], "requests": ["alerts_v2"]},
    },
    "entra-id": {
        "sign-in-logs": {
            "windows": [{"calls": 5, "seconds": 10}],
            "requests": ["audit_logs_sign_ins"],
            "queryKinds": ["sign_ins"],
        },
    },
    "entra-id-protection": {
        "identity-protection": {
            "windows": [{"calls": 1, "seconds": 1}],
            "requests": ["risk_detections"],
        },
    },
    "sentinel": {
        "log-analytics-query": {
            "windows": [{"calls": 200, "seconds": 30}],
            "requests": ["security_alert"],
        },
    },
    "exabeam": {
        "public-apis": {
            "windows": [{"calls": 100, "seconds": 60}],
            "requests": ["search_alerts"],
        },
    },
}
"""The products' published rate limits (NB-094), per source and budget: what each
``sources.<id>.rateLimits`` of ``capability.yaml`` declares. A product without a published
limit (Tenable, ServiceNow, Fortinet, ANY.RUN) declares none. The content holds no
vendor address (``capabilities/`` is fictional data only, ``reference`` stays unset); the
sources are, by budget:

- ``list-alerts``: learn.microsoft.com/en-us/defender-endpoint/api/get-alerts
- ``list-machines``: learn.microsoft.com/en-us/defender-endpoint/api/get-machines
- ``activity-feed``: learn.microsoft.com/en-us/office/office-365-management-api/
  office-365-management-activity-api-reference ("API throttling", the tenant baseline)
- ``security-alerts``, ``sign-in-logs``, ``identity-protection``:
  learn.microsoft.com/en-us/graph/throttling-limits
- ``log-analytics-query``: learn.microsoft.com/en-us/azure/azure-monitor/service-limits
  ("Query API")
- ``public-apis``: developers.exabeam.com/exabeam/docs/api-keys ("API Rate Limits": 100
  requests in 1 minute per client source IP address; the authentication API's 50 in 5
  minutes is the token request's, which the broker sends at most once per token)
"""


class BaselineError(ValueError):
    """``connectors/`` is not the shape this script splits (a definition changed)."""


def homes() -> dict[str, Capability]:
    """Every content source's home capability (NB2), from the code contracts."""
    return {
        source: contract.capability
        for contract in CAPABILITY_CONTRACTS.values()
        for source in contract.home_sources
    }


NO_NOTEBOOKS: Final = frozenset({"taxii-cti-publish"})
"""Definitions that never become notebooks (AN-034): ``taxii-cti-publish`` is the push
collection's writer, called only by the publish step ``cti-sightings`` through the content
runtime; no Act notebook may implement its POST in that step's place (ADR 0030 CT6)."""


def definition_ids() -> list[str]:
    return sorted(
        p.name
        for p in CONNECTORS.iterdir()
        if (p / "connector.yaml").is_file()
        and p.name not in CODE_CONNECTORS
        and p.name not in NO_NOTEBOOKS
    )


def _mapping(value: JsonValue) -> Json:
    if not isinstance(value, dict):
        msg = "a mapping was expected"
        raise TypeError(msg)
    return value


def _snake(stem: str) -> str:
    return stem.replace("-", "_")


@dataclass
class Read:
    """An ``events`` or ``inventory`` read of a block: its request and its record mapping."""

    operation: str
    request: str
    record: Json


@dataclass
class Split:
    """One definition as manifest source plus Bronze notebooks."""

    source_id: str
    home: Capability
    product: str
    manifest: Json
    reads: list[Read] = field(default_factory=list)
    """The intake notebook's reads; empty: no intake notebook."""
    intake: Json | None = None
    requests: Json | None = None
    query_requests: dict[str, list[str]] = field(default_factory=dict)
    """Request name to the query kinds it answers, in the definition's order."""

    @property
    def intake_stem(self) -> str:
        return f"bronze-{self.source_id}"

    @property
    def requests_stem(self) -> str:
        return f"bronze-{self.source_id}-requests"


def _reads(block: Json) -> list[Read]:
    found: list[Read] = []
    for operation in ("events", "inventory"):
        plan = block.get(operation)
        if isinstance(plan, dict):
            found.append(Read(operation, str(plan["request"]), _mapping(plan["record"])))
    return found


def split(definition: Json, home: Capability) -> Split:
    """A definition as NB-020 writes it (the model of NB-011's ``_split`` test).

    The folder is the source's home (``CapabilityManifest``), so the home capability is
    always among the capabilities it serves.
    """
    source_id = str(definition["id"])
    all_requests = _mapping(definition["requests"])
    source = definition.get("source")
    connector = definition.get("connector")

    def request(name: str, record: JsonValue = None) -> Json:
        found = dict(_mapping(all_requests[name]))
        if record is not None:
            found["record"] = record
        return found

    base_paths: Json = {}
    health: str | None = None
    capabilities = definition["capabilities"]
    if not isinstance(capabilities, list):
        raise BaselineError
    served = [str(c) for c in capabilities]
    if home.value not in served:
        served.append(home.value)
    result = Split(source_id, home, str(definition["product"]), {})
    intake_block: Json | None = None
    if isinstance(source, dict):
        base_paths["source"] = source["basePath"]
        intake_block = source
    if isinstance(connector, dict):
        if intake_block is None and _reads(connector):
            base_paths["source"] = connector["basePath"]
            intake_block = connector
        base_paths["connector"] = connector["basePath"]
    if intake_block is not None:
        health = str(_mapping(intake_block["health"])["request"])
        result.reads = _reads(intake_block)
        declared: Json = {health: request(health)}
        for read in result.reads:
            declared[read.request] = request(read.request, read.record)
        result.intake = {
            "kind": NotebookKind.BRONZE_INTAKE.value,
            "capability": home.value,
            "source": source_id,
            "outputs": [f"bronze.{source_id}"],
            "requests": declared,
        }
    if isinstance(connector, dict):
        queries = _mapping(connector.get("queries") or {})
        declared = {}
        if isinstance(connector.get("health"), dict):
            health = str(_mapping(connector["health"])["request"])
            declared[health] = request(health)
        for read in _reads(connector):
            declared[read.request] = request(read.request, read.record)
        for kind, ref in queries.items():
            name = str(_mapping(ref)["request"])
            declared[name] = request(name)
            result.query_requests.setdefault(name, []).append(kind)
        if queries:
            result.requests = {
                "kind": NotebookKind.BRONZE_REQUESTS.value,
                "capability": home.value,
                "source": source_id,
                "outputs": [f"bronze.{source_id}"],
                "requests": declared,
                "queryKinds": list[JsonValue](sorted(queries)),
            }
    manifest: Json = {
        "product": definition["product"],
        "capabilities": list[JsonValue](served),
        "auth": definition["auth"],
    }
    if definition.get("headers"):
        manifest["headers"] = definition["headers"]
    manifest["basePaths"] = base_paths
    if health is not None:
        manifest["health"] = health
    if definition.get("limits"):
        manifest["limits"] = definition["limits"]
    if source_id in RATE_LIMITS:
        manifest["rateLimits"] = {k: dict(v) for k, v in RATE_LIMITS[source_id].items()}
    result.manifest = manifest
    return result


_PLAIN: Final = re.compile(r"^[A-Za-z/][A-Za-z0-9_./-]*$")
_PRETTIER_SINGLE_QUOTED: Final = "'{}'"
_KEYWORDS: Final = frozenset({"true", "false", "null", "yes", "no", "on", "off", "y", "n"})


def _scalar(value: JsonValue) -> str:
    """A YAML scalar: plain where it cannot be read as anything else, else JSON quoted."""
    if isinstance(value, str) and _PLAIN.match(value) and value.lower() not in _KEYWORDS:
        return value
    if isinstance(value, str) and '"' in value and "'" not in value:
        return _PRETTIER_SINGLE_QUOTED.format(value)
    return json.dumps(value, ensure_ascii=False)


def _docstring(*paragraphs: str) -> str:
    """A module docstring, wrapped at 92 columns."""
    text = "\n\n".join(textwrap.fill(p, 92) for p in paragraphs)
    return f'"""{text}"""'


def _flow(value: JsonValue) -> str:
    """A small mapping or list in YAML's flow style (JSON values, plain keys)."""
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{k}: {_flow(v)}" for k, v in value.items()) + " }"
    if isinstance(value, list):
        return "[" + ", ".join(_flow(v) for v in value) + "]"
    return _scalar(value)


def manifest_yaml(capability: Capability, splits: Sequence[Split]) -> str:
    """The capability folder's manifest.

    ``ownerGroupId`` is today's default group (ADR 0024 M1), until a team changes it.
    """
    contract = CAPABILITY_CONTRACTS[capability]
    lines = [
        "# KNOTS capability folder (ADR 0021 section 2, ND1): the home sources of this",
        "# capability. Each source is its connector definition without requests, actions and",
        "# queries (connectors/<id>/connector.yaml, version 1); its notebooks declare the",
        "# requests. Written once by scripts/capabilities_baseline.py (NB-020); from now on",
        "# content: a change is a new version through the life cycle (NB-015).",
        "schemaVersion: 1",
        f"capability: {capability.value}",
        f"ownerGroupId: {DEFAULT_OWNER_GROUP}",
        f"datasets: {_flow([d.name for d in contract.datasets])}",
        "sources:",
    ]
    for item in splits:
        lines.append(f"  {item.source_id}:")
        for key, value in item.manifest.items():
            if key == "headers" and isinstance(value, dict):
                lines.append("    headers:")
                lines += [f"      {k}: {_scalar(v)}" for k, v in value.items()]
            elif key == "rateLimits" and isinstance(value, dict):
                lines.append("    rateLimits:")
                for budget, limit in value.items():
                    lines.append(f"      {budget}:")
                    lines += [f"        {k}: {_flow(v)}" for k, v in _mapping(limit).items()]
            elif isinstance(value, dict | list):
                lines.append(f"    {key}: {_flow(value)}")
            else:
                lines.append(f"    {key}: {_scalar(value)}")
    return "\n".join(lines) + "\n"


def _cell(kind: str, text: str) -> Json:
    lines = text.splitlines(keepends=True)
    if lines and lines[-1].endswith("\n"):
        lines[-1] = lines[-1][:-1]
    cell: Json = {"cell_type": kind, "metadata": {}, "source": list[JsonValue](lines)}
    if kind == "code":
        cell["execution_count"] = None
        cell["outputs"] = []
    return cell


def notebook_bytes(meta: Json, cells: Sequence[Json]) -> bytes:
    document: Json = {
        "cells": list[JsonValue](cells),
        "metadata": {
            "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
            "knots": meta,
            "language_info": {"name": "python"},
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    return (json.dumps(document, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def intake_notebook(item: Split) -> bytes:
    """The Bronze intake notebook of a source.

    A source with events only (FT-021) has no inventory read: every tick is an events tick.
    """
    if item.intake is None:
        raise BaselineError
    reads = {read.operation: read.request for read in item.reads}
    intro = f"""# {item.product}: Bronze intake

The intake notebook of `{item.source_id}` (ADR 0021 section 4, NB3): one tick per read of
its caller, `events` from the caller's cursor (the signal intake, VS-020) or `inventory`
(the inventory sync, UEBA, the firewall). Each tick sends its one declared read. The
broker attaches the credential, follows the declared paging, maps every item with the
declared record (ND2) and seals it into Bronze before this notebook sees it (ND3); the
caller delivers the sealed items, so this notebook neither filters nor rewrites them.

It never proposes a cursor (`knots.advance`): the intake keeps today's cursor (ND5).

Written once from `connectors/{item.source_id}/connector.yaml` (version 1) by
`scripts/capabilities_baseline.py` (NB-020); it sends today's requests byte for byte
(`packages/connectors-mock/tests/remote/test_notebook_equivalence.py`).
"""
    events = reads.get("events")
    inventory = reads.get("inventory")
    if events is None:
        raise BaselineError
    tick = "import knots\n\ntick = knots.tick()\n"
    if inventory is None:
        body = f'knots.fetch("{events}", since=knots.cursor())\n'
    else:
        body = (
            'if tick.operation == "events":\n'
            f'    knots.fetch("{events}", since=knots.cursor())\n'
            "else:\n"
            f'    knots.fetch("{inventory}")\n'
        )
    cells = [
        _cell("markdown", intro),
        _cell("code", tick),
        _cell("markdown", "## The read of this tick\n"),
        _cell("code", body),
    ]
    return notebook_bytes(item.intake, cells)


def requests_notebook(item: Split) -> bytes:
    if item.requests is None:
        raise BaselineError
    kinds = ", ".join(
        f"`{k}`" for k in sorted(k for ks in item.query_requests.values() for k in ks)
    )
    intro = f"""# {item.product}: Bronze requests

The requests notebook of `{item.source_id}` (ADR 0021 section 4, NB5): one query per tick,
of the kinds KNOTS asks this product ({kinds}). The query's kind and params come with
the tick; the declared request renders them, as `query(kind, params)` does today. The
broker checks the params against the kind's model, follows the declared paging and seals
every item into Bronze (step `request`) before this notebook sees it (ND3, ND8).

The answer is every item the product returned, as it came, citing the sealed items it was
made from (an answer cites at most {MAX_REFS}); KNOTS validates it against the kind's
result model (CG8).

Written once from `connectors/{item.source_id}/connector.yaml` (version 1) by
`scripts/capabilities_baseline.py` (NB-020); it sends today's requests byte for byte
(`packages/connectors-mock/tests/remote/test_notebook_equivalence.py`).
"""
    head = f"import knots\n\nMAX_REFS = {MAX_REFS}\n\nquery = knots.request()\n"
    names = list(item.query_requests)
    if len(names) == 1:
        fetch = f'fetched = knots.fetch("{names[0]}")\n'
    elif len(names) == 2 and len(item.query_requests[names[0]]) == 1:
        kind = item.query_requests[names[0]][0]
        fetch = (
            f'fetched = knots.fetch("{names[0]}") if query.kind == "{kind}" '
            f'else knots.fetch("{names[1]}")\n'
        )
    else:
        fetch = ""
        for index, name in enumerate(names):
            answered = item.query_requests[name]
            if index == len(names) - 1:
                fetch += "else:\n"
            else:
                test = (
                    f'query.kind == "{answered[0]}"'
                    if len(answered) == 1
                    else f"query.kind in ({', '.join(_scalar(k) for k in answered)})"
                )
                fetch += f"{'if' if index == 0 else 'elif'} {test}:\n"
            fetch += f'    fetched = knots.fetch("{name}")\n'
    answer = (
        "records = [knots.thaw(item.data) for item in fetched]\n"
        "refs = [item.id for item in fetched][:MAX_REFS]\n"
        "knots.answer(records, refs, truncated=fetched.truncated)\n"
    )
    cells = [
        _cell("markdown", intro),
        _cell("code", head),
        _cell("markdown", "## The request of this query\n"),
        _cell("code", fetch),
        _cell("markdown", "## The answer\n"),
        _cell("code", answer),
    ]
    return notebook_bytes(item.requests, cells)


def _set(document: Json, pointer: str, value: JsonValue) -> None:
    """Set ``value`` at a JSON pointer of plain keys (``/@knots.event/id``)."""
    keys = pointer.lstrip("/").split("/")
    for key in keys[:-1]:
        child = document.setdefault(key, {})
        if not isinstance(child, dict):
            raise BaselineError
        document = child
    document[keys[-1]] = value


SYNTHETIC: Final[Mapping[str, JsonValue]] = {
    "kind": "alert",
    "occurredAt": "2026-10-28T07:42:00Z",
    "entityIds": ["device:laptop-zh-0412"],
    "entityId": "device:laptop-zh-0412",
    "displayName": "LAPTOP-ZH-0412",
}


def _element(source_id: str, read: Read) -> Json:
    """One synthetic item of a read, built from its record mapping.

    A pointer that is not a string (payload, attributes) takes the rest of the item and
    gets no synthetic value.
    """
    element: Json = {"title": "Synthetic NB-020 item"}
    for name, pointer in read.record.items():
        if not isinstance(pointer, str):
            continue
        value: JsonValue = SYNTHETIC.get(name)
        if name == "id":
            value = f"{source_id}-nb020-0001"
        if name == "kind" and read.operation == "inventory":
            value = "device"
        _set(element, pointer, value)
    return element


def _envelope(request: Json) -> tuple[str, str | None]:
    response = _mapping(request.get("response") or {})
    envelope = _mapping(response.get("envelope") or {})
    truncated = response.get("truncated")
    return str(envelope["list"]), truncated if isinstance(truncated, str) else None


def _page(request: Json, items: JsonValue, truncated: bool | None = None) -> Json:
    key, pointer = _envelope(request)
    page: Json = {key: items}
    if pointer is not None and truncated is not None:
        _set(page, pointer, truncated)
    return page


def _fixture_ids(path: Path, read: Read, request: Json) -> list[str]:
    body = _mapping(json.loads(path.read_text(encoding="utf-8")))
    key, _ = _envelope(request)
    pointer = str(read.record["id"]).lstrip("/").split("/")
    ids: list[str] = []
    elements = body.get(key)
    if not isinstance(elements, list):
        raise BaselineError
    for element in elements:
        value: JsonValue = element
        for part in pointer:
            value = _mapping(value)[part]
        ids.append(str(value))
    return ids


def _py(value: JsonValue) -> str:
    """A JSON value as a Python literal (``ruff format`` lays it out afterwards)."""
    return repr(value)


def intake_test(item: Split, fixtures: Mapping[str, Path]) -> str:
    if item.intake is None:
        raise BaselineError
    declared = _mapping(item.intake["requests"])
    reads = {read.operation: read for read in item.reads}
    events, inventory = reads["events"], reads.get("inventory")
    events_request = _mapping(declared[events.request])
    fixture = fixtures.get(events.request)
    if fixture is not None:
        ids = _fixture_ids(fixture, events, events_request)
        events_page = ""
        events_replay = "BronzeReplay.load(NOTEBOOK)"
        source_of = f"the fixture `fixtures/{item.source_id}/{events.request}.json`"
    else:
        ids = [f"{item.source_id}-nb020-0001"]
        page = _page(events_request, [_element(item.source_id, events)])
        events_page = f"EVENTS: Final[JsonObject] = {_py(page)}\n"
        events_replay = f'BronzeReplay.load(NOTEBOOK).answer("{events.request}", EVENTS)'
        source_of = "the synthetic page `EVENTS`"
    stem = item.intake_stem
    if inventory is None:
        return _events_only_test(item, events, ids, events_page, events_replay, source_of)
    inventory_request = _mapping(declared[inventory.request])
    inventory_page = _page(inventory_request, [_element(item.source_id, inventory)])
    doc = _docstring(
        f"The test of `{stem}.ipynb` (NB-020): an `events` tick sends `{events.request}` "
        f"once from the caller's cursor, an `inventory` tick sends `{inventory.request}` "
        "once, and the items are the broker's sealed items with the declared record "
        f"mapping. The answers come from {source_of} and the synthetic page `INVENTORY`: "
        "synthetic data only."
    )
    return f'''{doc}

from pathlib import Path
from typing import Final

from knots import JsonObject, thaw
from knots.testing import BronzeReplay, TickResult

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "{stem}.ipynb"
SINCE: Final = "{SINCE}"
{events_page}INVENTORY: Final[JsonObject] = {_py(inventory_page)}


def record_field(done: TickResult, name: str) -> list[object]:
    """One field of every sealed item's record (the declared mapping's result)."""
    found: list[object] = []
    for item in done.items:
        record = thaw(item.record)
        assert isinstance(record, dict)
        found.append(record[name])
    return found


def test_an_events_tick_sends_its_read_once_from_the_cursor() -> None:
    done = {events_replay}.tick(operation="events", since=SINCE)
    assert [(call.name, dict(call.params)) for call in done.calls] == [
        ("{events.request}", {{"since": SINCE}})
    ]
    assert record_field(done, "id") == {_py(list[JsonValue](ids))}
    assert {{item.request for item in done.items}} == {{"{events.request}"}}
    assert done.advanced is None


def test_an_inventory_tick_sends_its_read_once() -> None:
    replay = BronzeReplay.load(NOTEBOOK).answer("{inventory.request}", INVENTORY)
    done = replay.tick(operation="inventory")
    calls = [(call.name, dict(call.params)) for call in done.calls]
    assert calls == [("{inventory.request}", {{}})]
    assert record_field(done, "entityId") == ["device:laptop-zh-0412"]
    assert record_field(done, "kind") == ["device"]
    assert done.advanced is None
'''


def _events_only_test(
    item: Split, events: Read, ids: list[str], events_page: str, replay: str, source_of: str
) -> str:
    """The test of an events-only intake notebook (FT-021): its one read from the cursor."""
    stem = item.intake_stem
    doc = _docstring(
        f"The test of `{stem}.ipynb` (FT-021): every tick sends `{events.request}` once from "
        "the caller's cursor, and the items are the broker's sealed items with the declared "
        f"record mapping. The answer comes from {source_of}: synthetic data only."
    )
    names = "JsonObject, thaw" if events_page else "thaw"
    return f'''{doc}

from pathlib import Path
from typing import Final

from knots import {names}
from knots.testing import BronzeReplay, TickResult

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "{stem}.ipynb"
SINCE: Final = "{SINCE}"
{events_page}

def record_field(done: TickResult, name: str) -> list[object]:
    """One field of every sealed item's record (the declared mapping's result)."""
    found: list[object] = []
    for item in done.items:
        record = thaw(item.record)
        assert isinstance(record, dict)
        found.append(record[name])
    return found


def test_an_events_tick_sends_its_read_once_from_the_cursor() -> None:
    done = {replay}.tick(operation="events", since=SINCE)
    assert [(call.name, dict(call.params)) for call in done.calls] == [
        ("{events.request}", {{"since": SINCE}})
    ]
    assert record_field(done, "id") == {_py(list[JsonValue](ids))}
    assert {{item.request for item in done.items}} == {{"{events.request}"}}
    assert done.advanced is None
'''


def _example(source_id: str, kind: str) -> Json:
    from vibesoar_worker.connectors.replay import example_query

    return dict(example_query(source_id, kind) or {})


def _statement(request: Json) -> bool:
    paging = request.get("paging")
    return isinstance(paging, dict) and paging.get("strategy") == "statement_chunks"


def _query_page(request: Json, records: str, rows: str, truncated: bool) -> str:
    """A query page as a Python literal over the names ``records`` (and ``rows``).

    A SQL statement's answer (LY-032) carries its rows twice: as the Statement Execution
    API answers them (``result.data_array`` under ``manifest.schema.columns``) and as
    named rows (``data_array``), so the test holds with and without the SDK replay's
    statement chunks (NB-020, contract change C).
    """
    if not _statement(request):
        page = _page(request, "RECORDS", truncated if _envelope(request)[1] else None)
        return _py(page).replace("'RECORDS'", records)
    page = {
        "data_array": "RECORDS",
        "manifest": {"schema": {"columns": [{"name": "syntheticId"}]}, "truncated": truncated},
        "result": {"chunk_index": 0, "data_array": "ROWS"},
    }
    return _py(page).replace("'RECORDS'", records).replace("'ROWS'", rows)


def requests_test(item: Split) -> str:
    if item.requests is None:
        raise BaselineError
    declared = _mapping(item.requests["requests"])
    stem = item.requests_stem
    statements = any(_statement(_mapping(declared[name])) for name in item.query_requests)
    tests: list[str] = []
    for name, kinds in item.query_requests.items():
        literal = _query_page(_mapping(declared[name]), "list(RECORDS)", "list(ROWS)", False)
        for kind in kinds:
            params = _example(item.source_id, kind)
            tests.append(f'''

def test_{kind}_fetches_{name}_and_answers_every_item() -> None:
    replay = RequestsReplay.load(NOTEBOOK).answer("{name}", {literal})
    done = replay.call("{kind}", {_py(params)})
    assert [(call.name, dict(call.params)) for call in done.calls] == [("{name}", {{}})]
    assert done.records == RECORDS
    assert done.refs == [item.id for item in done.items]
    assert done.truncated is False
''')
    first, first_kinds = next(iter(item.query_requests.items()))
    request = _mapping(declared[first])
    truncated = _envelope(request)[1] is not None
    literal = _query_page(request, "list(many)", "list(many_rows)", True)
    many_rows = (
        f'    many_rows: list[Json] = [[f"nb020-{{n:03d}}"] for n in range({MAX_REFS + 6})]\n'
        if statements
        else ""
    )
    tests.append(f'''

def test_a_long_answer_cites_at_most_{MAX_REFS}_items_and_keeps_the_cut() -> None:
    many: list[Json] = [{{"syntheticId": f"nb020-{{n:03d}}"}} for n in range({MAX_REFS + 6})]
{many_rows}    replay = RequestsReplay.load(NOTEBOOK).answer("{first}", {literal})
    done = replay.call("{first_kinds[0]}", {_py(_example(item.source_id, first_kinds[0]))})
    assert done.records == many
    assert done.refs == [item.id for item in done.items][:{MAX_REFS}]
    assert done.truncated is {truncated}
''')
    rows = 'ROWS: Final[list[Json]] = [["nb020-001"], ["nb020-002"]]\n' if statements else ""
    answered = ", ".join(f"`{k}`" for ks in item.query_requests.values() for k in ks)
    doc = _docstring(
        f"The test of `{stem}.ipynb` (NB-020): each query kind ({answered}) fetches the "
        "declared request that answers it today, once, with the query's params bound by "
        "the broker; the answer is every sealed item as it came, cites the items it was "
        f"made from (at most {MAX_REFS}) and keeps the product's cut. Synthetic data only."
    )
    return f'''{doc}

from pathlib import Path
from typing import Final

from knots import Json
from knots.testing import RequestsReplay

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "{stem}.ipynb"
RECORDS: Final[list[Json]] = [{{"syntheticId": "nb020-001"}}, {{"syntheticId": "nb020-002"}}]
{rows}{"".join(tests)}'''


def scenario_home(path: Path, item: Split) -> str | None:
    """The stem a connector scenario belongs to: reads only (``fetch``) to the intake
    notebook, queries without actions to the requests notebook; ``None`` for a scenario
    with an action (the Act notebooks of NB-050)."""
    document = _mapping(load_yaml(path.read_bytes()))
    steps = document.get("steps")
    if not isinstance(steps, list):
        raise BaselineError
    keys = {key for step in steps if isinstance(step, dict) for key in step}
    if "action" in keys:
        return None
    if "query" in keys:
        return item.requests_stem if item.requests is not None else None
    if "fetch" in keys:
        return item.intake_stem if item.intake is not None else None
    return None


def splits() -> dict[Capability, list[Split]]:
    found: dict[Capability, list[Split]] = {}
    home_of = homes()
    for source_id in definition_ids():
        definition = _mapping(load_yaml((CONNECTORS / source_id / "connector.yaml").read_bytes()))
        item = split(definition, home_of[source_id])
        found.setdefault(item.home, []).append(item)
    return dict(sorted(found.items(), key=lambda pair: pair[0].value))


def folder_files(capability: Capability, items: Sequence[Split]) -> dict[str, bytes]:
    """Every file of ``capabilities/<capability>/`` as this script writes it (tests before
    ``ruff format``)."""
    files: dict[str, bytes] = {"capability.yaml": manifest_yaml(capability, items).encode()}
    for item in items:
        source = CONNECTORS / item.source_id
        fixtures = {p.stem: p for p in sorted((source / "fixtures").glob("*.json"))}
        for name, path in fixtures.items():
            files[f"fixtures/{item.source_id}/{name}.json"] = path.read_bytes()
        if item.intake is not None:
            files[file_of(item.intake_stem)] = intake_notebook(item)
            test = intake_test(item, fixtures)
            files[f"tests/test_{_snake(item.intake_stem)}.py"] = test.encode()
        if item.requests is not None:
            files[file_of(item.requests_stem)] = requests_notebook(item)
            files[f"tests/test_{_snake(item.requests_stem)}.py"] = requests_test(item).encode()
        for path in sorted((source / "scenarios").glob("*.yaml")):
            stem = scenario_home(path, item)
            if stem is not None:
                files[f"scenarios/{stem}/{path.name}"] = path.read_bytes()
    return files


def write(root: Path) -> list[str]:
    import subprocess

    written: list[str] = []
    for capability, items in splits().items():
        folder = root / capability.value
        for relative, data in folder_files(capability, items).items():
            path = folder / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            written.append(path.relative_to(root.parent).as_posix())
    tests = [str(root.parent / p) for p in written if p.endswith(".py")]
    subprocess.run([sys.executable, "-m", "ruff", "format", "-q", *tests], check=True)  # noqa: S603 - fixed argv, no shell
    return written


def _compiled_today(source_id: str) -> CompiledDefinition:
    data = (CONNECTORS / source_id / "connector.yaml").read_bytes()
    return compile_definition(data).compiled


def _compare(stem: str, mine: CompiledDefinition, today: CompiledDefinition) -> list[str]:
    """Where a notebook's compiled definition differs from today's: field names only."""
    problems: list[str] = []
    for name in ("auth", "headers", "limits", "product", "id"):
        if getattr(mine, name) != getattr(today, name):
            problems.append(f"{stem}: {name}")
    if not set(today.capabilities) <= set(mine.capabilities):
        problems.append(f"{stem}: capabilities")
    for name, spec in mine.requests.items():
        if today.requests.get(name) != spec:
            problems.append(f"{stem}: requests.{name}")
    if stem.endswith("-requests"):
        plan, now = mine.connector, today.connector
        if plan is None or now is None:
            return [*problems, f"{stem}: connector"]
        for name in ("base_path", "health", "events", "inventory", "queries"):
            if getattr(plan, name) != getattr(now, name):
                problems.append(f"{stem}: connector.{name}")
        if mine.source is not None or plan.actions:
            problems.append(f"{stem}: more than the connector's reads and queries")
        return problems
    block = mine.source
    if block is None:
        return [*problems, f"{stem}: source"]
    now_block = today.source if today.source is not None else today.connector
    if now_block is None:
        return [*problems, f"{stem}: source"]
    for name in ("base_path", "health", "events", "inventory"):
        if getattr(block, name) != getattr(now_block, name):
            problems.append(f"{stem}: source.{name}")
    if mine.connector is not None:
        problems.append(f"{stem}: more than the source's reads")
    return problems


def baseline_file(relative: str) -> bool:
    """A file of a capability folder that this script writes: the manifest, a Bronze
    notebook with its test and scenarios, a fixture. The notebooks of the later waves
    (Silver, Decide, Gold, Act, Enrich, docs/history/notebooks/NOTEBOOKS_BACKLOG.md section 1.3)
    and their tests and scenarios are content of their own, compiled with the folder but not
    compared."""
    return relative == "capability.yaml" or relative.startswith(
        ("fixtures/", "bronze/bronze-", "tests/test_bronze_", "scenarios/bronze-")
    )


def check(root: Path) -> list[str]:
    from vibesoar_connector_sdk.content.capability import check_homes

    problems: list[str] = []
    manifests = []
    expected = splits()
    found = (
        sorted(p.name for p in root.iterdir() if p.is_dir() and not p.name.startswith("."))
        if root.is_dir()
        else []
    )
    capabilities = {c.value for c in Capability}
    if not {c.value for c in expected} <= set(found) or not set(found) <= capabilities:
        problems.append(
            "capabilities/: the folders are not the six capabilities with sources"
            " (and capabilities only)"
        )
    for capability, items in expected.items():
        try:
            folder = read_capability_directory(root / capability.value)
            compiled = folder.compile(namespaces=SOURCE_NAMESPACES)
            compiled.raise_if_refused()
        except NotebookRefusedError as error:
            for refusal in error.refusals:
                problems.append(f"{refusal.file}: refused at {refusal.path} ({refusal.reason})")
            continue
        manifests.append(folder.manifest)
        written = folder_files(capability, items)
        for relative in sorted(set(written) | {f for f in folder.files if baseline_file(f)}):
            if relative.startswith("tests/"):
                if relative not in folder.files or relative not in written:
                    problems.append(f"{capability.value}/{relative}: not the generated test")
            elif folder.files.get(relative) != written.get(relative):
                problems.append(f"{capability.value}/{relative}: not the generated file")
        for item in items:
            today = _compiled_today(item.source_id)
            for stem in (item.intake_stem, item.requests_stem):
                result = compiled.notebooks.get(stem)
                if result is None:
                    continue
                if result.compiled is None:
                    problems.append(f"{capability.value}/{stem}: compiles to nothing")
                    continue
                problems += [
                    f"{capability.value}/{p}" for p in _compare(stem, result.compiled, today)
                ]
    problems += [f"{r.file}: {r.path} ({r.reason})" for r in check_homes(manifests)]
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("command", choices=["write", "check"])
    parser.add_argument("--root", type=Path, default=CAPABILITIES)
    args = parser.parse_args(argv)
    root: Path = args.root
    if args.command == "write":
        written = write(root)
        sys.stdout.write(f"wrote {len(written)} files under {root.name}/\n")
        return 0
    problems = check(root)
    for problem in problems:
        sys.stderr.write(f"{problem}\n")
    notebooks = sum(
        (item.intake is not None) + (item.requests is not None)
        for items in splits().values()
        for item in items
    )
    sys.stdout.write(f"{len(definition_ids())} definitions, {notebooks} notebooks, ")
    sys.stdout.write(f"{len(problems)} problem(s)\n")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
