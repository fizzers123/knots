"""The golden snapshot of the action catalog and of every mock's description (CN-010).

``golden/actions-2026-11.json`` was written from the code **before** the action and query
kinds moved into ``vibesoar_connector_sdk.kinds``. The test renders the same JSON from
today's code and compares it byte for byte with the canonical form of the file, so the
move changed nothing a caller can see:

- ``actions``: ``catalog.definitions()`` of the full mock suite, as ``GET /actions``
  serves it (params JSON Schema included);
- ``connectors``: each mock's ``describe()`` (every ``ActionSpec`` fact, timeout and
  params model name included) and the JSON Schema of each query kind's params model.

- ``definitionKinds`` (AN-030): the kinds no code mock implements, added from AN-030 on,
  as data: the CTI kinds ``cti.publish_objects`` (its ``ActionKindContract``),
  ``cti.objects`` and, from AN-034, ``cti.object`` and ``cti.status`` (their params and
  result models). The
  lakehouse kinds of LY-032 predate the section and are proven by ``test_lakehouse.py``;
  adding them would change the file beyond the CTI kinds. ``actions`` and ``connectors``
  are byte for byte CN-010's (:data:`CN010_SHA256`).

The canonical form is ``json.dumps(..., indent=2)`` in the API's own key order. The file
itself is that JSON as Prettier lays it out (``make lint`` checks every JSON file), which
only moves whitespace: re-dumping the file gives the canonical form back exactly, keys,
order, numbers and strings included.

Rewrite it only on purpose, with the script mode of this module, and review the diff::

    uv run python packages/connector-sdk/tests/kinds/test_kinds_golden.py --write
    pnpm exec prettier --write packages/connector-sdk/tests/golden/actions-2026-11.json
"""

import asyncio
import hashlib
import json
import sys
from pathlib import Path

from vibesoar_connector_sdk import ActionCatalog, ActionSpec
from vibesoar_connector_sdk.kinds import cti
from vibesoar_connector_sdk.kinds.base import ActionKind, QueryKind
from vibesoar_connectors_mock.base import MockConnector, QueryRoute
from vibesoar_connectors_mock.suite import build_suite
from vibesoar_contracts.base import JsonValue

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "actions-2026-11.json"
CN010_SHA256 = "74c99bbe8916ec690d1e81878d43e355673dd661a13830019ee52dd6aaf2fc34"
"""SHA-256 of the canonical form of the file as CN-010 wrote it (``actions`` and
``connectors`` only): every existing kind stays byte for byte."""
DEFINITION_KINDS: tuple[ActionKind | QueryKind, ...] = (*cti.ACTIONS, *cti.QUERIES)
"""The kinds of the ``definitionKinds`` section (AN-030)."""


def _spec_facts(spec: ActionSpec) -> dict[str, JsonValue]:
    return {
        "id": spec.id,
        "connectorId": spec.connector_id,
        "capability": spec.capability.value,
        "title": spec.title,
        "riskClass": spec.risk_class.value,
        "paramsModel": spec.params_model.__name__,
        "supportsDryRun": spec.supports_dry_run,
        "blastRadiusLimit": spec.blast_radius_limit,
        "timeoutSeconds": spec.timeout_seconds,
    }


def _query_schemas(mock: MockConnector, kinds: list[str]) -> dict[str, JsonValue]:
    schemas: dict[str, JsonValue] = {}
    for kind in kinds:
        route = mock._queries[kind]
        assert isinstance(route, QueryRoute)
        model = route.model
        schemas[kind] = {
            "paramsModel": model.__name__,
            "paramsSchema": model.model_json_schema(by_alias=True, mode="validation"),
        }
    return schemas


async def _snapshot() -> dict[str, JsonValue]:
    suite = build_suite()
    connectors: list[JsonValue] = []
    specs: list[ActionSpec] = []
    for mock in suite.all():
        description = await mock.describe()
        specs.extend(description.actions)
        connectors.append(
            {
                "id": description.id,
                "product": description.product,
                "capabilities": [c.value for c in description.capabilities],
                "actions": [_spec_facts(spec) for spec in description.actions],
                "queryKinds": list(description.query_kinds),
                "queries": _query_schemas(mock, description.query_kinds),
            }
        )
    catalog = ActionCatalog(specs)
    actions: list[JsonValue] = [
        d.model_dump(mode="json", by_alias=True) for d in catalog.definitions()
    ]
    return {"actions": actions, "connectors": connectors, "definitionKinds": _definition_kinds()}


def _definition_kinds() -> dict[str, JsonValue]:
    actions: list[JsonValue] = []
    queries: list[JsonValue] = []
    for kind in DEFINITION_KINDS:
        if isinstance(kind, ActionKind):
            contract: dict[str, JsonValue] = kind.contract().model_dump(mode="json", by_alias=True)
            actions.append(
                {"title": kind.title, "paramsModel": kind.params_model.__name__, **contract}
            )
        else:
            result = kind.result_model
            queries.append(
                {
                    "id": kind.id,
                    "paramsModel": kind.params_model.__name__,
                    "paramsSchema": kind.params_model.model_json_schema(
                        by_alias=True, mode="validation"
                    ),
                    "resultModel": None if result is None else result.__name__,
                    "maxItems": kind.max_items,
                    "tier0": kind.tier0,
                }
            )
    return {"actions": actions, "queries": queries}


def render() -> str:
    """The canonical JSON: the API's own key order, two-space indent, LF, final newline."""
    snapshot = asyncio.run(_snapshot())
    return json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n"


def canonical(text: str) -> str:
    """The canonical form of a JSON text (whitespace only; order and values kept)."""
    loaded: JsonValue = json.loads(text)
    return json.dumps(loaded, indent=2, ensure_ascii=False) + "\n"


def test_catalog_and_descriptions_equal_the_golden_snapshot() -> None:
    assert render().encode() == canonical(GOLDEN.read_text(encoding="utf-8")).encode()


def test_golden_snapshot_counts() -> None:
    raw = json.loads(GOLDEN.read_text(encoding="utf-8"))
    connectors = raw["connectors"]
    assert len(raw["actions"]) == 29
    assert len(connectors) == 13
    assert sum(len(c["queryKinds"]) for c in connectors) == 31


def test_the_golden_file_differs_from_cn010_only_by_the_cti_kinds() -> None:
    """AN-034 limits the ``cti.status`` query to one item."""
    raw = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert list(raw) == ["actions", "connectors", "definitionKinds"]
    before = {"actions": raw["actions"], "connectors": raw["connectors"]}
    text = json.dumps(before, indent=2, ensure_ascii=False) + "\n"
    assert hashlib.sha256(text.encode()).hexdigest() == CN010_SHA256
    added = raw["definitionKinds"]
    assert [a["actionId"] for a in added["actions"]] == ["cti.publish_objects"]
    assert [q["id"] for q in added["queries"]] == ["cti.objects", "cti.object", "cti.status"]
    assert added["queries"][2]["maxItems"] == 1
    assert added["actions"][0]["riskFloor"] == "medium"
    assert added["actions"][0]["blastRadiusCeiling"] == 1
    assert added["actions"][0]["dryRunModes"] == ["preview"]


if __name__ == "__main__":
    if sys.argv[1:] != ["--write"]:
        sys.exit("usage: test_kinds_golden.py --write")
    GOLDEN.write_text(render(), encoding="utf-8")
