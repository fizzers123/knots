"""The CTI rule's wiring into KNOTS Simple Detection (AN-032, review point 3):

- the Decide lookup answers an entity's ``cti.<instance>`` attributes and nothing else new;
- the lookup cap of ``decide-detection-rules`` is ``confidential``, only because an entity
  with a TLP:AMBER indicator is ``confidential``: a ``cid`` entity is never returned;
- the ``detection`` version in force decides ``cti_rule``: off without ``cti.yaml``
  (version 1), on with demo version 2's.

Synthetic data only."""

import json
from pathlib import Path
from typing import Final

from knots.notebook import Notebook
from knots.protocol import Lookup
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Classification, EntityKind
from vibesoar_db import models as db
from vibesoar_policy.config.detection.active import use_detection
from vibesoar_policy.config.detection.compiler import baseline_documents, compile_detection
from vibesoar_worker.detection.decision_spec import SPEC, cti_parameters
from vibesoar_worker.flows.lookups import (
    StaticInventory,
    database_lookups,
    scope_for,
    static_lookups,
)

ROOT: Final = Path(__file__).resolve().parents[4]
DECIDE: Final = ROOT / "capabilities" / "detection" / "decide" / "decide-detection-rules.ipynb"
DEMO_V2: Final = ROOT / "config" / "detection" / "demo-v2" / "cti.yaml"
AMBER: Final = "ip:198.51.100.71"
CID_ENTITY: Final = "ip:198.51.100.72"
CTI: Final[dict[str, JsonValue]] = {
    "cti.cti-mock": {"active": True, "indicators": [{"active": True}]}
}


async def test_the_lookup_answers_cti_attributes_only_and_never_a_cid_entity(
    owner: async_sessionmaker[AsyncSession],
) -> None:
    async with owner() as session, session.begin():
        for entity_id, level in ((AMBER, "confidential"), (CID_ENTITY, "cid")):
            session.add(
                db.Entity(
                    id=entity_id,
                    kind=EntityKind.IP,
                    display_name=entity_id.partition(":")[2],
                    attributes={**CTI, "classification": level, "uebaExternal": {"x": 1}},
                    sources=["taxii-cti"],
                )
            )
    cap = Classification(Notebook.parse(DECIDE.read_bytes()).max_classification())
    assert cap is Classification.CONFIDENTIAL
    handler = database_lookups(owner)(scope_for([{"entityRefs": [AMBER, CID_ENTITY]}], cap))
    found = await handler(Lookup.ENTITY, {"entityId": AMBER})
    assert found == {"id": AMBER, "kind": "ip", "displayName": "198.51.100.71", "attributes": CTI}
    assert await handler(Lookup.ENTITY, {"entityId": CID_ENTITY}) is None
    internal = database_lookups(owner)(
        scope_for([{"entityRefs": [AMBER]}], Classification.INTERNAL)
    )
    assert await internal(Lookup.ENTITY, {"entityId": AMBER}) is None


async def test_the_static_lookup_has_the_same_shape() -> None:
    data = StaticInventory(
        entities={AMBER: {"id": AMBER, "kind": "ip", "attributes": {**CTI, "other": 1}}}
    )
    handler = static_lookups(data)(scope_for([{"ref": AMBER}], Classification.INTERNAL))
    assert await handler(Lookup.ENTITY, {"entityId": AMBER}) == {
        "id": AMBER,
        "kind": "ip",
        "attributes": CTI,
    }
    bare = StaticInventory(entities={AMBER: {"id": AMBER, "attributes": {"other": 1}}})
    handler = static_lookups(bare)(scope_for([{"ref": AMBER}], Classification.INTERNAL))
    assert await handler(Lookup.ENTITY, {"entityId": AMBER}) == {"id": AMBER}


def test_the_version_in_force_decides_the_cti_rule() -> None:
    """Off with no version loaded, and under version 1, which has no ``cti.yaml``."""
    assert SPEC.parameters is cti_parameters
    off = {"cti_rule": {"enabled": False, "highFromConfidence": 80}}
    assert cti_parameters() == off
    version_1_without_cti_yaml = compile_detection(baseline_documents())
    with use_detection(version_1_without_cti_yaml):
        assert cti_parameters() == off
    v2 = compile_detection({**baseline_documents(), "cti": DEMO_V2.read_bytes()})
    with use_detection(v2):
        assert cti_parameters() == {"cti_rule": {"enabled": True, "highFromConfidence": 80}}
    declared = Notebook.parse(DECIDE.read_bytes()).parameter_defaults()
    assert json.loads(json.dumps(declared["cti_rule"])) == {
        "enabled": False,
        "highFromConfidence": 80,
    }
