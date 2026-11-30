"""AN-034: demo version 2's ``taxii-cti`` instance and its writer ``taxii-cti-publish`` are
what a sighting needs; the writer is the mock's writer, separate from the reader (CON1,
ADR 0030 CT6)."""

from pathlib import Path
from typing import Final

from vibesoar_connectors_mock import taxii
from vibesoar_policy.config.connectors.compiler import compile_connectors
from vibesoar_policy.config.connectors.guardrails import check_compiled
from vibesoar_worker.cti_publish.sighting import instance_from_attributes

ROOT: Final = Path(__file__).resolve().parents[4]
DEMO_V2: Final = ROOT / "config" / "connectors" / "demo-v2"


def test_demo_version_2_names_the_writer_the_collection_and_the_bank() -> None:
    compiled = compile_connectors({p.stem: p.read_bytes() for p in DEMO_V2.glob("*.yaml")})
    reader = compiled.instance("taxii-cti")
    writer = compiled.instance("taxii-cti-publish")

    assert check_compiled(compiled) == []
    assert reader is not None
    assert writer is not None
    assert dict(writer.secret_refs) == {"api-token": taxii.WRITER_REF}
    assert taxii.WRITER_REF == "taxii-cti-publish/api-token"
    assert dict(reader.secret_refs) == {"api-token": taxii.READER_REF}
    assert taxii.WRITER_REF != taxii.READER_REF
    cti = instance_from_attributes(reader.attributes, writer.attributes)
    assert cti is not None
    assert cti.identity_id == taxii.BANK_IDENTITY_ID
    assert cti.publish_collection == taxii.collection_id("standard", taxii.SIGHTINGS_ALIAS)
    assert cti.read_collections == (taxii.collection_id("standard", taxii.FEED_ALIAS),)


def test_a_writer_for_another_reading_instance_names_no_sighting() -> None:
    compiled = compile_connectors({p.stem: p.read_bytes() for p in DEMO_V2.glob("*.yaml")})
    reader = compiled.instance("taxii-cti")
    writer = compiled.instance("taxii-cti-publish")
    assert reader is not None
    assert writer is not None

    other = {**writer.attributes, "instanceId": "cti-other"}
    assert instance_from_attributes(reader.attributes, other) is None
