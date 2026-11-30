"""``SilverSignal`` is ``SignalRecord`` field by field (NB-001).

``SignalRecord`` stays in ``vibesoar_worker.signals.normalisers.base`` (the intake validates
with it); ``vibesoar_contracts.silver.SilverSignal`` is the contract a Silver notebook
emits. The contracts package never imports an app, so the comparison lives in this test,
which runs in the workspace environment where both are installed (as ``packages/db``'s
tests import the apps).
"""

from pydantic.fields import FieldInfo

from vibesoar_contracts.silver import SilverSignal
from vibesoar_worker.signals.normalisers.base import SignalRecord


def _constraints(info: FieldInfo) -> list[str]:
    return sorted(repr(m) for m in info.metadata)


def test_the_field_names_and_their_order_are_equal() -> None:
    assert list(SilverSignal.model_fields) == list(SignalRecord.model_fields)
    assert [f.alias for f in SilverSignal.model_fields.values()] == [
        f.alias for f in SignalRecord.model_fields.values()
    ]


def test_every_field_has_the_same_type_default_and_constraints() -> None:
    for name, ours in SilverSignal.model_fields.items():
        theirs = SignalRecord.model_fields[name]
        assert ours.is_required() == theirs.is_required(), name
        assert ours.get_default(call_default_factory=True) == theirs.get_default(
            call_default_factory=True
        ), name
        assert _constraints(ours) == _constraints(theirs), name


def test_the_json_schemas_are_equal() -> None:
    ours = SilverSignal.model_json_schema()
    theirs = SignalRecord.model_json_schema()
    assert ours["properties"] == theirs["properties"]
    assert ours.get("required") == theirs.get("required")
    assert ours.get("$defs") == theirs.get("$defs")


def test_a_record_of_one_is_a_record_of_the_other() -> None:
    record = {
        "externalId": "da638612345678901234_1",
        "kind": "alert",
        "severity": "high",
        "title": "Credential stealer on LAPTOP-ZH-0412",
        "observedAt": "2026-10-27T07:42:00Z",
        "entityRefs": ["device:laptop-zh-0412", "user:jmeier"],
        "classification": "confidential",
        "category": "credentialaccess",
        "techniques": ["T1555.003"],
    }
    ours = SilverSignal.model_validate(record).model_dump(mode="json")
    theirs = SignalRecord.model_validate(record).model_dump(mode="json")
    assert ours == theirs
