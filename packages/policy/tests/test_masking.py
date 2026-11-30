"""CID masking helper (NFR-07): free text keeps the marker, every other field is withheld
(AN-085)."""

from pydantic import JsonValue

from vibesoar_policy import CID_MASK, mask_fields, mask_text

PAYLOAD: dict[str, JsonValue] = {
    "id": "SEC-INC-47702",
    "title": "Suspicious login of private banking client",
    "clientName": "Fictional Client AG",
    "clientAccounts": ["CH00 0000 0000 0000 0000 0"],
    "clientNote": None,
    "clientId": "CL-00042",
    "advisor": {"id": "rhuber"},
    "priority": "high",
}
TEXT_FIELDS = ("clientName",)
CID_FIELDS = ["clientName", "clientAccounts", "clientNote", "clientId", "advisor", "notPresent"]


def test_masks_every_cid_field_without_need_to_know() -> None:
    masked = mask_fields(PAYLOAD, CID_FIELDS, reveal=False, text_fields=TEXT_FIELDS)
    assert masked["clientName"] == CID_MASK
    assert masked["clientAccounts"] == []
    assert masked["clientId"] is None
    assert masked["advisor"] == {}
    assert masked["id"] == "SEC-INC-47702"
    assert masked["title"] == PAYLOAD["title"]


def test_only_free_text_holds_the_marker() -> None:
    masked = mask_fields(PAYLOAD, ["title", "priority", "clientId"], reveal=False)
    assert masked["title"] == CID_MASK
    assert (masked["priority"], masked["clientId"]) == (None, None)
    assert CID_MASK not in (masked["priority"], masked["clientId"])


def test_absent_and_null_fields_stay_as_they_are() -> None:
    masked = mask_fields(PAYLOAD, CID_FIELDS, reveal=False)
    assert masked["clientNote"] is None
    assert "notPresent" not in masked


def test_reveal_returns_an_unchanged_copy() -> None:
    revealed = mask_fields(PAYLOAD, CID_FIELDS, reveal=True)
    assert revealed == PAYLOAD
    assert revealed is not PAYLOAD


def test_input_is_never_mutated() -> None:
    before = dict(PAYLOAD)
    mask_fields(PAYLOAD, CID_FIELDS, reveal=False)
    assert before == PAYLOAD


def test_no_cid_value_survives_masking() -> None:
    masked = mask_fields(PAYLOAD, CID_FIELDS, reveal=False, text_fields=TEXT_FIELDS)
    assert "Fictional Client AG" not in repr(masked)
    assert "CH00" not in repr(masked)
    assert "CL-00042" not in repr(masked)
    assert "rhuber" not in repr(masked)


def test_text_with_cid_is_masked_as_a_whole() -> None:
    text = "Called Fictional Client AG about the transfer"
    assert mask_text(text, contains_cid=True, reveal=False) == CID_MASK
    assert mask_text(text, contains_cid=True, reveal=True) == text
    assert mask_text(text, contains_cid=False, reveal=False) == text
