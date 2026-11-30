from vibesoar_api.activity.notes import (
    NotePayload,
    escape,
    parse_payload,
    sentence,
    short_name,
    tool_label,
)


def test_short_name() -> None:
    assert short_name("Reto Keller") == "R. Keller"
    assert short_name("Anna Maria von Vogel") == "A. Vogel"
    assert short_name("KNOTS") == "KNOTS"


def test_tool_label() -> None:
    assert tool_label("identity") == "Identity"
    assert tool_label("defender-endpoint") == "Defender Endpoint"
    assert tool_label("entra_pim") == "Entra Pim"


def test_escape_neutralises_markdown_but_keeps_references() -> None:
    assert escape("[x](https://e.example) *b* `c`\nnext") == (
        "\\[x\\](https://e.example) \\*b\\* \\`c\\` next"
    )
    assert escape("rule #88 from FW-REQ-31402") == "rule #88 from FW-REQ-31402"


def test_payload_parsing_ignores_extra_and_rejects_bad_values() -> None:
    assert parse_payload({"verb": "ran", "other": 1}).verb == "ran"
    assert parse_payload({"entityRef": "no kind"}) == NotePayload()


def test_verb_wins_over_known_template() -> None:
    payload = NotePayload(verb="reopened", object="this ticket")
    assert sentence("ticket.transitioned", "R. Keller", payload, str) == (
        "R. Keller reopened this ticket"
    )
