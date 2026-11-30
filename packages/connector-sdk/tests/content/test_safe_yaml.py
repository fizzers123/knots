"""The safe loader: YAML tricks are refused, each with a schema path (CN-011, CN-T4)."""

import pytest

from vibesoar_connector_sdk.content import DefinitionRefusedError, RefusalReason, load_yaml
from vibesoar_connector_sdk.content.refusals import schema_path
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import ConnectorCheckKind


def refused(text: str | bytes) -> tuple[str, RefusalReason]:
    with pytest.raises(DefinitionRefusedError) as caught:
        load_yaml(text)
    (refusal,) = caught.value.refusals
    assert refusal.check is ConnectorCheckKind.SCHEMA
    return refusal.path, refusal.reason


def test_plain_json_comes_out() -> None:
    text = (
        "a: 1\n"
        "b: -2.5\n"
        "c: true\n"
        "d: null\n"
        "e: ~\n"
        "f:\n"
        "g: [x, 'y', \"z\"]\n"
        "h: { i: '0777', j: '2026-11-02' }\n"
        "k: |\n  two\n  lines\n"
    )
    expected: dict[str, JsonValue] = {
        "a": 1,
        "b": -2.5,
        "c": True,
        "d": None,
        "e": None,
        "f": None,
        "g": ["x", "y", "z"],
        "h": {"i": "0777", "j": "2026-11-02"},
        "k": "two\nlines\n",
    }
    assert load_yaml(text) == expected


def test_an_anchor_is_refused() -> None:
    assert refused("requests:\n  a: &base { method: GET }\n") == (
        "requests.a",
        RefusalReason.YAML_ANCHOR,
    )


def test_an_alias_is_refused() -> None:
    text = "x: &a [1]\n"
    assert refused(text)[1] is RefusalReason.YAML_ANCHOR
    assert refused("requests:\n  a: 1\n  b: *a\n") == ("requests.b", RefusalReason.YAML_ALIAS)


def test_the_merge_key_is_refused() -> None:
    assert refused("requests:\n  b:\n    <<: {}\n") == (
        "requests.b.__",
        RefusalReason.YAML_MERGE_KEY,
    )


@pytest.mark.parametrize(
    "text",
    [
        "a: !!python/object:os.system x\n",
        "a: !!str 1\n",
        "a: !custom x\n",
        "a: !!map { b: 1 }\n",
        "a: !!binary aGVsbG8=\n",
        "a: !!set { b }\n",
    ],
)
def test_a_tag_is_refused(text: str) -> None:
    assert refused(text) == ("a", RefusalReason.YAML_TAG)


def test_a_duplicate_key_is_refused() -> None:
    text = "requests:\n  alerts: { method: GET }\n  alerts: { method: POST }\n"
    assert refused(text) == ("requests.alerts", RefusalReason.DUPLICATE_KEY)


def test_300_kib_are_refused() -> None:
    text = "a: '" + "x" * (300 * 1024) + "'\n"
    assert refused(text) == ("document", RefusalReason.TOO_LARGE)


def test_256_kib_are_accepted() -> None:
    text = "a: '" + "x" * (255 * 1024) + "'\n"
    assert set(load_yaml(text)) == {"a"}


def test_a_unicode_look_alike_key_is_refused() -> None:
    """``endpoint.isol\\u0430te``: a Cyrillic "a" in the action id."""
    text = "connector:\n  actions:\n    endpoint.isol\u0430te: { request: action }\n"
    path, reason = refused(text)
    assert reason is RefusalReason.NON_ASCII_KEY
    assert path == "connector.actions.endpoint.isol_te"
    assert path.isascii()


@pytest.mark.parametrize("key", ["1", "true", "null", "on", "0x1f", "2026-11-02"])
def test_a_key_that_is_not_a_string_is_refused(key: str) -> None:
    assert refused(f"{key}: x\n")[1] is RefusalReason.KEY_NOT_STRING


def test_a_mapping_as_key_is_refused() -> None:
    assert refused("? [a, b]\n: x\n")[1] is RefusalReason.KEY_NOT_STRING


@pytest.mark.parametrize(
    "value", ["yes", "No", "on", "OFF", "0777", "0x1f", "1:30", "2026-11-02", ".inf", "1e3", "+1"]
)
def test_an_ambiguous_plain_scalar_is_refused(value: str) -> None:
    assert refused(f"a:\n  b: {value}\n") == ("a.b", RefusalReason.AMBIGUOUS_SCALAR)


def test_a_quoted_scalar_is_a_string() -> None:
    assert load_yaml("a: 'yes'\nb: \"0777\"\n") == {"a": "yes", "b": "0777"}


@pytest.mark.parametrize("char", ["\u202e", "\u200b", "\u0007", "\ue000", "\u2028"])
def test_hidden_characters_are_refused(char: str) -> None:
    assert refused(f'a: "x{char}y"\n')[1] in {
        RefusalReason.CONTROL_CHARACTER,
        RefusalReason.YAML_SYNTAX,
    }


def test_a_bidi_override_in_a_plain_scalar_is_refused() -> None:
    assert refused("a: x\u202ey\n") == ("a", RefusalReason.CONTROL_CHARACTER)


def test_a_huge_number_is_refused() -> None:
    assert refused(f"a: {2**60}\n") == ("a", RefusalReason.NUMBER_TOO_LARGE)


def test_more_than_one_document_is_refused() -> None:
    assert refused("a: 1\n---\nb: 2\n") == ("document", RefusalReason.MULTIPLE_DOCUMENTS)


@pytest.mark.parametrize("text", ["", "- a\n- b\n", "just text\n"])
def test_a_document_that_is_not_a_mapping_is_refused(text: str) -> None:
    assert refused(text) == ("document", RefusalReason.NOT_A_MAPPING)


def test_deep_nesting_is_refused() -> None:
    text = "a: " + "[" * 40 + "]" * 40 + "\n"
    assert refused(text)[1] is RefusalReason.TOO_DEEP


def test_bytes_that_are_not_utf8_are_refused() -> None:
    assert refused(b"a: \xff\xfe\n") == ("document", RefusalReason.NOT_UTF8)


def test_a_syntax_error_names_where_it_is() -> None:
    path, reason = refused("requests:\n  a: [1, 2\n")
    assert reason is RefusalReason.YAML_SYNTAX
    assert path.startswith("requests")


def test_the_refusal_message_carries_no_value() -> None:
    with pytest.raises(DefinitionRefusedError) as caught:
        load_yaml("requests:\n  a: &secret-anchor-name { b: 'token-value' }\n")
    assert "secret-anchor-name" not in str(caught.value)
    assert "token-value" not in str(caught.value)


def test_schema_paths_are_ascii_and_bounded() -> None:
    assert schema_path("connector", "actions", "endpoint.isolate", "uses", 1) == (
        "connector.actions.endpoint.isolate.uses[1]"
    )
    assert schema_path("requests", "x", "query", "$filter") == "requests.x.query._filter"
    assert schema_path("a" * 400) == "document"
    assert len(schema_path(*(["abc"] * 200))) <= 300
