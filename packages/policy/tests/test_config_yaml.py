"""CF-011: the documents' YAML and schema refuse every trick (CF-T3), each with its path.

An anchor, an alias, a tag, a duplicate key, 300 KiB, a Unicode look-alike role name, a
directive, a second document, bytes that are not UTF-8, a merge key, a snake_case key,
a string where a number belongs: all refused, never ignored. YAML 1.1 surprises do not
happen: ``on``, ``no`` and ``yes`` stay strings, dates and sexagesimals are not parsed.
"""

import pytest
from config_helpers import changed, refusals_of, triples

from vibesoar_contracts.config import MAX_DOCUMENT_BYTES
from vibesoar_policy.config.compiler import baseline_documents, compile_rbac
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail, RefusalReason
from vibesoar_policy.config.yaml_safe import MAX_DEPTH, read_yaml

R = RefusalReason
CYRILLIC_A = chr(0x0430)
CYRILLIC_O = chr(0x043E)
CYRILLIC_IE = chr(0x0435)


def _reasons(raw: bytes) -> set[tuple[str, RefusalReason]]:
    with pytest.raises(ConfigRefusedError) as refused:
        read_yaml("roles", raw)
    return {(r.path, r.reason) for r in refused.value.refusals}


def test_an_anchor_and_an_alias_are_refused() -> None:
    raw = b"roles:\n  analyst_l1: &a { kind: business }\n  analyst_l2: *a\n"
    assert _reasons(raw) == {
        ("roles.analyst_l1", R.YAML_ANCHOR),
        ("roles.analyst_l2", R.YAML_ALIAS),
    }


@pytest.mark.parametrize(
    "value",
    ["!!python/object/apply:os.system [id]", "!!str global", "!custom global", "! global"],
)
def test_every_tag_is_refused(value: str) -> None:
    raw = f"roles:\n  analyst_l1:\n    actions:\n      ticket.read: {value}\n".encode()
    assert ("roles.analyst_l1.actions.ticket.read", R.YAML_TAG) in _reasons(raw)


def test_a_tag_on_a_mapping_is_refused() -> None:
    assert _reasons(b"roles: !!map\n  a: 1\n") == {("roles", R.YAML_TAG)}


def test_a_duplicate_key_is_refused_where_it_is() -> None:
    raw = b"roles:\n  auditor:\n    kind: auditor\n    kind: business\n"
    assert _reasons(raw) == {("roles.auditor.kind", R.DUPLICATE_KEY)}


def test_a_duplicate_role_is_refused_in_the_document() -> None:
    files = changed(
        "roles",
        "  incident_responder:\n",
        "  analyst_l1:\n    kind: business\n  incident_responder:\n",
    )
    assert ("roles.analyst_l1", "duplicate_key", None) in triples(refusals_of(files))


def test_300_kib_are_refused_before_anything_is_parsed() -> None:
    files = baseline_documents()
    files["roles"] = files["roles"] + b"#" + b"x" * (300 * 1024) + b"\n"
    assert len(b"".join(files.values())) > MAX_DOCUMENT_BYTES
    assert triples(refusals_of(files)) == {("roles", "too_large", None)}


def test_the_baseline_is_well_below_the_limit() -> None:
    assert len(b"".join(baseline_documents().values())) < MAX_DOCUMENT_BYTES // 8


def test_a_unicode_look_alike_role_name_is_refused() -> None:
    """The role name starts with CYRILLIC SMALL LETTER A: it must never pass for analyst_l2."""
    files = changed("roles", "  analyst_l2:\n", "  " + CYRILLIC_A + "nalyst_l2:\n")
    found = triples(refusals_of(files))
    assert found == {("roles", "unknown_key", Guardrail.G1)}


def test_a_unicode_look_alike_scope_is_refused() -> None:
    files = changed(
        "roles", "      ticket.create: global\n", "      ticket.create: gl" + CYRILLIC_O + "bal\n"
    )
    assert triples(refusals_of(files)) == {
        ("roles.analyst_l1.actions.ticket.create", "unknown_value", Guardrail.G1)
    }


def test_a_unicode_look_alike_action_is_refused() -> None:
    files = changed(
        "roles", "      ticket.create: global\n", "      ticket.cr" + CYRILLIC_IE + "ate: global\n"
    )
    assert triples(refusals_of(files)) == {
        ("roles.analyst_l1.actions", "unknown_key", Guardrail.G1)
    }


def test_a_directive_and_a_second_document_are_refused() -> None:
    assert _reasons(b"%YAML 1.1\n---\nroles: {}\n") == {("roles", R.YAML_DIRECTIVE)}
    assert _reasons(b"roles: {}\n---\nroles: {}\n") == {("roles", R.MULTIPLE_DOCUMENTS)}


@pytest.mark.parametrize("raw", [b"roles: \xff\n", b"\xef\xbb\xbfroles: {}\n"])
def test_bytes_that_are_not_plain_utf8_are_refused(raw: bytes) -> None:
    assert _reasons(raw) == {("roles", R.NOT_UTF8)}


@pytest.mark.parametrize("raw", [b"", b"# only a comment\n"])
def test_an_empty_document_is_refused(raw: bytes) -> None:
    assert _reasons(raw) == {("roles", R.EMPTY_DOCUMENT)}


def test_a_syntax_error_is_refused() -> None:
    assert _reasons(b"roles: [\n") == {("roles", R.YAML_SYNTAX)}


@pytest.mark.parametrize("key", ["1", "true", "null", "[a, b]"])
def test_a_key_that_is_not_a_string_is_refused(key: str) -> None:
    assert ("roles", R.NON_STRING_KEY) in _reasons(f"{key}: x\n".encode())


def test_yaml_1_1_surprises_do_not_happen() -> None:
    raw = b"a: [on, off, yes, no, y, 2026-11-01, 1:30, 0x1F, 1e3, .inf, 010]\nb: true\nc: ~\nd: 7\n"
    assert read_yaml("roles", raw) == {
        "a": ["on", "off", "yes", "no", "y", "2026-11-01", "1:30", "0x1F", "1e3", ".inf", 10],
        "b": True,
        "c": None,
        "d": 7,
    }


def test_a_merge_key_is_an_unknown_key() -> None:
    files = changed(
        "roles",
        "  incident_responder:\n    kind: business\n",
        "  incident_responder:\n    <<: { kind: business }\n    kind: business\n",
    )
    assert triples(refusals_of(files)) == {
        ("roles.incident_responder", "unknown_key", Guardrail.G1)
    }


def test_a_snake_case_key_is_refused() -> None:
    files = changed("roles", "    maxActionRisk: medium\n", "    max_action_risk: medium\n")
    assert triples(refusals_of(files)) == {
        ("roles.analyst_l1.max_action_risk", "unknown_key", Guardrail.G1)
    }


@pytest.mark.parametrize(
    ("document", "old", "new", "path", "reason"),
    [
        ("roles", "schemaVersion: 1", 'schemaVersion: "1"', "roles.schemaVersion", "wrong_type"),
        ("roles", "schemaVersion: 1", "schemaVersion: 2", "roles.schemaVersion", "schema_version"),
        (
            "roles",
            "      ticket.update: work\n",
            "      ticket.updates: work\n",
            "roles.analyst_l1.actions.ticket.updates",
            "unknown_key",
        ),
        (
            "roles",
            "  approver:\n",
            "  chief_hacker:\n    kind: business\n  approver:\n",
            "roles.chief_hacker",
            "unknown_key",
        ),
        (
            "roles",
            "    maxActionRisk: medium",
            "    maxActionRisk: extreme",
            "roles.analyst_l1.maxActionRisk",
            "unknown_value",
        ),
        (
            "roles",
            "    kind: auditor",
            "    kind: superuser",
            "roles.auditor.kind",
            "unknown_value",
        ),
        ("approvals", "  low: []", "  low: none", "approvals.actionRuns.low", "wrong_type"),
        (
            "approvals",
            "  joiner: [{ roles: approver }]",
            "  joiner: [{ roles: approvers }]",
            "approvals.requests.joiner[0].roles",
            "unknown_role_set",
        ),
        (
            "approvals",
            "  mover: [{ roles: approver, scope: data_owner }]",
            "  mover: [{ roles: approver, scope: owner }]",
            "approvals.requests.mover[0].scope",
            "unknown_value",
        ),
        (
            "activation",
            "  platform_admin: 4h",
            "  platform_admin: 4 hours",
            "activation.maxDuration.platform_admin",
            "invalid_value",
        ),
        (
            "activation",
            "jit:\n",
            "sessionIdleMinutes: 60\njit:\n",
            "activation.sessionIdleMinutes",
            "unknown_key",
        ),
        (
            "attributes",
            "  soc-l1: { name: SOC L1,",
            "  SOC_L1: { name: SOC L1,",
            "attributes.teams.SOC_L1",
            "unknown_key",
        ),
        (
            "attributes",
            "capability: ueba,",
            "capability: hr,",
            "attributes.teams.insider-risk.capability",
            "unknown_value",
        ),
    ],
)
def test_a_schema_error_names_its_path(
    document: str, old: str, new: str, path: str, reason: str
) -> None:
    found = triples(refusals_of(changed(document, old, new)))
    assert {(p, r) for p, r, _ in found} == {(path, reason)}


def test_every_refusal_of_a_document_is_reported_at_once() -> None:
    files = changed("roles", "    maxActionRisk: medium", "    maxActionRisk: extreme")
    files["approvals"] = files["approvals"].replace(b"  low: []", b"  low: none")
    paths = {r.path for r in refusals_of(files)}
    assert paths == {"roles.analyst_l1.maxActionRisk", "approvals.actionRuns.low"}


def test_a_missing_or_unknown_document_is_refused() -> None:
    files = baseline_documents()
    del files["activation"]
    files["extras"] = b"x: 1\n"
    with pytest.raises(ConfigRefusedError) as refused:
        compile_rbac(files)
    assert {(r.path, r.reason) for r in refused.value.refusals} == {
        ("activation", R.MISSING_DOCUMENT),
        ("extras", R.UNKNOWN_DOCUMENT),
    }


def test_a_refusal_never_carries_a_value_of_the_document() -> None:
    files = changed("roles", "    maxActionRisk: medium", "    maxActionRisk: SECRET-VALUE-4711")
    with pytest.raises(ConfigRefusedError) as refused:
        compile_rbac(files)
    assert "SECRET-VALUE-4711" not in str(refused.value)
    assert all("SECRET" not in f.model_dump_json() for f in refused.value.failures())


def test_deep_nesting_is_refused_with_its_path() -> None:
    """5000 levels used to raise ``RecursionError`` in the schema and the compiler; the
    reader now stops at ``MAX_DEPTH`` and names the node that crosses it. A security review
    found it: a deep document must not exhaust the stack."""
    raw = b"roles:\n  analyst_l1:\n    actions: " + b"[" * 5000 + b"]" * 5000 + b"\n"
    path = "roles.analyst_l1.actions" + "[0]" * (MAX_DEPTH - 3)
    assert _reasons(raw) == {(path, R.TOO_LARGE)}
    files = baseline_documents()
    files["roles"] = raw
    assert (path, R.TOO_LARGE.value, None) in triples(refusals_of(files))


def test_deep_nesting_with_long_keys_keeps_a_contract_path() -> None:
    """A deep node's path is cut back to its parent within ``SchemaPath``'s 300 chars, and
    the refusal is still a valid contract failure."""
    key = "k" * 60
    raw = b"".join(f"{'  ' * n}{key}:\n".encode() for n in range(MAX_DEPTH + 5))
    raw += b"  " * (MAX_DEPTH + 5) + b"x: 1\n"
    [refusal] = refusals_of({**baseline_documents(), "roles": raw})
    assert refusal.reason is R.TOO_LARGE
    assert len(refusal.path) <= 300
    refusal.to_failure()


def test_the_deepest_nesting_allowed_still_reads() -> None:
    raw = b"a: " + b"[" * (MAX_DEPTH - 1) + b"]" * (MAX_DEPTH - 1) + b"\n"
    assert isinstance(read_yaml("roles", raw), dict)
