"""The template check of named statements (LY-032, LY-T10): the shipped definition passes;
a ``;``, a second statement, a literal value or a table outside the views is refused at
sync with its path; a tampered compiled value is refused at load; every template change
needs the owner; definitions without statements keep their hash."""

import json
from pathlib import Path
from typing import Final

import pytest

from vibesoar_connector_sdk.content import (
    DefinitionRefusedError,
    compile_definition,
    read_directory,
    run_guardrails,
    structural_diff,
    verify_compiled,
)
from vibesoar_connector_sdk.content.refusals import Guardrail, RefusalReason
from vibesoar_connector_sdk.content.statements import StatementReason, check_statement
from vibesoar_connector_sdk.plan import CompiledDefinition

ROOT: Final = Path(__file__).resolve().parents[4]
FOLDER: Final = ROOT / "connectors" / "databricks-lakehouse"
YAML: Final = (FOLDER / "connector.yaml").read_text(encoding="utf-8")
TEXT_PATH: Final = "requests.hunt.statements.sign_ins_of_user.text"
SIGN_INS: Final = (
    "SELECT user_id, ip_id, min(signed_in_at) AS first_seen,\n"
    "          max(signed_in_at) AS last_seen, count(*) AS sign_ins\n"
    "          FROM sec_lake.hunting.sign_ins\n"
    "          WHERE user_id = :user AND signed_in_at >= :since AND signed_in_at < :until\n"
    "          GROUP BY user_id, ip_id\n"
    "          ORDER BY first_seen, ip_id"
)
VIEWS: Final = ("sec_lake.hunting.sign_ins",)
PARAMS: Final = ("user", "since", "until")


def with_text(text: str) -> bytes:
    assert YAML.count(SIGN_INS) == 1
    return YAML.replace(SIGN_INS, text).encode("utf-8")


def refused(source: bytes) -> set[tuple[str, RefusalReason]]:
    with pytest.raises(DefinitionRefusedError) as raised:
        compile_definition(source, expected_id="databricks-lakehouse")
    return raised.value.reasons()


def shipped() -> CompiledDefinition:
    return read_directory(FOLDER).compile().compiled


def test_the_shipped_definition_compiles_and_needs_the_purity_proof() -> None:
    result = read_directory(FOLDER).compile()
    assert result.purity.non_get_reads == ("hunt", "peer_baseline")
    assert set(result.compiled.connector.queries if result.compiled.connector else {}) == {
        "hunt",
        "peer_baseline",
    }
    assert verify_compiled(result.canonical_json, result.sha256) == result.compiled


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        (SIGN_INS + ";", StatementReason.SEPARATOR),
        (SIGN_INS + "; DROP TABLE sec_lake.hunting.sign_ins", StatementReason.SEPARATOR),
        (SIGN_INS.replace(":user", "'jmeier'"), StatementReason.LITERAL),
        (SIGN_INS.replace(":user", '"jmeier"'), StatementReason.LITERAL),
        (SIGN_INS.replace("ip_id\n", "ip_id LIMIT 10\n"), StatementReason.LITERAL),
        (SIGN_INS.replace("signed_in_at >= :since", "1 = 1"), StatementReason.LITERAL),
        (
            SIGN_INS.replace("sec_lake.hunting.sign_ins", "sec_lake.raw.identity_logs"),
            StatementReason.VIEW_NOT_DECLARED,
        ),
        (
            SIGN_INS.replace("sec_lake.hunting.sign_ins", "knots_prod.bronze.events"),
            StatementReason.VIEW_NOT_DECLARED,
        ),
        (
            SIGN_INS.replace(
                "GROUP BY", "UNION SELECT user_id FROM sec_lake.hunting.sign_ins GROUP BY"
            ),
            StatementReason.KEYWORD,
        ),
        (
            SIGN_INS.replace("count(*)", "(SELECT count(*) FROM sec_lake.hunting.sign_ins)"),
            StatementReason.NOT_ONE_SELECT,
        ),
        (
            "WITH x AS (" + SIGN_INS + ") SELECT * FROM x",  # noqa: S608 a statement under test, never run
            StatementReason.NOT_ONE_SELECT,
        ),
        (
            "DELETE FROM sec_lake.hunting.sign_ins WHERE user_id = :user",
            StatementReason.NOT_ONE_SELECT,
        ),
        (SIGN_INS.replace(":user", "{{ params.entityId }}"), StatementReason.INTERPOLATION),
        (SIGN_INS.replace(":user", "${user}"), StatementReason.INTERPOLATION),
        (SIGN_INS.replace(":user", "?"), StatementReason.INTERPOLATION),
        (SIGN_INS + " -- and a comment", StatementReason.COMMENT),
        (SIGN_INS.replace("count(*)", "secret('scope', :user)"), StatementReason.LITERAL),
        (SIGN_INS.replace("count(*)", "http_request(:user)"), StatementReason.FUNCTION),
        (SIGN_INS.replace("count(*)", "secret(:user, :user)"), StatementReason.FUNCTION),
        (
            SIGN_INS.replace("FROM sec_lake.hunting.sign_ins", "FROM read_files(:user)"),
            StatementReason.VIEW_NOT_DECLARED,
        ),
        (SIGN_INS.replace(":user", ":user::string"), StatementReason.CHARACTER),
        (SIGN_INS.replace(":user", ":owner"), StatementReason.PARAMETER_NOT_DECLARED),
        (SIGN_INS.replace("ip_id\n", "ip_id" + chr(0x37E) + "\n"), StatementReason.CHARACTER),
    ],
)
def test_a_template_beyond_one_select_with_named_parameters_is_refused_with_its_path(
    text: str, reason: StatementReason
) -> None:
    found = refused(with_text(text))
    assert (TEXT_PATH, RefusalReason(reason.value)) in found


FROM_SIGN_INS: Final = "FROM sec_lake.hunting.sign_ins"


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        (
            "SELECT a.user_id FROM sec_lake.hunting.sign_ins s, system.access.audit a"
            " WHERE s.user_id = :user AND s.signed_in_at >= :since AND s.signed_in_at < :until",
            StatementReason.VIEW_NOT_DECLARED,
        ),
        (
            SIGN_INS.replace(FROM_SIGN_INS, FROM_SIGN_INS + ", cid_cat.clients.accounts"),
            StatementReason.VIEW_NOT_DECLARED,
        ),
        (
            SIGN_INS.replace(FROM_SIGN_INS, FROM_SIGN_INS + " AS s , cid_cat.clients.accounts c"),
            StatementReason.VIEW_NOT_DECLARED,
        ),
        (
            SIGN_INS.replace(
                FROM_SIGN_INS,
                FROM_SIGN_INS + " s JOIN sec_lake.hunting.sign_ins t ON s.user_id = t.user_id,"
                " cid_cat.clients.accounts",
            ),
            StatementReason.VIEW_NOT_DECLARED,
        ),
        (
            SIGN_INS.replace(FROM_SIGN_INS, FROM_SIGN_INS + ", sec_lake.hunting.sign_ins"),
            StatementReason.VIEW_NOT_DECLARED,
        ),
        (
            SIGN_INS.replace(FROM_SIGN_INS, FROM_SIGN_INS + " VERSION AS OF :since"),
            StatementReason.KEYWORD,
        ),
        (
            SIGN_INS.replace(FROM_SIGN_INS, FROM_SIGN_INS + " TIMESTAMP AS OF :since"),
            StatementReason.KEYWORD,
        ),
        (
            SIGN_INS.replace(FROM_SIGN_INS, FROM_SIGN_INS + " AS s VERSION AS OF :since"),
            StatementReason.KEYWORD,
        ),
        (
            SIGN_INS.replace(FROM_SIGN_INS, FROM_SIGN_INS + " FOR SYSTEM_TIME AS OF :since"),
            StatementReason.KEYWORD,
        ),
        (
            SIGN_INS.replace(FROM_SIGN_INS, FROM_SIGN_INS + " TABLESAMPLE (:since ROWS)"),
            StatementReason.KEYWORD,
        ),
        (
            SIGN_INS.replace(FROM_SIGN_INS, FROM_SIGN_INS + "@v1"),
            StatementReason.CHARACTER,
        ),
        (
            SIGN_INS.replace(FROM_SIGN_INS, FROM_SIGN_INS + "@20250101000000000"),
            StatementReason.CHARACTER,
        ),
    ],
)
def test_a_comma_join_or_time_travel_is_refused(text: str, reason: StatementReason) -> None:
    assert [(r.field, r.reason) for r in check_statement(text, VIEWS, PARAMS)] == [("text", reason)]
    assert (TEXT_PATH, RefusalReason(reason.value)) in refused(with_text(text))


def test_a_join_of_declared_views_with_aliases_still_passes() -> None:
    """A dotted column names a column of a FROM entry; it reads no other table."""
    joined = SIGN_INS.replace(
        FROM_SIGN_INS,
        "FROM sec_lake.hunting.sign_ins AS s LEFT JOIN sec_lake.hunting.proxy_hits p"
        " ON s.user_id = p.user_id AND coalesce(s.ip_id, p.ip_id) = p.ip_id",
    )
    assert check_statement(joined, (*VIEWS, "sec_lake.hunting.proxy_hits"), PARAMS) == []
    aliased = SIGN_INS.replace(FROM_SIGN_INS, FROM_SIGN_INS + " s")
    assert check_statement(aliased, VIEWS, PARAMS) == []
    dotted = SIGN_INS.replace("user_id, ip_id, min", "sec_lake.hunting.sign_ins.user_id, min")
    assert check_statement(dotted, VIEWS, PARAMS) == []


def test_a_declared_view_or_parameter_must_be_used() -> None:
    reasons = {r.reason for r in check_statement(SIGN_INS, VIEWS, (*PARAMS, "spare"))}
    assert reasons == {StatementReason.PARAMETER_UNUSED}
    reasons = {
        r.reason for r in check_statement(SIGN_INS, (*VIEWS, "sec_lake.hunting.proxy_hits"), PARAMS)
    }
    assert reasons == {StatementReason.VIEW_UNUSED}


def test_the_shipped_statements_pass_and_their_guardrails_are_cg4_and_cg7() -> None:
    assert check_statement(SIGN_INS, VIEWS, PARAMS) == []
    literal = check_statement(SIGN_INS + ";", VIEWS, PARAMS)[0]
    view = check_statement(SIGN_INS.replace("hunting", "raw"), VIEWS, PARAMS)[0]
    assert (literal.guardrail, view.guardrail) == (Guardrail.CG4, Guardrail.CG7)


def test_a_tampered_compiled_statement_is_refused_at_load() -> None:
    result = read_directory(FOLDER).compile()
    data = json.loads(result.canonical_json)
    statement = data["requests"]["hunt"]["statements"]["sign_ins_of_user"]
    statement["text"] = statement["text"] + "; DROP TABLE sec_lake.hunting.sign_ins"
    tampered = CompiledDefinition.model_validate(data)
    found = {(r.path, r.reason) for r in run_guardrails(tampered)}
    assert (TEXT_PATH, RefusalReason.STATEMENT_SEPARATOR) in found


def test_every_template_change_needs_the_owner() -> None:
    before = shipped()
    changed = compile_definition(
        with_text(SIGN_INS.replace("count(*) AS sign_ins", "count(DISTINCT ip_id) AS sign_ins")),
        expected_id="databricks-lakehouse",
    ).compiled
    diff = structural_diff(before, changed)
    assert diff.owner_approval_required
    assert diff.reads_changed
    assert [line.path for line in diff.lines] == [TEXT_PATH]
    assert all(line.owner_approval for line in diff.lines)
    assert all("count" not in (line.after or "") for line in diff.lines)


def test_a_definition_without_statements_keeps_its_canonical_form() -> None:
    for folder in sorted((ROOT / "connectors").iterdir()):
        if not (folder / "connector.yaml").is_file() or folder.name == "databricks-lakehouse":
            continue
        canonical = read_directory(folder).compile().canonical_json
        assert b'"statements"' not in canonical, folder.name
        assert b"statement_chunks" not in canonical, folder.name
