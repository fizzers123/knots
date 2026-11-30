"""Migration 0045 (FT-093): an adopted version 1 starts in PROD and returns to PROD; an
activation row alone lets no other version back (``app_rw`` writes that table)."""

import psycopg
import pytest
from psycopg import errors

type Conn = psycopg.Connection[tuple[object, ...]]

HASH = "a" * 64
COMMIT = "9fceb02d0ae598e95dc970b74767f19372d61af8"
OTHER_COMMIT = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
ADOPTED = "00000000-0000-4000-8000-000000000451"
LATER = "00000000-0000-4000-8000-000000000452"
DRAFT = "00000000-0000-4000-8000-000000000453"


def _refused(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


def _adopted(conn: Conn, domain: str = "compliance") -> None:
    """``vs-config adopt``: version 1 of a commit by KNOTS, in PROD, activated as the
    baseline is."""
    conn.execute(
        "INSERT INTO config_versions (id, domain, version, origin, commit_sha, content_sha256, "
        "compiled, compiled_sha256, schema_version, status, author_id, contributor_ids, "
        "committed_at, synced_at) VALUES (%s, %s, 1, 'commit', %s, %s, '{}'::jsonb, %s, 1, "
        "'in_prod', 'knots', '{}', now(), now())",
        (ADOPTED, domain, COMMIT, HASH, HASH),
    )
    conn.execute(
        "INSERT INTO config_activations (domain, version_id, kind, activated_by) "
        "VALUES (%s, %s, 'baseline', 'knots')",
        (domain, ADOPTED),
    )


def _activation(conn: Conn, version_id: str, from_id: str, domain: str = "compliance") -> None:
    conn.execute(
        "INSERT INTO config_activations (domain, version_id, from_version_id, kind, "
        "activated_by) VALUES (%s, %s, %s, 'promote', 'admin2')",
        (domain, version_id, from_id),
    )


@pytest.fixture
def people(conn: Conn) -> Conn:
    conn.execute(
        "INSERT INTO users (id, display_name) VALUES ('admin1', 'A'), ('admin2', 'B') "
        "ON CONFLICT DO NOTHING"
    )
    return conn


def test_an_adopted_version_1_starts_in_prod(people: Conn) -> None:
    _adopted(people)
    status = people.execute("SELECT status FROM config_versions WHERE id = %s", (ADOPTED,))
    assert status.fetchone() == ("in_prod",)


@pytest.mark.parametrize(
    ("version", "author"),
    [(2, "knots"), (1, "admin1")],
    ids=["knots-but-not-version-1", "version-1-but-not-knots"],
)
def test_no_other_commit_starts_in_prod(people: Conn, version: int, author: str) -> None:
    error = _refused(
        people,
        "INSERT INTO config_versions (id, domain, version, origin, commit_sha, content_sha256, "
        "compiled, compiled_sha256, schema_version, status, author_id, contributor_ids, "
        "committed_at, synced_at) VALUES (%s, 'compliance', %s, 'commit', %s, %s, '{}'::jsonb, "
        "%s, 1, 'in_prod', %s, '{}', now(), now())",
        (LATER, version, OTHER_COMMIT, HASH, HASH, author),
    )
    assert isinstance(error, errors.CheckViolation)
    assert "starts as a draft" in str(error)


def test_an_adopted_version_1_returns_to_prod(people: Conn) -> None:
    _adopted(people)
    people.execute("UPDATE config_versions SET status = 'retired' WHERE id = %s", (ADOPTED,))
    people.execute("UPDATE config_versions SET status = 'in_prod' WHERE id = %s", (ADOPTED,))
    status = people.execute("SELECT status FROM config_versions WHERE id = %s", (ADOPTED,))
    assert status.fetchone() == ("in_prod",)


def test_an_adopted_version_never_activated_does_not_return(people: Conn) -> None:
    people.execute(
        "INSERT INTO config_versions (id, domain, version, origin, commit_sha, content_sha256, "
        "compiled, compiled_sha256, schema_version, status, author_id, contributor_ids, "
        "committed_at, synced_at) VALUES (%s, 'compliance', 1, 'commit', %s, %s, '{}'::jsonb, "
        "%s, 1, 'in_prod', 'knots', '{}', now(), now())",
        (ADOPTED, COMMIT, HASH, HASH),
    )
    people.execute("UPDATE config_versions SET status = 'retired' WHERE id = %s", (ADOPTED,))
    error = _refused(
        people, "UPDATE config_versions SET status = 'in_prod' WHERE id = %s", (ADOPTED,)
    )
    assert "only a version that was in PROD returns to PROD" in str(error)


def test_an_activation_row_lets_no_other_version_back(people: Conn) -> None:
    """A retired, never promoted, non-adopted version named by an activation row (which
    ``app_rw`` can write) is still refused."""
    _adopted(people)
    people.execute(
        "INSERT INTO config_versions (id, domain, version, commit_sha, content_sha256, status, "
        "author_id, contributor_ids, committed_at, synced_at) VALUES "
        "(%s, 'compliance', 2, %s, %s, 'draft', 'admin1', '{admin1}', now(), now())",
        (DRAFT, OTHER_COMMIT, HASH),
    )
    people.execute(
        "UPDATE config_versions SET status = 'validated', compiled = '{}'::jsonb, "
        "compiled_sha256 = %s, schema_version = 1 WHERE id = %s",
        (HASH, DRAFT),
    )
    people.execute("UPDATE config_versions SET status = 'retired' WHERE id = %s", (DRAFT,))
    _activation(people, DRAFT, ADOPTED)
    error = _refused(
        people, "UPDATE config_versions SET status = 'in_prod' WHERE id = %s", (DRAFT,)
    )
    assert isinstance(error, errors.CheckViolation)
    assert "only a version that was in PROD returns to PROD" in str(error)


def test_an_adopted_version_needs_no_deployer_or_promoter(people: Conn) -> None:
    """The checks ``deployed_with_justification`` and ``prod_names_promoter`` exempt it, as
    they exempt the baseline."""
    _adopted(people)
    row = people.execute(
        "SELECT deployed_by, promoted_by FROM config_versions WHERE id = %s", (ADOPTED,)
    )
    assert row.fetchone() == (None, None)
