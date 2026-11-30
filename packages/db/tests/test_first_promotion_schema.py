"""Migration 0024 (LY-040 review): a promote without a previous version is the first switch
of an optional connector only, for every login (the shared ``app_rw`` included)."""

import psycopg
import pytest
from psycopg import errors, sql

type Conn = psycopg.Connection[tuple[object, ...]]

OPTIONAL = "databricks-lakehouse"
BASELINE = "defender-xdr"
V1 = "00000000-0000-4000-8000-0000000000e1"
V2 = "00000000-0000-4000-8000-0000000000e2"
B1 = "00000000-0000-4000-8000-0000000000b1"
B2 = "00000000-0000-4000-8000-0000000000b2"
ACTIVATE = (
    "INSERT INTO connector_activations (connector_id, version_id, from_version_id, kind, "
    "activated_by) VALUES (%s, %s, %s, %s, 'admin2')"
)


def fails(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> psycopg.Error:
    conn.execute("SAVEPOINT expect_error")
    try:
        conn.execute(statement, params)
    except psycopg.Error as error:
        conn.execute("ROLLBACK TO SAVEPOINT expect_error")
        return error
    msg = f"no error from {statement!r}"
    raise AssertionError(msg)


def version(conn: Conn, version_id: str, connector: str, number: int, status: str) -> None:
    sha = f"{number:x}" * 64
    conn.execute(
        "INSERT INTO connector_versions (id, connector_id, version, origin, content_sha256, "
        "compiled, compiled_sha256, script_hashes, schema_version, reads_changed, "
        "actions_changed, owner_approval_required, status, author_id, committed_at, "
        "synced_at) VALUES (%s, %s, %s, 'baseline', %s, '{}'::jsonb, %s, "
        "'[]'::jsonb, 1, false, false, false, %s, 'vibesoar', now(), now())",
        (version_id, connector, number, sha[:64], sha[:64], status),
    )


def as_app(conn: Conn) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier("app_rw")))


@pytest.fixture
def versions(conn: Conn) -> Conn:
    version(conn, V1, OPTIONAL, 1, "in_prod")
    version(conn, V2, OPTIONAL, 2, "validated")
    version(conn, B1, BASELINE, 1, "in_prod")
    version(conn, B2, BASELINE, 2, "validated")
    return conn


@pytest.mark.parametrize("app", [False, True])
def test_the_first_promotion_of_an_optional_connector_names_no_previous_version(
    versions: Conn, app: bool
) -> None:
    """Its next promotion names what it replaces."""
    if app:
        as_app(versions)
    versions.execute(ACTIVATE, (OPTIONAL, V1, None, "promote"))
    versions.execute(ACTIVATE, (OPTIONAL, V2, V1, "promote"))


@pytest.mark.parametrize("app", [False, True])
def test_a_later_promotion_without_a_previous_version_is_refused(versions: Conn, app: bool) -> None:
    """Any earlier switch counts, a stop too."""
    if app:
        as_app(versions)
    versions.execute(ACTIVATE, (OPTIONAL, V1, None, "promote"))
    error = fails(versions, ACTIVATE, (OPTIONAL, V2, None, "promote"))
    assert isinstance(error, errors.CheckViolation)
    versions.execute(ACTIVATE, (BASELINE, B1, None, "baseline"))
    error = fails(versions, ACTIVATE, (BASELINE, B2, None, "promote"))
    assert isinstance(error, errors.CheckViolation)


@pytest.mark.parametrize("app", [False, True])
def test_a_connector_outside_the_optional_set_never_promotes_without_a_previous_version(
    versions: Conn, app: bool
) -> None:
    """Even without any earlier activation (a fresh database before the baseline)."""
    if app:
        as_app(versions)
    error = fails(versions, ACTIVATE, (BASELINE, B2, None, "promote"))
    assert isinstance(error, errors.CheckViolation)
    for kind in ("rollback", "upgrade", "break_glass"):
        error = fails(versions, ACTIVATE, (OPTIONAL, V1, None, kind))
        assert isinstance(error, errors.CheckViolation), kind


E1 = "00000000-0000-4000-8000-0000000000f1"
E2 = "00000000-0000-4000-8000-0000000000f2"


@pytest.mark.parametrize("app", [False, True])
def test_exabeam_is_optional_too_and_promotes_first_without_a_previous_version(
    conn: Conn, app: bool
) -> None:
    """Migration 0037 (FT-021): the external UEBA product is optional like the lakehouse;
    only its first switch names no previous version."""
    version(conn, E1, "exabeam", 1, "in_prod")
    version(conn, E2, "exabeam", 2, "validated")
    if app:
        as_app(conn)
    conn.execute(ACTIVATE, ("exabeam", E1, None, "promote"))
    error = fails(conn, ACTIVATE, ("exabeam", E2, None, "promote"))
    assert isinstance(error, errors.CheckViolation)
    conn.execute(ACTIVATE, ("exabeam", E2, E1, "promote"))


T1 = "00000000-0000-4000-8000-0000000000c1"
T2 = "00000000-0000-4000-8000-0000000000c2"


@pytest.mark.parametrize("app", [False, True])
def test_taxii_cti_is_optional_too_and_promotes_first_without_a_previous_version(
    conn: Conn, app: bool
) -> None:
    """Migration 0049 (AN-032): the TAXII 2.1 CTI connector is optional like Exabeam; only
    its first switch names no previous version."""
    version(conn, T1, "taxii-cti", 1, "in_prod")
    version(conn, T2, "taxii-cti", 2, "validated")
    if app:
        as_app(conn)
    conn.execute(ACTIVATE, ("taxii-cti", T1, None, "promote"))
    error = fails(conn, ACTIVATE, ("taxii-cti", T2, None, "promote"))
    assert isinstance(error, errors.CheckViolation)
    conn.execute(ACTIVATE, ("taxii-cti", T2, T1, "promote"))


P1 = "00000000-0000-4000-8000-0000000000d1"
P2 = "00000000-0000-4000-8000-0000000000d2"


@pytest.mark.parametrize("app", [False, True])
def test_taxii_cti_publish_is_optional_too_and_promotes_first_without_a_previous_version(
    conn: Conn, app: bool
) -> None:
    """Migration 0052 (AN-034): the push collection's writer definition is optional like
    ``taxii-cti``; only its first switch names no previous version."""
    version(conn, P1, "taxii-cti-publish", 1, "in_prod")
    version(conn, P2, "taxii-cti-publish", 2, "validated")
    if app:
        as_app(conn)
    conn.execute(ACTIVATE, ("taxii-cti-publish", P1, None, "promote"))
    error = fails(conn, ACTIVATE, ("taxii-cti-publish", P2, None, "promote"))
    assert isinstance(error, errors.CheckViolation)
    conn.execute(ACTIVATE, ("taxii-cti-publish", P2, P1, "promote"))
