"""Row level security settings derived from the principal, without a database."""

from vibesoar_api.authz import row_security_settings
from vibesoar_api.authz.rls import CLASSIFICATION_SETTING, GRANTS_SETTING
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import Classification, Role


def test_settings_follow_clearance_and_grants() -> None:
    p = Principal(
        user_id="rkeller",
        display_name="R",
        roles=frozenset({Role.ANALYST_L2}),
        max_classification=Classification.CONFIDENTIAL,
        grants=frozenset({"ticket:SEC-INC-47702", "ticket:FW-REQ-31402"}),
    )
    assert row_security_settings(p) == {
        CLASSIFICATION_SETTING: "confidential",
        GRANTS_SETTING: "FW-REQ-31402,SEC-INC-47702",
    }


def test_platform_admin_is_capped_at_internal() -> None:
    p = Principal(
        user_id="admin1",
        display_name="A",
        roles=frozenset({Role.PLATFORM_ADMIN}),
        max_classification=Classification.CID,
    )
    assert row_security_settings(p)[CLASSIFICATION_SETTING] == "internal"


def test_malformed_grants_never_reach_the_database() -> None:
    p = Principal(
        user_id="rkeller",
        display_name="R",
        roles=frozenset({Role.ANALYST_L2}),
        grants=frozenset(
            {
                "ticket:SEC-INC-47702,SEC-INC-00001",
                "ticket:x' OR 1=1",
                "entity:device:laptop-zh-0412",
                "ticket:SEC-INC-48213",
            }
        ),
    )
    assert row_security_settings(p)[GRANTS_SETTING] == "SEC-INC-48213"


def test_reveal_grants_also_read() -> None:
    p = Principal(
        user_id="rkeller",
        display_name="R",
        roles=frozenset({Role.ANALYST_L2}),
        grants=frozenset({"reveal:ticket:SEC-INC-47702"}),
    )
    assert row_security_settings(p)[GRANTS_SETTING] == "SEC-INC-47702"


def test_platform_admin_read_grant_is_dropped_reveal_grant_kept() -> None:
    p = Principal(
        user_id="admin1",
        display_name="A",
        roles=frozenset({Role.PLATFORM_ADMIN}),
        grants=frozenset({"ticket:SEC-INC-47702", "reveal:ticket:SEC-INC-47703"}),
    )
    assert row_security_settings(p)[GRANTS_SETTING] == "SEC-INC-47703"


def test_no_roles_no_grants() -> None:
    p = Principal(
        user_id="nobody",
        display_name="N",
        roles=frozenset(),
        grants=frozenset({"ticket:SEC-INC-47702", "reveal:ticket:SEC-INC-47703"}),
    )
    assert row_security_settings(p)[GRANTS_SETTING] == ""
