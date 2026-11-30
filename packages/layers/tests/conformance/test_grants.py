"""The lakehouse grants the suite expects are least privilege (ADR 0019 section 6.1)."""

from vibesoar_layers.conformance.grants import (
    BRONZE_TABLE,
    LAKEHOUSE_GRANTS,
    LANDING_VOLUME,
    PRINCIPAL_NAMES,
    SILVER_TABLES,
    WORKSPACE_PERMISSIONS,
    LakehousePrincipal,
    Securable,
)

P = LakehousePrincipal


def privileges(principal: LakehousePrincipal, name: str) -> frozenset[str]:
    return frozenset().union(
        *(g.privileges for g in LAKEHOUSE_GRANTS if g.principal is principal and g.name == name)
    )


def test_every_principal_is_named_and_granted() -> None:
    assert set(PRINCIPAL_NAMES) == set(LakehousePrincipal)
    assert {g.principal for g in LAKEHOUSE_GRANTS} == set(LakehousePrincipal)


def test_the_shipper_can_ship_and_read_back_but_never_change_a_row() -> None:
    assert privileges(P.SHIPPER, LANDING_VOLUME) == {"WRITE_VOLUME"}
    for table in (BRONZE_TABLE, *SILVER_TABLES):
        assert privileges(P.SHIPPER, table) == {"SELECT"}
    held = {p for g in LAKEHOUSE_GRANTS if g.principal is P.SHIPPER for p in g.privileges}
    assert held == {"USE_CATALOG", "USE_SCHEMA", "WRITE_VOLUME", "SELECT"}


def test_only_ingest_and_retention_modify() -> None:
    modifiers = {g.principal for g in LAKEHOUSE_GRANTS if "MODIFY" in g.privileges}
    assert modifiers == {P.INGEST, P.RETENTION}
    assert all(g.securable is Securable.TABLE for g in LAKEHOUSE_GRANTS if "MODIFY" in g.privileges)


def test_no_broad_privilege_and_no_duplicate() -> None:
    broad = {"ALL_PRIVILEGES", "MANAGE", "CREATE_TABLE", "CREATE_SCHEMA", "EXTERNAL_USE_SCHEMA"}
    assert not any(g.privileges & broad for g in LAKEHOUSE_GRANTS)
    keys = [(g.principal, g.securable, g.name) for g in LAKEHOUSE_GRANTS]
    assert len(keys) == len(set(keys))
    pairs = [(w.principal, w.object) for w in WORKSPACE_PERMISSIONS]
    assert len(pairs) == len(set(pairs))
    assert {w.level for w in WORKSPACE_PERMISSIONS} == {"CAN_USE"}
