"""The grants of the reference Terraform equal the conformance suite's expectations (LY-033).

Terraform reads ``grants.json`` (``grants.tf``, ``compute.tf``); this test compares the file
with ``vibesoar_layers.conformance.grants`` and checks that no ``.tf`` file grants anything
outside it.
"""

import json
import re
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from vibesoar_layers.conformance.grants import (
    LAKEHOUSE_GRANTS,
    PRINCIPAL_NAMES,
    WORKSPACE_PERMISSIONS,
    LakehousePrincipal,
)

ROOT = Path(__file__).resolve().parents[1]


class Grant(BaseModel):
    model_config = ConfigDict(extra="forbid")
    principal: str
    securable: str
    name: str
    privileges: list[str]


class Permission(BaseModel):
    model_config = ConfigDict(extra="forbid")
    principal: str
    object: str
    level: str


class GrantsFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    comment: str
    principals: dict[str, str]
    grants: list[Grant]
    workspacePermissions: list[Permission]  # noqa: N815 - the file's key


def reference() -> GrantsFile:
    return GrantsFile.model_validate_json((ROOT / "grants.json").read_text(encoding="utf-8"))


def terraform() -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(ROOT.glob("*.tf"))}


def test_the_grants_equal_the_conformance_expectations() -> None:
    """One entry per principal and securable, and no privilege listed twice."""
    file = reference()
    in_terraform = {
        (g.principal, g.securable, g.name, frozenset(g.privileges)) for g in file.grants
    }
    expected = {
        (g.principal.value, g.securable.value, g.name, g.privileges) for g in LAKEHOUSE_GRANTS
    }
    assert in_terraform == expected
    assert len(file.grants) == len(LAKEHOUSE_GRANTS)
    assert len({(g.principal, g.securable, g.name) for g in file.grants}) == len(file.grants)
    assert all(len(set(g.privileges)) == len(g.privileges) for g in file.grants)


def test_the_principals_and_workspace_permissions_equal_the_expectations() -> None:
    file = reference()
    assert file.principals == {p.value: name for p, name in PRINCIPAL_NAMES.items()}
    assert {(w.principal, w.object, w.level) for w in file.workspacePermissions} == {
        (w.principal.value, w.object.value, w.level) for w in WORKSPACE_PERMISSIONS
    }
    assert len(file.workspacePermissions) == len(WORKSPACE_PERMISSIONS)
    assert {g.principal for g in file.grants} == {p.value for p in LakehousePrincipal}


def test_every_granted_securable_exists_in_the_reference() -> None:
    tables = json.loads((ROOT / "tables.json").read_text(encoding="utf-8"))["tables"]
    names = {f"{t['schema']}.{t['name']}" for t in tables}
    catalog_tf = terraform()["catalog.tf"]
    schemas = set(re.findall(r'"(bronze|silver|ops)"', catalog_tf))
    for grant in reference().grants:
        if grant.securable == "table":
            assert grant.name in names, grant.name
        elif grant.securable == "schema":
            assert grant.name in schemas, grant.name
        elif grant.securable == "volume":
            assert grant.name == "bronze.landing"
            assert 'name         = "landing"' in catalog_tf
        else:
            assert grant.securable == "catalog"
            assert grant.name == ""


def test_terraform_grants_nothing_outside_grants_json() -> None:
    """Grants: one authoritative resource, its grant blocks only from grants.json. Workspace
    permissions: a principal only from grants.json; literal entries name the owners group
    and nothing else. No identities or ACL mechanisms besides these."""
    files = terraform()
    text = "\n".join(files.values())
    assert len(re.findall(r'resource "databricks_grants"', text)) == 1
    assert 'resource "databricks_grant"' not in text
    assert not re.search(r"privileges\s*=\s*\[", text)
    assert set(re.findall(r"privileges\s*=\s*(.+)", text)) == {
        "grant.privileges",
        "grant.value.privileges",
    }
    assert "for grant in local.reference_grants.grants" in files["grants.tf"]
    principals = re.findall(r"service_principal_name\s*=\s*(.+)", text)
    assert principals
    assert all(
        p.endswith("[access_control.value.principal].application_id")
        or p.endswith("[each.value.run_as].application_id")
        for p in principals
    ), principals
    assert set(re.findall(r"(?<!\w)group_name\s*=\s*(.+)", text)) == {"var.owners_group"}
    assert not re.search(r"(?<!single_)user_name\s*=", text)
    singles = re.findall(r"single_user_name\s*=\s*(.+)", text)
    assert singles == ["databricks_service_principal.knots[each.value.run_as].application_id"]
    for forbidden in (
        "databricks_grant ",
        "databricks_sql_permissions",
        "databricks_access_control_rule_set",
        "databricks_group",
        "databricks_user",
        "databricks_group_member",
        "databricks_secret_acl",
    ):
        assert f'resource "{forbidden.strip()}"' not in text, forbidden


def test_jobs_run_as_the_ingest_and_retention_principals_only() -> None:
    jobs = terraform()["jobs.tf"]
    run_as = set(re.findall(r'run_as\s*=\s*"\$\{environment\}\.(\w+)"', jobs))
    assert run_as == {"ingest", "retention"}
