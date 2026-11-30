"""The reference Terraform states ADR 0019 section 6.1 and the README names every value the
bank must decide (LY-033). Offline: the files are read, never applied; ``terraform fmt``
and ``validate`` run in the CI job ``lakehouse:terraform-validate``."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parents[2]


def tf() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(ROOT.glob("*.tf")))


def tf_file(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def variables() -> set[str]:
    return set(re.findall(r'^variable "(\w+)"', tf_file("variables.tf"), re.MULTILINE))


def section(text: str, heading: str) -> str:
    match = re.search(rf"^## {heading}\n(.*?)(?=^## |\Z)", text, re.MULTILINE | re.DOTALL)
    assert match, heading
    return match[1]


def test_the_readme_names_every_variable() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    table = section(readme, "Variables")
    named = set(re.findall(r"^\| `(\w+)` \|", table, re.MULTILINE))
    assert len(variables()) >= 30
    assert named == variables()


def test_the_example_sets_every_variable_and_nothing_else() -> None:
    example = (ROOT / "example.tfvars").read_text(encoding="utf-8")
    assert set(re.findall(r"^(\w+)\s*=", example, re.MULTILINE)) == variables()


def test_no_variable_has_a_default() -> None:
    assert not re.search(r"^\s*default\s*=", tf_file("variables.tf"), re.MULTILINE)


def test_terraform_and_the_providers_are_pinned_and_locked() -> None:
    """The CI job runs the same Terraform release, by digest."""
    versions = tf_file("versions.tf")
    required = re.search(r'required_version = "= (\d+\.\d+\.\d+)"', versions)
    assert required
    pins = dict(re.findall(r'source\s*=\s*"([\w/]+)"\s*\n\s*version\s*=\s*"= ([\d.]+)"', versions))
    assert set(pins) == {"hashicorp/azurerm", "databricks/databricks"}
    lock = tf_file(".terraform.lock.hcl")
    for source, version in pins.items():
        block = re.search(
            rf'provider "registry.terraform.io/{source}" \{{\n  version     = "{version}"\n'
            rf'  constraints = "{version}"\n  hashes = \[\n(.*?)\n  \]',
            lock,
            re.DOTALL,
        )
        assert block, source
        hashes = re.findall(r'"(h1:[A-Za-z0-9+/=]{44}|zh:[0-9a-f]{64})"', block[1])
        assert any(h.startswith("h1:") for h in hashes)
        assert any(h.startswith("zh:") for h in hashes)
        assert len(hashes) == block[1].count('"') // 2
    ci = (REPO / ".gitlab-ci.yml").read_text(encoding="utf-8")
    job = re.search(r"^lakehouse:terraform-validate:\n(.*?)(?=^\S)", ci, re.MULTILINE | re.DOTALL)
    assert job
    assert f"hashicorp/terraform:{required[1]}@sha256:" in job[1]
    assert "exit_codes: [77]" in job[1]
    assert "infra/lakehouse/databricks/ci/validate.sh" in job[1]


def test_workspace_and_network() -> None:
    text = tf()
    assert 'condition     = var.location == "switzerlandnorth"' in text
    assert 'contains(["ZRS", "GRS"], var.storage_replication)' in text
    workspace = tf_file("workspace.tf")
    for line in (
        'sku                                   = "premium"',
        "public_network_access_enabled         = false",
        'network_security_group_rules_required = "NoAzureDatabricksRules"',
        "no_public_ip                                         = true",
        "virtual_network_id                                   = azurerm_virtual_network.this.id",
        "customer_managed_key_enabled          = true",
        "managed_services_cmk_key_vault_key_id = var.cmk_key_ids.managed_services",
        "managed_disk_cmk_key_vault_key_id     = var.cmk_key_ids.managed_disks",
        "eventhub_authorization_rule_id = var.siem_eventhub_authorization_rule_id",
    ):
        assert line in workspace, line
    assert 'resource "azurerm_databricks_workspace_root_dbfs_customer_managed_key"' in workspace
    network = tf_file("network.tf")
    assert network.count('subresource_names              = ["databricks_ui_api"]') == 1
    assert 'subresource_names              = ["browser_authentication"]' in network
    assert 'subresource_names              = ["dfs"]' in network
    assert 'next_hop_type          = "VirtualAppliance"' in network
    assert network.count("default_outbound_access_enabled = false") == 1
    assert "default_outbound_access_enabled   = false" in network
    assert "azurerm_public_ip" not in text


def test_storage() -> None:
    storage = tf_file("storage.tf")
    for line in (
        "is_hns_enabled                    = true",
        'public_network_access             = "Disabled"',
        "shared_access_key_enabled         = false",
        "key_vault_key_id          = var.cmk_key_ids.storage",
        'default_action = "Deny"',
    ):
        assert line in storage, line


def test_no_personal_access_tokens_and_no_secrets_in_terraform() -> None:
    text = tf()
    assert '"enableTokensConfig"' in text
    assert re.search(r'"enableTokensConfig"\s*=\s*"false"', text)
    assert re.search(r'"enableIpAccessLists"\s*=\s*"true"', text)
    assert 'status = "RESTRICT_TOKENS_AND_JOB_RUN_AS"' in text
    for forbidden in (
        "databricks_token",
        "databricks_obo_token",
        "databricks_secret_scope",
        "databricks_secret",
        "databricks_service_principal_secret",
        "databricks_git_credential",
        "client_secret",
        "personal_access_token",
        "azure_service_principal",
        "sensitive",
    ):
        assert forbidden not in text, forbidden
    assert 'contains(["azure-cli", "azure-msi"], var.databricks_auth_type)' in text


def test_catalogs_compute_and_jobs() -> None:
    """Every securable is owned by the bank's group, never a person."""
    catalog = tf_file("catalog.tf")
    assert 'prod = "knots_prod"' in catalog
    assert 'test = "knots_test"' in catalog
    assert 'schemas = ["bronze", "silver", "ops"]' in catalog
    owned = (
        "databricks_storage_credential",
        "databricks_external_location",
        "databricks_catalog",
        "databricks_schema",
        "databricks_volume",
    )
    for resource in owned:
        block = catalog.split(f'resource "{resource}"')[1].split("\nresource ")[0]
        assert re.search(r"owner\s+= var\.owners_group", block), resource
    assert re.search(r"owner\s+= var\.owners_group", tf_file("tables.tf"))
    assert 'isolation_mode                 = "ISOLATED"' in catalog
    compute = tf_file("compute.tf")
    assert '"cluster_type"                 = { type = "fixed", value = "job" }' in compute
    assert '"init_scripts.*.volumes.destination"' in compute
    assert "enable_serverless_compute = false" in compute
    assert "auto_stop_mins            = 10" in compute
    jobs = tf_file("jobs.tf")
    assert "commit   = var.reference_commit" in jobs
    assert "branch" not in jobs.split("git_source {")[1].split("}")[0]
    assert "tag " not in jobs.split("git_source {")[1].split("}")[0]
    assert 'source      = "GIT"' in jobs
    assert "policy_id                   = databricks_cluster_policy.knots_jobs.id" in jobs
    assert "existing_cluster_id" not in jobs
    assert "EXTERNAL_LINKS" not in tf()
