# Unity Catalog: catalogs knots_prod and knots_test, each with its own managed storage
# location, bound to this workspace only, with the schemas bronze, silver and ops and the
# landing volume. Everything is owned by the bank's owners group, never a person
# (ADR 0019 section 6.1).

locals {
  environments = {
    prod = "knots_prod"
    test = "knots_test"
  }
  schemas = ["bronze", "silver", "ops"]

  catalog_schemas = {
    for pair in setproduct(keys(local.environments), local.schemas) :
    "${pair[0]}.${pair[1]}" => { environment = pair[0], schema = pair[1] }
  }
}

resource "databricks_metastore_assignment" "this" {
  provider     = databricks.account
  metastore_id = var.metastore_id
  workspace_id = azurerm_databricks_workspace.this.workspace_id
}

resource "databricks_storage_credential" "catalog" {
  provider = databricks.workspace
  name     = "${var.name_prefix}-knots-catalog"
  owner    = var.owners_group
  comment  = "KNOTS lakehouse catalogs' managed storage (LY-033)."

  azure_managed_identity {
    access_connector_id = azurerm_databricks_access_connector.this.id
  }

  isolation_mode = "ISOLATION_MODE_ISOLATED"
  depends_on     = [databricks_metastore_assignment.this, azurerm_role_assignment.access_connector_storage]
}

resource "databricks_external_location" "catalog" {
  provider = databricks.workspace
  for_each = local.environments

  name            = "${var.name_prefix}-${replace(each.value, "_", "-")}"
  url             = "abfss://${azurerm_storage_container.catalog[each.key].name}@${azurerm_storage_account.catalog.name}.dfs.core.windows.net/"
  credential_name = databricks_storage_credential.catalog.name
  owner           = var.owners_group
  isolation_mode  = "ISOLATION_MODE_ISOLATED"
  comment         = "Managed storage of ${each.value} (LY-033)."
}

resource "databricks_catalog" "knots" {
  provider = databricks.workspace
  for_each = local.environments

  name                           = each.value
  storage_root                   = databricks_external_location.catalog[each.key].url
  owner                          = var.owners_group
  isolation_mode                 = "ISOLATED"
  enable_predictive_optimization = "DISABLE"
  comment                        = "KNOTS lakehouse backend, ${each.key}: a copy of Bronze and the Silver history, never Gold (ADR 0019)."
  properties = {
    owner = "knots"
  }
}

resource "databricks_workspace_binding" "catalog" {
  provider = databricks.workspace
  for_each = local.environments

  securable_name = databricks_catalog.knots[each.key].name
  securable_type = "catalog"
  workspace_id   = azurerm_databricks_workspace.this.workspace_id
  binding_type   = "BINDING_TYPE_READ_WRITE"
}

resource "databricks_workspace_binding" "external_location" {
  provider = databricks.workspace
  for_each = local.environments

  securable_name = databricks_external_location.catalog[each.key].name
  securable_type = "external_location"
  workspace_id   = azurerm_databricks_workspace.this.workspace_id
  binding_type   = "BINDING_TYPE_READ_WRITE"
}

resource "databricks_workspace_binding" "storage_credential" {
  provider = databricks.workspace

  securable_name = databricks_storage_credential.catalog.name
  securable_type = "storage_credential"
  workspace_id   = azurerm_databricks_workspace.this.workspace_id
  binding_type   = "BINDING_TYPE_READ_WRITE"
}

resource "databricks_schema" "knots" {
  provider = databricks.workspace
  for_each = local.catalog_schemas

  catalog_name = databricks_catalog.knots[each.value.environment].name
  name         = each.value.schema
  owner        = var.owners_group
  comment      = "KNOTS lakehouse, ${each.value.schema} (ADR 0019 section 6.1)."
}

# The push boundary: KNOTS uploads gzipped NDJSON here through the Files API and never
# writes a table or holds a storage credential.
resource "databricks_volume" "landing" {
  provider = databricks.workspace
  for_each = local.environments

  catalog_name = databricks_catalog.knots[each.key].name
  schema_name  = databricks_schema.knots["${each.key}.bronze"].name
  name         = "landing"
  volume_type  = "MANAGED"
  owner        = var.owners_group
  comment      = "Landing files of the KNOTS shipper: <source>/<day>/<first id>-<last id>-<sha256>.ndjson.gz; Silver under _silver/<table>/<day>/."
}

# system.access.audit (who in the bank read what KNOTS shipped) goes to the SIEM too.
resource "databricks_system_schema" "access" {
  provider = databricks.workspace
  schema   = "access"

  depends_on = [databricks_metastore_assignment.this]
}
