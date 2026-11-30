# The three principals of ADR 0019 section 6.1, once per environment, so a credential of
# the KNOTS TEST deployment can never write the PROD catalog:
#
# - sp-knots-shipper-<env>: KNOTS' only identity (OAuth machine to machine);
# - sp-knots-ingest-<env>: the run-as identity of knots-bronze-ingest;
# - sp-knots-retention-<env>: the run-as identity of knots-retention and knots-optimize.
#
# They are Entra applications of the bank. Their credentials (a client secret in the KNOTS
# secrets provider, or workload identity federation) never pass through Terraform.

locals {
  reference_grants = jsondecode(file("${path.module}/grants.json"))

  service_principals = merge([
    for environment in keys(local.environments) : {
      for role, display_name in local.reference_grants.principals :
      "${environment}.${role}" => {
        environment    = environment
        role           = role
        display_name   = "${display_name}-${environment}"
        application_id = var.service_principal_application_ids[environment][role]
      }
    }
  ]...)
}

resource "databricks_service_principal" "knots" {
  provider = databricks.account
  for_each = local.service_principals

  application_id = each.value.application_id
  display_name   = each.value.display_name
  active         = true
}

resource "databricks_mws_permission_assignment" "knots" {
  provider = databricks.account
  for_each = local.service_principals

  workspace_id = azurerm_databricks_workspace.this.workspace_id
  principal_id = databricks_service_principal.knots[each.key].id
  permissions  = ["USER"]

  depends_on = [databricks_metastore_assignment.this]
}

# Entitlements: none beyond what the role needs. No cluster or pool creation for anyone;
# SQL access only for the shipper (the Statement Execution API).
resource "databricks_entitlements" "knots" {
  provider = databricks.workspace
  for_each = local.service_principals

  service_principal_id       = databricks_service_principal.knots[each.key].id
  workspace_access           = true
  databricks_sql_access      = each.value.role == "shipper"
  allow_cluster_create       = false
  allow_instance_pool_create = false

  depends_on = [databricks_mws_permission_assignment.knots]
}
