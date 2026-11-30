# What the bank's HSM team and the KNOTS connector instance need. No secret is an output.

output "workspace_host" {
  description = "The workspace host: the KNOTS connector instance's host and the only entry of the worker's egress allowlist (through the private endpoint)."
  value       = azurerm_databricks_workspace.this.workspace_url
}

output "sql_warehouse_id" {
  description = "The warehouse of the Statement Execution API (the connector instance's warehouse_id)."
  value       = databricks_sql_endpoint.knots.id
}

output "landing_volume_paths" {
  description = "Per environment, the Files API path the shipper uploads to."
  value = {
    for environment, catalog in local.environments :
    environment => "/Volumes/${catalog}/bronze/landing"
  }
}

output "shipper_application_ids" {
  description = "Per environment, the application id of sp-knots-shipper (the connector instance's OAuth client)."
  value = {
    for environment in keys(local.environments) :
    environment => databricks_service_principal.knots["${environment}.shipper"].application_id
  }
}

output "hsm_key_users" {
  description = "Principal ids the HSM team grants the Managed HSM Crypto Service Encryption User role on the keys (README, operator step 4)."
  value = {
    storage_account = azurerm_user_assigned_identity.storage_cmk.principal_id
    managed_disks   = azurerm_databricks_workspace.this.managed_disk_identity[0].principal_id
    workspace_root  = azurerm_databricks_workspace.this.storage_account_identity[0].principal_id
  }
}
