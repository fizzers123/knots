# Authentication comes from the bank's pipeline identity (Azure CLI login with workload
# identity federation, or a managed identity). Never a personal access token, never a
# client secret in a variable or in the state (NFR-08).

provider "azurerm" {
  features {}
  subscription_id     = var.subscription_id
  storage_use_azuread = true
}

# Account level: the metastore assignment, the service principals and their workspace
# assignment.
provider "databricks" {
  alias      = "account"
  host       = "https://accounts.azuredatabricks.net"
  account_id = var.databricks_account_id
  auth_type  = var.databricks_auth_type
}

# Workspace level: Unity Catalog objects, grants, the cluster policy, the warehouse, jobs.
provider "databricks" {
  alias                       = "workspace"
  host                        = "https://${azurerm_databricks_workspace.this.workspace_url}"
  azure_workspace_resource_id = azurerm_databricks_workspace.this.id
  auth_type                   = var.databricks_auth_type
}
