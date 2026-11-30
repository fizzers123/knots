# ADLS Gen2 for the catalogs' managed storage: Switzerland North, hierarchical namespace,
# private endpoint only, ZRS or GRS (both in Switzerland), customer-managed key from the
# bank's Managed HSM, no shared keys, no public access (ADR 0019 section 6.1).

resource "azurerm_user_assigned_identity" "storage_cmk" {
  name                = "${var.name_prefix}-st-cmk"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  tags                = var.tags
}

resource "azurerm_storage_account" "catalog" {
  name                              = var.storage_account_name
  location                          = azurerm_resource_group.this.location
  resource_group_name               = azurerm_resource_group.this.name
  account_kind                      = "StorageV2"
  account_tier                      = "Standard"
  account_replication_type          = var.storage_replication
  is_hns_enabled                    = true
  public_network_access             = "Disabled"
  shared_access_key_enabled         = false
  default_to_oauth_authentication   = true
  allow_nested_items_to_be_public   = false
  cross_tenant_replication_enabled  = false
  https_traffic_only_enabled        = true
  min_tls_version                   = "TLS1_2"
  infrastructure_encryption_enabled = true
  local_user_enabled                = false
  sftp_enabled                      = false
  tags                              = var.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.storage_cmk.id]
  }

  customer_managed_key {
    key_vault_key_id          = var.cmk_key_ids.storage
    user_assigned_identity_id = azurerm_user_assigned_identity.storage_cmk.id
  }

  network_rules {
    default_action = "Deny"
    bypass         = ["None"]

    # The Unity Catalog access connector, by resource instance, and nothing else.
    private_link_access {
      endpoint_resource_id = azurerm_databricks_access_connector.this.id
    }
  }
}

# One container per catalog: knots_prod and knots_test never share a storage root.
resource "azurerm_storage_container" "catalog" {
  for_each = local.environments

  name                  = replace(each.value, "_", "-")
  storage_account_id    = azurerm_storage_account.catalog.id
  container_access_type = "private"
}

# Unity Catalog's identity for the managed storage (the storage credential).
resource "azurerm_databricks_access_connector" "this" {
  name                = "${var.name_prefix}-dbw-uc"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  tags                = var.tags

  identity {
    type = "SystemAssigned"
  }
}

resource "azurerm_role_assignment" "access_connector_storage" {
  scope                = azurerm_storage_account.catalog.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_databricks_access_connector.this.identity[0].principal_id
}
