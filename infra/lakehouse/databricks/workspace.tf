# Azure Databricks Premium (Unity Catalog needs it) in Switzerland North: VNet injection,
# secure cluster connectivity, public network access off, customer-managed keys for
# managed services, managed disks and the root storage (ADR 0019 section 6.1).

resource "azurerm_databricks_workspace" "this" {
  name                                  = "${var.name_prefix}-dbw"
  location                              = azurerm_resource_group.this.location
  resource_group_name                   = azurerm_resource_group.this.name
  managed_resource_group_name           = "${var.resource_group_name}-managed"
  sku                                   = "premium"
  public_network_access_enabled         = false
  network_security_group_rules_required = "NoAzureDatabricksRules"
  infrastructure_encryption_enabled     = true
  customer_managed_key_enabled          = true
  managed_services_cmk_key_vault_key_id = var.cmk_key_ids.managed_services
  managed_disk_cmk_key_vault_key_id     = var.cmk_key_ids.managed_disks

  managed_disk_cmk_rotation_to_latest_version_enabled = true
  default_storage_firewall_enabled                    = true
  access_connector_id                                 = azurerm_databricks_access_connector.this.id
  tags                                                = var.tags

  custom_parameters {
    no_public_ip                                         = true
    virtual_network_id                                   = azurerm_virtual_network.this.id
    public_subnet_name                                   = azurerm_subnet.compute["host"].name
    private_subnet_name                                  = azurerm_subnet.compute["container"].name
    public_subnet_network_security_group_association_id  = azurerm_subnet_network_security_group_association.compute["host"].id
    private_subnet_network_security_group_association_id = azurerm_subnet_network_security_group_association.compute["container"].id
  }

  enhanced_security_compliance {
    automatic_cluster_update_enabled     = true
    enhanced_security_monitoring_enabled = true
  }
}

# The root storage's key, once the HSM team has granted the workspace's storage identity
# access to it (README, operator step 4).
resource "azurerm_databricks_workspace_root_dbfs_customer_managed_key" "this" {
  workspace_id     = azurerm_databricks_workspace.this.id
  key_vault_key_id = var.cmk_key_ids.workspace_root
}

# Audit log delivery to the bank's SIEM, as for every system (ADR 0019 section 6.1).
resource "azurerm_monitor_diagnostic_setting" "workspace_audit" {
  name                           = "${var.name_prefix}-dbw-audit-to-siem"
  target_resource_id             = azurerm_databricks_workspace.this.id
  eventhub_authorization_rule_id = var.siem_eventhub_authorization_rule_id
  eventhub_name                  = var.siem_eventhub_name

  enabled_log {
    category_group = "allLogs"
  }
}

resource "azurerm_monitor_diagnostic_setting" "storage_audit" {
  name                           = "${var.name_prefix}-st-audit-to-siem"
  target_resource_id             = "${azurerm_storage_account.catalog.id}/blobServices/default"
  eventhub_authorization_rule_id = var.siem_eventhub_authorization_rule_id
  eventhub_name                  = var.siem_eventhub_name

  enabled_log {
    category_group = "audit"
  }
}
