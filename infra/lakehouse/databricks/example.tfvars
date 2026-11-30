# A fictional example of every variable (README, "Variables"). Copy it to a file of your
# own (git ignores *.tfvars except this one) and replace every value: the ranges below are
# documentation ranges, the names are fictional, and the ids are placeholders.

subscription_id       = "<subscription id of the lakehouse landing zone>"
databricks_account_id = "<Azure Databricks account id>"
databricks_auth_type  = "azure-cli"
metastore_id          = "<Unity Catalog metastore id in Switzerland North>"

location            = "switzerlandnorth"
resource_group_name = "rg-knots-lakehouse"
name_prefix         = "knotslh"
tags = {
  owner          = "knots"
  data_owner     = "ciso-office"
  classification = "confidential"
}

vnet_address_space = ["198.51.100.0/24"]
subnet_prefixes = {
  host              = "198.51.100.0/26"
  container         = "198.51.100.64/26"
  private_endpoints = "198.51.100.128/27"
}
egress_next_hop_ip = "192.0.2.4"
private_dns_zone_ids = {
  databricks = "<resource id of the hub zone privatelink.azuredatabricks.net>"
  dfs        = "<resource id of the hub zone privatelink.dfs.core.windows.net>"
}
create_browser_authentication_endpoint = true
ip_access_allow_list                   = ["192.0.2.0/25", "203.0.113.16/28"]

storage_account_name = "stknotslhexample"
storage_replication  = "ZRS"
cmk_key_ids = {
  managed_services = "<versionless id of the HSM key knots-dbw-services>"
  managed_disks    = "<versionless id of the HSM key knots-dbw-disks>"
  workspace_root   = "<versionless id of the HSM key knots-dbw-root>"
  storage          = "<versionless id of the HSM key knots-storage>"
}

owners_group = "knots-lakehouse-owners"
service_principal_application_ids = {
  prod = {
    shipper   = "<Entra application id of sp-knots-shipper-prod>"
    ingest    = "<Entra application id of sp-knots-ingest-prod>"
    retention = "<Entra application id of sp-knots-retention-prod>"
  }
  test = {
    shipper   = "<Entra application id of sp-knots-shipper-test>"
    ingest    = "<Entra application id of sp-knots-ingest-test>"
    retention = "<Entra application id of sp-knots-retention-test>"
  }
}
change_data_feed = false

runtime_version          = "16.4.x-scala2.12"
node_type_id             = "Standard_D4ds_v5"
max_workers              = 2
warehouse_size           = "2X-Small"
reference_repository_url = "https://gitlab.bank.example/security/knots.git"
reference_commit         = "0123456789abcdef0123456789abcdef01234567"
ingest_interval_minutes  = 5
schedule_timezone        = "Europe/Zurich"
bronze_retention_days    = 365
silver_retention_days    = 730

siem_eventhub_authorization_rule_id = "<resource id of the SIEM Event Hub namespace's send rule>"
siem_eventhub_name                  = "databricks-audit"
