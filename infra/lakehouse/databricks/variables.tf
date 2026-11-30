# Every value the bank must decide. None of them has a real default: names, ids, ranges and
# keys are the bank's. README.md, "Variables", explains each one (a test keeps the two equal).

# --- Accounts and authentication ---------------------------------------------------------

variable "subscription_id" {
  description = "The Azure subscription that holds the workspace, its network and its storage."
  type        = string
}

variable "databricks_account_id" {
  description = "The bank's Azure Databricks account id (account console)."
  type        = string
}

variable "databricks_auth_type" {
  description = "How Terraform authenticates to Databricks: the pipeline's Azure CLI login or its managed identity. Never a personal access token."
  type        = string
  validation {
    condition     = contains(["azure-cli", "azure-msi"], var.databricks_auth_type)
    error_message = "Only azure-cli or azure-msi: no personal access token, no client secret."
  }
}

variable "metastore_id" {
  description = "The bank's Unity Catalog metastore in Switzerland North (one per region and account)."
  type        = string
}

# --- Placement and names -----------------------------------------------------------------

variable "location" {
  description = "Azure region. Switzerland North only (LAYERS L13)."
  type        = string
  validation {
    condition     = var.location == "switzerlandnorth"
    error_message = "The reference allows Switzerland North only (ADR 0019 section 6.1, LAYERS L13)."
  }
}

variable "resource_group_name" {
  description = "The resource group the reference creates for the workspace, its network and its storage."
  type        = string
}

variable "name_prefix" {
  description = "Prefix of every Azure resource name (lower case letters and digits, 3 to 12)."
  type        = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9]{2,11}$", var.name_prefix))
    error_message = "3 to 12 lower case letters and digits, starting with a letter."
  }
}

variable "tags" {
  description = "Tags on every Azure resource (the bank's cost centre, data owner, classification)."
  type        = map(string)
}

# --- Network -----------------------------------------------------------------------------

variable "vnet_address_space" {
  description = "Address space of the workspace VNet (the bank's IP plan)."
  type        = list(string)
}

variable "subnet_prefixes" {
  description = "Prefixes of the host and container subnets (VNet injection, /26 or larger each) and of the private endpoint subnet."
  type = object({
    host              = string
    container         = string
    private_endpoints = string
  })
}

variable "egress_next_hop_ip" {
  description = "The bank's egress firewall (a virtual appliance): every route out of the compute subnets goes there, and it allows only the Azure Databricks service tags the region needs."
  type        = string
}

variable "private_dns_zone_ids" {
  description = "The bank's existing private DNS zones privatelink.azuredatabricks.net and privatelink.dfs.core.windows.net (usually in the hub)."
  type = object({
    databricks = string
    dfs        = string
  })
}

variable "create_browser_authentication_endpoint" {
  description = "Whether this workspace hosts the region's browser_authentication private endpoint (one per region and private DNS zone; false if another workspace already has it)."
  type        = bool
}

variable "ip_access_allow_list" {
  description = "Networks allowed to reach the workspace front end: the bank's admin network and the KNOTS worker's egress."
  type        = list(string)
}

# --- Storage and keys --------------------------------------------------------------------

variable "storage_account_name" {
  description = "Name of the ADLS Gen2 account for the catalogs' managed storage (globally unique, 3 to 24 lower case letters and digits)."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.storage_account_name))
    error_message = "3 to 24 lower case letters and digits."
  }
}

variable "storage_replication" {
  description = "ZRS (three zones in Switzerland North) or GRS (paired with Switzerland West). Both stay in Switzerland."
  type        = string
  validation {
    condition     = contains(["ZRS", "GRS"], var.storage_replication)
    error_message = "ZRS or GRS only: both keep every copy in Switzerland."
  }
}

variable "cmk_key_ids" {
  description = "Versionless key ids in the bank's Key Vault Managed HSM in Switzerland: managed services, managed disks, the workspace root storage and the catalog storage account."
  type = object({
    managed_services = string
    managed_disks    = string
    workspace_root   = string
    storage          = string
  })
}

# --- Unity Catalog and principals --------------------------------------------------------

variable "owners_group" {
  description = "The bank group that owns the catalogs, schemas, tables and jobs (never a person)."
  type        = string
}

variable "service_principal_application_ids" {
  description = "Entra application ids of the service principals, per environment (prod, test) and role (shipper, ingest, retention). Their credentials stay in Entra and in the KNOTS secrets provider, never here."
  type = object({
    prod = object({ shipper = string, ingest = string, retention = string })
    test = object({ shipper = string, ingest = string, retention = string })
  })
}

variable "change_data_feed" {
  description = "Whether the tables keep a change data feed (only if the bank's own consumers need it)."
  type        = bool
}

# --- Compute and jobs --------------------------------------------------------------------

variable "runtime_version" {
  description = "The pinned LTS runtime of the job clusters, for example 16.4.x-scala2.12."
  type        = string
  validation {
    condition     = can(regex("^[0-9]+\\.[0-9]+\\.x-scala[0-9.]+$", var.runtime_version))
    error_message = "A pinned runtime such as 16.4.x-scala2.12 (no ML or GPU runtime, no latest)."
  }
}

variable "node_type_id" {
  description = "The VM size of the job clusters."
  type        = string
}

variable "max_workers" {
  description = "The most workers a job cluster may have."
  type        = number
  validation {
    condition     = var.max_workers >= 1 && var.max_workers <= 8
    error_message = "Between 1 and 8."
  }
}

variable "warehouse_size" {
  description = "Size of the one SQL warehouse (replay reads, reconciliation, hunt templates)."
  type        = string
}

variable "reference_repository_url" {
  description = "The bank's GitLab mirror of the KNOTS repository, from which the jobs take their code."
  type        = string
}

variable "reference_commit" {
  description = "The pinned commit (40 hex digits) of the reference job code. Never a branch or a tag."
  type        = string
  validation {
    condition     = can(regex("^[0-9a-f]{40}$", var.reference_commit))
    error_message = "A full commit hash: jobs never run from a branch or a tag."
  }
}

variable "ingest_interval_minutes" {
  description = "How often knots-bronze-ingest loads the landing volume (ADR 0019: 5)."
  type        = number
  validation {
    condition     = contains([5, 10, 15, 30, 60], var.ingest_interval_minutes)
    error_message = "One of 5, 10, 15, 30 or 60."
  }
}

variable "schedule_timezone" {
  description = "Time zone of the job schedules."
  type        = string
}

variable "bronze_retention_days" {
  description = "How long the lakehouse keeps bronze.events (the bank's own use; KNOTS keeps 14 days locally)."
  type        = number
  validation {
    condition     = var.bronze_retention_days >= 1 && var.bronze_retention_days <= 3650
    error_message = "Between 1 and 3650 days."
  }
}

variable "silver_retention_days" {
  description = "How long the lakehouse keeps silver.signals and silver.entities_daily."
  type        = number
  validation {
    condition     = var.silver_retention_days >= 1 && var.silver_retention_days <= 3650
    error_message = "Between 1 and 3650 days."
  }
}

# --- Audit -------------------------------------------------------------------------------

variable "siem_eventhub_authorization_rule_id" {
  description = "The Event Hub namespace authorization rule of the bank's SIEM that receives the workspace's audit logs."
  type        = string
}

variable "siem_eventhub_name" {
  description = "The Event Hub of the bank's SIEM for the workspace's audit logs."
  type        = string
}
