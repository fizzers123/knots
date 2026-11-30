# Compute (ADR 0019 section 6.1): one cluster policy for job compute only, and one small
# SQL warehouse (classic, in the bank's VNet data plane) for the Statement Execution API.
# Serverless is not used: only after serverless egress control is verified in Switzerland
# North (docs/lakehouse/measurements.md, M6).

locals {
  # Dedicated (single user) or standard access mode; both names the API knows.
  access_modes = ["SINGLE_USER", "DATA_SECURITY_MODE_DEDICATED", "USER_ISOLATION", "DATA_SECURITY_MODE_STANDARD"]

  forbidden = { type = "forbidden", hidden = true }

  cluster_policy = merge(
    {
      "cluster_type"                 = { type = "fixed", value = "job" }
      "spark_version"                = { type = "fixed", value = var.runtime_version }
      "runtime_engine"               = { type = "fixed", value = "STANDARD", hidden = true }
      "data_security_mode"           = { type = "allowlist", values = local.access_modes }
      "node_type_id"                 = { type = "fixed", value = var.node_type_id }
      "driver_node_type_id"          = { type = "fixed", value = var.node_type_id, hidden = true }
      "num_workers"                  = { type = "range", minValue = 0, maxValue = var.max_workers }
      "enable_local_disk_encryption" = { type = "fixed", value = true, hidden = true }
      "azure_attributes.availability" = {
        type = "fixed", value = "ON_DEMAND_AZURE", hidden = true
      }
      "custom_tags.owner" = { type = "fixed", value = "knots" }
    },
    # No init scripts from anywhere, no custom containers, no SSH keys, no instance pools.
    {
      for key in [
        "init_scripts.*.workspace.destination",
        "init_scripts.*.volumes.destination",
        "init_scripts.*.abfss.destination",
        "init_scripts.*.file.destination",
        "init_scripts.*.dbfs.destination",
        "docker_image.url",
        "ssh_public_keys.*",
        "instance_pool_id",
        "driver_instance_pool_id",
        "cluster_log_conf.type",
      ] : key => local.forbidden
    },
  )
}

resource "databricks_cluster_policy" "knots_jobs" {
  provider = databricks.workspace

  name                  = "knots-jobs"
  description           = "KNOTS reference jobs only: job compute, pinned LTS runtime, no init scripts, no libraries (LY-033)."
  definition            = jsonencode(local.cluster_policy)
  max_clusters_per_user = 3
}

resource "databricks_sql_endpoint" "knots" {
  provider = databricks.workspace

  name                      = "knots-lakehouse"
  cluster_size              = var.warehouse_size
  min_num_clusters          = 1
  max_num_clusters          = 1
  auto_stop_mins            = 10
  warehouse_type            = "PRO"
  enable_serverless_compute = false
  enable_photon             = false
  spot_instance_policy      = "RELIABILITY_OPTIMIZED"

  tags {
    custom_tags {
      key   = "owner"
      value = "knots"
    }
  }

  depends_on = [databricks_metastore_assignment.this]
}

# Workspace permissions: the owners group manages, the principals of grants.json use.
locals {
  workspace_permissions = {
    for object in ["sql_warehouse", "cluster_policy"] : object => flatten([
      for environment in keys(local.environments) : [
        for permission in local.reference_grants.workspacePermissions : {
          principal = "${environment}.${permission.principal}"
          level     = permission.level
        } if permission.object == object
      ]
    ])
  }
}

resource "databricks_permissions" "sql_warehouse" {
  provider        = databricks.workspace
  sql_endpoint_id = databricks_sql_endpoint.knots.id

  access_control {
    group_name       = var.owners_group
    permission_level = "CAN_MANAGE"
  }

  dynamic "access_control" {
    for_each = local.workspace_permissions["sql_warehouse"]
    content {
      service_principal_name = databricks_service_principal.knots[access_control.value.principal].application_id
      permission_level       = access_control.value.level
    }
  }
}

resource "databricks_permissions" "cluster_policy" {
  provider          = databricks.workspace
  cluster_policy_id = databricks_cluster_policy.knots_jobs.id

  dynamic "access_control" {
    for_each = local.workspace_permissions["cluster_policy"]
    content {
      service_principal_name = databricks_service_principal.knots[access_control.value.principal].application_id
      permission_level       = access_control.value.level
    }
  }
}
