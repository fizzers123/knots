# The Delta tables from tables.json (sql/tables.sql is the same DDL). Liquid clustering;
# the physical purge horizon delta.deletedFileRetentionDuration = 7 days; deletion vectors
# off, so a DELETE rewrites the files and VACUUM removes the old ones. Not
# delta.appendOnly, because retention needs DELETE: MODIFY is granted to the ingest and
# retention principals only (ADR 0019 section 6.1).

locals {
  reference_tables = jsondecode(file("${path.module}/tables.json"))

  table_properties = merge(
    local.reference_tables.properties,
    { "delta.enableChangeDataFeed" = tostring(var.change_data_feed) },
  )

  catalog_tables = merge([
    for environment in keys(local.environments) : {
      for table in local.reference_tables.tables :
      "${environment}.${table.schema}.${table.name}" => {
        environment = environment
        schema      = table.schema
        name        = table.name
        comment     = table.comment
        cluster_by  = table.clusterBy
        columns     = table.columns
      }
    }
  ]...)
}

resource "databricks_sql_table" "knots" {
  provider = databricks.workspace
  for_each = local.catalog_tables

  catalog_name       = databricks_catalog.knots[each.value.environment].name
  schema_name        = databricks_schema.knots["${each.value.environment}.${each.value.schema}"].name
  name               = each.value.name
  table_type         = "MANAGED"
  data_source_format = "DELTA"
  owner              = var.owners_group
  comment            = each.value.comment
  cluster_keys       = each.value.cluster_by
  properties         = local.table_properties
  warehouse_id       = databricks_sql_endpoint.knots.id

  dynamic "column" {
    for_each = each.value.columns
    content {
      name     = column.value.name
      type     = column.value.type
      nullable = column.value.nullable
    }
  }
}
