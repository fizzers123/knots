# Unity Catalog grants, exactly those of grants.json, nothing else. databricks_grants is
# authoritative: it removes every grant on the securable that is not listed here, so a
# grant added by hand is undone at the next apply. Owners own; people have no grants.

locals {
  # One entry per environment and securable, with every principal's privileges on it.
  securables = distinct([
    for grant in local.reference_grants.grants : "${grant.securable}:${grant.name}"
  ])

  catalog_grants = merge([
    for environment, catalog in local.environments : {
      for securable in local.securables :
      "${environment}:${securable}" => {
        environment = environment
        type        = split(":", securable)[0]
        full_name = (
          split(":", securable)[1] == "" ? catalog : "${catalog}.${split(":", securable)[1]}"
        )
        grants = [
          for grant in local.reference_grants.grants : {
            principal  = "${environment}.${grant.principal}"
            privileges = grant.privileges
          } if "${grant.securable}:${grant.name}" == securable
        ]
      }
    }
  ]...)
}

resource "databricks_grants" "knots" {
  provider = databricks.workspace
  for_each = local.catalog_grants

  catalog = each.value.type == "catalog" ? each.value.full_name : null
  schema  = each.value.type == "schema" ? each.value.full_name : null
  volume  = each.value.type == "volume" ? each.value.full_name : null
  table   = each.value.type == "table" ? each.value.full_name : null

  dynamic "grant" {
    for_each = each.value.grants
    content {
      principal  = databricks_service_principal.knots[grant.value.principal].application_id
      privileges = grant.value.privileges
    }
  }

  depends_on = [
    databricks_schema.knots,
    databricks_volume.landing,
    databricks_sql_table.knots,
    databricks_mws_permission_assignment.knots,
  ]
}
