# Lakeflow Jobs (ADR 0019 section 6.1), per catalog, code from a pinned commit of the
# reference (git_source with a commit, never a branch or a tag), run as the service
# principals, on job compute under the knots-jobs policy:
#
# - knots-bronze-ingest-<env>: COPY INTO from the landing volume, every 5 minutes;
# - knots-retention-<env>: daily DELETE older than the retention, then VACUUM;
# - knots-optimize-<env>: weekly OPTIMIZE.

locals {
  job_file = "infra/lakehouse/databricks/jobs/knots_jobs.py"

  jobs = merge([
    for environment, catalog in local.environments : {
      "${environment}.ingest" = {
        environment = environment
        name        = "knots-bronze-ingest-${environment}"
        run_as      = "${environment}.ingest"
        cron        = "0 0/${var.ingest_interval_minutes} * * * ?"
        timeout     = 3600
        parameters  = ["ingest", "--catalog", catalog, "--run-id", "{{job.run_id}}"]
      }
      "${environment}.retention" = {
        environment = environment
        name        = "knots-retention-${environment}"
        run_as      = "${environment}.retention"
        cron        = "0 30 2 * * ?"
        timeout     = 14400
        parameters = [
          "retention", "--catalog", catalog,
          "--bronze-days", tostring(var.bronze_retention_days),
          "--silver-days", tostring(var.silver_retention_days),
        ]
      }
      "${environment}.optimize" = {
        environment = environment
        name        = "knots-optimize-${environment}"
        run_as      = "${environment}.retention"
        cron        = "0 30 3 ? * SUN"
        timeout     = 14400
        parameters  = ["optimize", "--catalog", catalog]
      }
    }
  ]...)
}

resource "databricks_job" "knots" {
  provider = databricks.workspace
  for_each = local.jobs

  name                = each.value.name
  description         = "KNOTS lakehouse reference job (LY-033), from a pinned commit."
  max_concurrent_runs = 1
  timeout_seconds     = each.value.timeout
  tags = {
    owner = "knots"
  }

  git_source {
    url      = var.reference_repository_url
    provider = "gitLabEnterpriseEdition"
    commit   = var.reference_commit
  }

  run_as {
    service_principal_name = databricks_service_principal.knots[each.value.run_as].application_id
  }

  schedule {
    quartz_cron_expression = each.value.cron
    timezone_id            = var.schedule_timezone
    pause_status           = "UNPAUSED"
  }

  queue {
    enabled = true
  }

  job_cluster {
    job_cluster_key = "knots"
    new_cluster {
      policy_id                   = databricks_cluster_policy.knots_jobs.id
      apply_policy_default_values = true
      spark_version               = var.runtime_version
      node_type_id                = var.node_type_id
      num_workers                 = 1
      data_security_mode          = "SINGLE_USER"
      single_user_name            = databricks_service_principal.knots[each.value.run_as].application_id
      custom_tags = {
        owner = "knots"
      }
    }
  }

  task {
    task_key        = "run"
    job_cluster_key = "knots"
    max_retries     = 2

    min_retry_interval_millis = 60000

    spark_python_task {
      python_file = local.job_file
      source      = "GIT"
      parameters  = each.value.parameters
    }
  }

  depends_on = [databricks_grants.knots, databricks_permissions.cluster_policy]
}

# The owners group manages the jobs. The job's owner is the bank's deploying pipeline
# identity, which needs the "Service Principal User" role on the run-as principals
# (README, operator step 6); no principal of grants.json gets a job permission.
resource "databricks_permissions" "jobs" {
  provider = databricks.workspace
  for_each = databricks_job.knots

  job_id = each.value.id

  access_control {
    group_name       = var.owners_group
    permission_level = "CAN_MANAGE"
  }
}
