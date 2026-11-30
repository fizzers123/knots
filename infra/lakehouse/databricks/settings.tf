# Workspace settings (ADR 0019 section 6.1): no personal access tokens, IP access lists,
# no legacy access, workspace admins restricted, no downloads or exports of results and
# notebooks, verbose audit logs.

resource "databricks_workspace_conf" "this" {
  provider = databricks.workspace

  custom_config = {
    "enableTokensConfig"                               = "false"
    "enableIpAccessLists"                              = "true"
    "enableVerboseAuditLogs"                           = "true"
    "enableDbfsFileBrowser"                            = "false"
    "enableExportNotebook"                             = "false"
    "enableNotebookTableClipboard"                     = "false"
    "enableResultsDownloading"                         = "false"
    "enableUploadDataUis"                              = "false"
    "enableWebTerminal"                                = "false"
    "enableDeprecatedGlobalInitScripts"                = "false"
    "enforceUserIsolation"                             = "true"
    "storeInteractiveNotebookResultsInCustomerAccount" = "true"
  }
}

resource "databricks_ip_access_list" "allow" {
  provider = databricks.workspace

  label        = "bank-networks"
  list_type    = "ALLOW"
  ip_addresses = var.ip_access_allow_list

  depends_on = [databricks_workspace_conf.this]
}

resource "databricks_restrict_workspace_admins_setting" "this" {
  provider = databricks.workspace

  restrict_workspace_admins {
    status = "RESTRICT_TOKENS_AND_JOB_RUN_AS"
  }
}

resource "databricks_disable_legacy_access_setting" "this" {
  provider = databricks.workspace

  disable_legacy_access {
    value = true
  }
}
