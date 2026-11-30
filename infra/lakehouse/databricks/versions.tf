# The reference of the Databricks side of a KNOTS lakehouse backend (ADR 0019 section 6.1,
# LY-033). The bank applies it through its own change process; KNOTS never runs it.
#
# Terraform and both providers are pinned exactly; .terraform.lock.hcl holds their hashes
# (NFR-10). Bump the versions and the lock file together (README, "Updating the pins").

terraform {
  required_version = "= 1.16.5"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "= 5.9.0"
    }
    databricks = {
      source  = "databricks/databricks"
      version = "= 1.137.0"
    }
  }
}
