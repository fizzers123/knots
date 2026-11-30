# VNet injection with secure cluster connectivity (no public IPs on any node), Private Link
# for the front end and the back end ("simplified deployment": one databricks_ui_api
# endpoint in the workspace VNet serves both), public network access off, and every route
# out of the compute subnets through the bank's egress firewall (ADR 0019 section 6.1).

resource "azurerm_resource_group" "this" {
  name     = var.resource_group_name
  location = var.location
  tags     = var.tags
}

resource "azurerm_virtual_network" "this" {
  name                = "${var.name_prefix}-dbw-vnet"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  address_space       = var.vnet_address_space
  tags                = var.tags
}

resource "azurerm_network_security_group" "compute" {
  name                = "${var.name_prefix}-dbw-nsg"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  tags                = var.tags
}

resource "azurerm_route_table" "compute" {
  name                          = "${var.name_prefix}-dbw-rt"
  location                      = azurerm_resource_group.this.location
  resource_group_name           = azurerm_resource_group.this.name
  bgp_route_propagation_enabled = false
  tags                          = var.tags

  route {
    name                   = "default-via-bank-firewall"
    address_prefix         = "0.0.0.0/0"
    next_hop_type          = "VirtualAppliance"
    next_hop_in_ip_address = var.egress_next_hop_ip
  }
}

locals {
  compute_subnets = {
    host      = var.subnet_prefixes.host
    container = var.subnet_prefixes.container
  }
}

resource "azurerm_subnet" "compute" {
  for_each = local.compute_subnets

  name                            = "${var.name_prefix}-dbw-${each.key}"
  resource_group_name             = azurerm_resource_group.this.name
  virtual_network_name            = azurerm_virtual_network.this.name
  address_prefixes                = [each.value]
  default_outbound_access_enabled = false

  delegation {
    name = "databricks"
    service_delegation {
      name = "Microsoft.Databricks/workspaces"
      actions = [
        "Microsoft.Network/virtualNetworks/subnets/join/action",
        "Microsoft.Network/virtualNetworks/subnets/prepareNetworkPolicies/action",
        "Microsoft.Network/virtualNetworks/subnets/unprepareNetworkPolicies/action",
      ]
    }
  }
}

resource "azurerm_subnet_network_security_group_association" "compute" {
  for_each = azurerm_subnet.compute

  subnet_id                 = each.value.id
  network_security_group_id = azurerm_network_security_group.compute.id
}

resource "azurerm_subnet_route_table_association" "compute" {
  for_each = azurerm_subnet.compute

  subnet_id      = each.value.id
  route_table_id = azurerm_route_table.compute.id
}

resource "azurerm_subnet" "private_endpoints" {
  name                              = "${var.name_prefix}-dbw-pe"
  resource_group_name               = azurerm_resource_group.this.name
  virtual_network_name              = azurerm_virtual_network.this.name
  address_prefixes                  = [var.subnet_prefixes.private_endpoints]
  default_outbound_access_enabled   = false
  private_endpoint_network_policies = "Enabled"
}

# Front end and back end: the workspace REST API (the KNOTS worker's only destination,
# ADR 0018 CG2) and the secure cluster connectivity relay.
resource "azurerm_private_endpoint" "ui_api" {
  name                = "${var.name_prefix}-dbw-pe-ui-api"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  subnet_id           = azurerm_subnet.private_endpoints.id
  tags                = var.tags

  private_service_connection {
    name                           = "ui-api"
    private_connection_resource_id = azurerm_databricks_workspace.this.id
    subresource_names              = ["databricks_ui_api"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "databricks"
    private_dns_zone_ids = [var.private_dns_zone_ids.databricks]
  }
}

# Single sign-on for people's browsers when public access is off (one per region and DNS zone).
resource "azurerm_private_endpoint" "browser_authentication" {
  count = var.create_browser_authentication_endpoint ? 1 : 0

  name                = "${var.name_prefix}-dbw-pe-auth"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  subnet_id           = azurerm_subnet.private_endpoints.id
  tags                = var.tags

  private_service_connection {
    name                           = "browser-authentication"
    private_connection_resource_id = azurerm_databricks_workspace.this.id
    subresource_names              = ["browser_authentication"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "databricks"
    private_dns_zone_ids = [var.private_dns_zone_ids.databricks]
  }
}

resource "azurerm_private_endpoint" "storage_dfs" {
  name                = "${var.name_prefix}-st-pe-dfs"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  subnet_id           = azurerm_subnet.private_endpoints.id
  tags                = var.tags

  private_service_connection {
    name                           = "dfs"
    private_connection_resource_id = azurerm_storage_account.catalog.id
    subresource_names              = ["dfs"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "dfs"
    private_dns_zone_ids = [var.private_dns_zone_ids.dfs]
  }
}
