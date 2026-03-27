/**
 * ClearBank Production Environment
 *
 * Orchestrates the full platform stack:
 * - Primary AKS cluster (UK South)
 * - DR AKS cluster (UK West)
 * - Azure Key Vault (PCI-DSS hardened)
 * - Azure Monitor + Log Analytics
 * - Networking (VNet, subnets, private DNS zones)
 */

terraform {
  required_version = ">= 1.6"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.95"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 2.53"
    }
  }

  # Remote state in Azure Blob Storage
  backend "azurerm" {
    resource_group_name  = "rg-clearbank-tfstate"
    storage_account_name = "saclearbankstate"
    container_name       = "tfstate"
    key                  = "production.tfstate"
    # Use Azure AD auth (no SAS tokens)
    use_azuread_auth = true
  }
}

provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy    = false
      recover_soft_deleted_key_vaults = true
    }
    resource_group {
      prevent_deletion_if_contains_resources = true
    }
  }
}

# ── Variables ─────────────────────────────────────────────────────────────────

variable "tenant_id" {
  description = "Azure AD tenant ID"
  type        = string
  sensitive   = true
}

variable "subscription_id" {
  description = "Azure subscription ID"
  type        = string
  sensitive   = true
}

locals {
  environment  = "production"
  project      = "clearbank-platform"
  primary_region = "uksouth"
  dr_region      = "ukwest"

  common_tags = {
    environment  = local.environment
    project      = local.project
    compliance   = "pci-dss"
    managed-by   = "terraform"
    cost-centre  = "platform-engineering"
  }
}

# ── Resource Groups ───────────────────────────────────────────────────────────

resource "azurerm_resource_group" "platform_primary" {
  name     = "rg-${local.project}-${local.primary_region}"
  location = local.primary_region
  tags     = local.common_tags
}

resource "azurerm_resource_group" "platform_dr" {
  name     = "rg-${local.project}-${local.dr_region}"
  location = local.dr_region
  tags     = local.common_tags
}

# ── Log Analytics Workspace ───────────────────────────────────────────────────

resource "azurerm_log_analytics_workspace" "platform" {
  name                = "law-${local.project}"
  location            = local.primary_region
  resource_group_name = azurerm_resource_group.platform_primary.name
  sku                 = "PerGB2018"
  retention_in_days   = 90  # PCI-DSS: 90 days minimum retention

  tags = local.common_tags
}

# ── Primary Networking ────────────────────────────────────────────────────────

resource "azurerm_virtual_network" "primary" {
  name                = "vnet-${local.project}-${local.primary_region}"
  location            = local.primary_region
  resource_group_name = azurerm_resource_group.platform_primary.name
  address_space       = ["10.0.0.0/8"]

  tags = local.common_tags
}

resource "azurerm_subnet" "aks_nodes_primary" {
  name                 = "snet-aks-nodes"
  resource_group_name  = azurerm_resource_group.platform_primary.name
  virtual_network_name = azurerm_virtual_network.primary.name
  address_prefixes     = ["10.1.0.0/16"]
}

resource "azurerm_subnet" "private_endpoints" {
  name                 = "snet-private-endpoints"
  resource_group_name  = azurerm_resource_group.platform_primary.name
  virtual_network_name = azurerm_virtual_network.primary.name
  address_prefixes     = ["10.2.0.0/24"]

  private_endpoint_network_policies_enabled = false
}

# ── Primary AKS Cluster ───────────────────────────────────────────────────────

module "aks_primary" {
  source = "../../modules/aks-cluster"

  cluster_name        = "aks-${local.project}-primary"
  resource_group_name = azurerm_resource_group.platform_primary.name
  location            = local.primary_region
  kubernetes_version  = "1.29"

  system_node_count      = 3
  system_node_vm_size    = "Standard_D4s_v3"
  financial_node_count   = 3
  financial_node_vm_size = "Standard_D8s_v3"

  vnet_subnet_id             = azurerm_subnet.aks_nodes_primary.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.platform.id
  key_vault_id               = module.key_vault_primary.vault_id

  tags = local.common_tags
}

# ── Primary Key Vault ─────────────────────────────────────────────────────────

resource "azurerm_private_dns_zone" "key_vault" {
  name                = "privatelink.vaultcore.azure.net"
  resource_group_name = azurerm_resource_group.platform_primary.name
  tags                = local.common_tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "key_vault" {
  name                  = "pdns-kv-link"
  resource_group_name   = azurerm_resource_group.platform_primary.name
  private_dns_zone_name = azurerm_private_dns_zone.key_vault.name
  virtual_network_id    = azurerm_virtual_network.primary.id
  registration_enabled  = false
  tags                  = local.common_tags
}

module "key_vault_primary" {
  source = "../../modules/key-vault"

  vault_name          = "kv-clearbank-prod"
  resource_group_name = azurerm_resource_group.platform_primary.name
  location            = local.primary_region
  tenant_id           = var.tenant_id

  subnet_id           = azurerm_subnet.private_endpoints.id
  private_dns_zone_id = azurerm_private_dns_zone.key_vault.id

  log_analytics_workspace_id     = azurerm_log_analytics_workspace.platform.id
  aks_kubelet_identity_object_id = module.aks_primary.kubelet_identity_client_id

  tags = local.common_tags
}

# ── Outputs ───────────────────────────────────────────────────────────────────

output "primary_cluster_name" {
  value       = module.aks_primary.cluster_name
  description = "Primary AKS cluster name"
}

output "key_vault_uri" {
  value       = module.key_vault_primary.vault_uri
  description = "Primary Key Vault URI"
}

output "log_analytics_workspace_id" {
  value       = azurerm_log_analytics_workspace.platform.id
  description = "Log Analytics workspace ID"
}
