/**
 * ClearBank Azure Key Vault Module
 *
 * Provisions Azure Key Vault with:
 * - Private endpoint (no public access — PCI-DSS compliant)
 * - Soft delete + purge protection (immutable secrets for audit)
 * - RBAC-based access control (replaces legacy access policies)
 * - Diagnostic settings for Azure Monitor audit trail
 * - Workload identity federation for AKS pod access
 */

terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.95"
    }
  }
}

# ── Variables ─────────────────────────────────────────────────────────────────

variable "vault_name" {
  description = "Name of the Key Vault (must be globally unique)"
  type        = string
  validation {
    condition     = length(var.vault_name) <= 24
    error_message = "Key Vault name must be 24 characters or fewer."
  }
}

variable "resource_group_name" {
  description = "Resource group for the Key Vault"
  type        = string
}

variable "location" {
  description = "Azure region"
  type        = string
  default     = "uksouth"
}

variable "tenant_id" {
  description = "Azure AD tenant ID"
  type        = string
}

variable "subnet_id" {
  description = "Subnet ID for Key Vault private endpoint"
  type        = string
}

variable "private_dns_zone_id" {
  description = "Private DNS zone ID for Key Vault (privatelink.vaultcore.azure.net)"
  type        = string
}

variable "log_analytics_workspace_id" {
  description = "Log Analytics workspace for diagnostic settings"
  type        = string
}

variable "aks_kubelet_identity_object_id" {
  description = "Object ID of the AKS kubelet identity for Key Vault access"
  type        = string
}

variable "rotation_policy_days" {
  description = "Number of days before secrets trigger rotation notification"
  type        = number
  default     = 60
}

variable "tags" {
  description = "Tags to apply to all resources"
  type        = map(string)
  default = {
    environment = "production"
    compliance  = "pci-dss"
    managed-by  = "terraform"
  }
}

# ── Data Sources ──────────────────────────────────────────────────────────────

data "azurerm_client_config" "current" {}

# ── Key Vault ─────────────────────────────────────────────────────────────────

resource "azurerm_key_vault" "main" {
  name                = var.vault_name
  location            = var.location
  resource_group_name = var.resource_group_name
  tenant_id           = var.tenant_id
  sku_name            = "premium"  # HSM-backed keys for PCI-DSS

  # PCI-DSS: Immutable secrets (cannot be permanently deleted)
  soft_delete_retention_days = 90
  purge_protection_enabled   = true

  # PCI-DSS: RBAC over legacy access policies
  enable_rbac_authorization = true

  # PCI-DSS: No public network access
  public_network_access_enabled = false

  network_acls {
    default_action = "Deny"
    bypass         = "AzureServices"
    ip_rules       = []
    virtual_network_subnet_ids = []
  }

  tags = var.tags
}

# ── Private Endpoint (PCI-DSS: no public access) ──────────────────────────────

resource "azurerm_private_endpoint" "key_vault" {
  name                = "${var.vault_name}-pe"
  location            = var.location
  resource_group_name = var.resource_group_name
  subnet_id           = var.subnet_id

  private_service_connection {
    name                           = "${var.vault_name}-psc"
    private_connection_resource_id = azurerm_key_vault.main.id
    subresource_names              = ["vault"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "default"
    private_dns_zone_ids = [var.private_dns_zone_id]
  }

  tags = var.tags
}

# ── RBAC: AKS workload identity access ───────────────────────────────────────

resource "azurerm_role_assignment" "aks_secret_user" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = var.aks_kubelet_identity_object_id
}

resource "azurerm_role_assignment" "aks_crypto_user" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Crypto User"
  principal_id         = var.aks_kubelet_identity_object_id
}

# ── Diagnostic Settings (PCI-DSS: audit trail) ────────────────────────────────

resource "azurerm_monitor_diagnostic_setting" "key_vault" {
  name                       = "${var.vault_name}-diag"
  target_resource_id         = azurerm_key_vault.main.id
  log_analytics_workspace_id = var.log_analytics_workspace_id

  enabled_log {
    category = "AuditEvent"
  }

  enabled_log {
    category = "AzurePolicyEvaluationDetails"
  }

  metric {
    category = "AllMetrics"
    enabled  = true
  }
}

# ── Outputs ───────────────────────────────────────────────────────────────────

output "vault_id" {
  value       = azurerm_key_vault.main.id
  description = "Key Vault resource ID"
}

output "vault_uri" {
  value       = azurerm_key_vault.main.vault_uri
  description = "Key Vault URI for secret references"
}

output "vault_name" {
  value       = azurerm_key_vault.main.name
  description = "Key Vault name"
}

output "private_endpoint_ip" {
  value       = azurerm_private_endpoint.key_vault.private_service_connection[0].private_ip_address
  description = "Private IP address of the Key Vault endpoint"
}
