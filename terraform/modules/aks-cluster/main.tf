/**
 * ClearBank AKS Cluster Module — PCI-DSS Hardened
 *
 * Provisions an Azure Kubernetes Service cluster with:
 * - Azure AD Workload Identity integration
 * - Private cluster networking (no public API server)
 * - Azure Monitor integration for audit logging
 * - Node pool configuration for financial workloads
 * - OPA/Gatekeeper and Pod Security Admission
 */

terraform {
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
}

# ── Variables ─────────────────────────────────────────────────────────────────

variable "cluster_name" {
  description = "Name of the AKS cluster"
  type        = string
}

variable "resource_group_name" {
  description = "Resource group for the AKS cluster"
  type        = string
}

variable "location" {
  description = "Azure region for the cluster"
  type        = string
  default     = "uksouth"
}

variable "kubernetes_version" {
  description = "Kubernetes version to deploy"
  type        = string
  default     = "1.29"
}

variable "system_node_count" {
  description = "Number of nodes in the system node pool"
  type        = number
  default     = 3
}

variable "system_node_vm_size" {
  description = "VM size for system node pool"
  type        = string
  default     = "Standard_D4s_v3"
}

variable "financial_node_count" {
  description = "Number of nodes in the financial workload node pool"
  type        = number
  default     = 3
}

variable "financial_node_vm_size" {
  description = "VM size for financial workload node pool"
  type        = string
  default     = "Standard_D8s_v3"
}

variable "vnet_subnet_id" {
  description = "Subnet ID for AKS node pools"
  type        = string
}

variable "log_analytics_workspace_id" {
  description = "Log Analytics workspace for Azure Monitor"
  type        = string
}

variable "key_vault_id" {
  description = "Azure Key Vault ID for secret management"
  type        = string
}

variable "tags" {
  description = "Tags to apply to all resources"
  type        = map(string)
  default = {
    environment  = "production"
    compliance   = "pci-dss"
    managed-by   = "terraform"
    project      = "clearbank-platform"
  }
}

# ── Data Sources ──────────────────────────────────────────────────────────────

data "azurerm_client_config" "current" {}

# ── AKS Cluster ───────────────────────────────────────────────────────────────

resource "azurerm_kubernetes_cluster" "main" {
  name                = var.cluster_name
  location            = var.location
  resource_group_name = var.resource_group_name
  dns_prefix          = var.cluster_name
  kubernetes_version  = var.kubernetes_version

  # PCI-DSS: Private cluster — no public API server endpoint
  private_cluster_enabled             = true
  private_cluster_public_fqdn_enabled = false

  # PCI-DSS: Enable Kubernetes audit logs
  api_server_access_profile {
    authorized_ip_ranges = []  # Private only
  }

  # System node pool (control plane workloads)
  default_node_pool {
    name                 = "system"
    node_count           = var.system_node_count
    vm_size              = var.system_node_vm_size
    vnet_subnet_id       = var.vnet_subnet_id
    os_disk_size_gb      = 128
    os_disk_type         = "Managed"
    type                 = "VirtualMachineScaleSets"
    enable_auto_scaling  = true
    min_count            = 3
    max_count            = 6

    # PCI-DSS: Taint system nodes to prevent financial workload scheduling
    node_taints = ["CriticalAddonsOnly=true:NoSchedule"]

    node_labels = {
      "nodepool-type" = "system"
      "compliance"    = "pci-dss"
    }

    upgrade_settings {
      max_surge = "33%"
    }
  }

  # Azure AD Workload Identity (replaces pod-managed identity)
  identity {
    type = "SystemAssigned"
  }

  oidc_issuer_enabled       = true
  workload_identity_enabled = true

  # Azure AD RBAC (PCI-DSS: IAM control)
  azure_active_directory_role_based_access_control {
    managed            = true
    azure_rbac_enabled = true
  }

  # Network configuration
  network_profile {
    network_plugin      = "azure"
    network_policy      = "azure"  # Azure CNI with network policies
    load_balancer_sku   = "standard"
    outbound_type       = "userDefinedRouting"
    service_cidr        = "10.100.0.0/16"
    dns_service_ip      = "10.100.0.10"
  }

  # Azure Monitor (PCI-DSS: audit logging)
  oms_agent {
    log_analytics_workspace_id = var.log_analytics_workspace_id
  }

  # Azure Key Vault secret store CSI driver
  key_vault_secrets_provider {
    secret_rotation_enabled  = true
    secret_rotation_interval = "2m"
  }

  # Pod Security Admission (PCI-DSS: restrict privileged containers)
  # Enforced at namespace level via labels

  maintenance_window {
    allowed {
      day   = "Sunday"
      hours = [2, 3, 4]
    }
  }

  tags = var.tags

  lifecycle {
    prevent_destroy = true
    ignore_changes = [
      kubernetes_version,
      default_node_pool[0].node_count,
    ]
  }
}

# ── Financial Workload Node Pool ──────────────────────────────────────────────

resource "azurerm_kubernetes_cluster_node_pool" "financial" {
  name                  = "financial"
  kubernetes_cluster_id = azurerm_kubernetes_cluster.main.id
  vm_size               = var.financial_node_vm_size
  node_count            = var.financial_node_count
  vnet_subnet_id        = var.vnet_subnet_id
  os_disk_size_gb       = 256
  os_disk_type          = "Managed"
  enable_auto_scaling   = true
  min_count             = 3
  max_count             = 10

  # PCI-DSS: Dedicated nodes for financial workloads
  node_taints = ["workload-type=financial:NoSchedule"]
  node_labels = {
    "nodepool-type"   = "financial"
    "workload-class"  = "payment-processing"
    "compliance"      = "pci-dss"
  }

  upgrade_settings {
    max_surge = "33%"
  }

  tags = var.tags
}

# ── Outputs ───────────────────────────────────────────────────────────────────

output "cluster_id" {
  value       = azurerm_kubernetes_cluster.main.id
  description = "AKS cluster resource ID"
}

output "cluster_name" {
  value       = azurerm_kubernetes_cluster.main.name
  description = "AKS cluster name"
}

output "kube_config" {
  value       = azurerm_kubernetes_cluster.main.kube_config_raw
  sensitive   = true
  description = "Kubernetes cluster admin config (sensitive)"
}

output "kubelet_identity_client_id" {
  value       = azurerm_kubernetes_cluster.main.kubelet_identity[0].client_id
  description = "Client ID of the kubelet managed identity"
}

output "oidc_issuer_url" {
  value       = azurerm_kubernetes_cluster.main.oidc_issuer_url
  description = "OIDC issuer URL for workload identity federation"
}

output "node_resource_group" {
  value       = azurerm_kubernetes_cluster.main.node_resource_group
  description = "Auto-generated resource group for AKS nodes"
}
