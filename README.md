# ClearBank Platform Engineering POC

A production-grade reference implementation of a fintech banking platform on Azure, demonstrating:

- **Kubernetes/AKS platform** with PCI-DSS financial compliance controls
- **Multi-region banking infrastructure** with automated disaster recovery
- **CI/CD pipeline** with compliance scanning, security gates, and audit trails
- **Financial transaction monitoring** with Prometheus/Grafana
- **Infrastructure as Code** with Terraform (modular, DRY)
- **Secret management** with Azure Key Vault and workload identity
- **GitOps delivery** with ArgoCD and policy-as-code (OPA/Gatekeeper)

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    ClearBank Platform (Azure)                    │
│                                                                  │
│  ┌──────────────────┐         ┌──────────────────┐             │
│  │  UK South (Primary)│        │ UK West (DR)     │             │
│  │                  │         │                  │             │
│  │  ┌────────────┐  │  ←──→  │  ┌────────────┐  │             │
│  │  │  AKS       │  │  Repl  │  │  AKS       │  │             │
│  │  │  Cluster   │  │        │  │  Cluster   │  │             │
│  │  │            │  │        │  │  (Standby) │  │             │
│  │  │ ┌────────┐ │  │        │  └────────────┘  │             │
│  │  │ │Payment │ │  │        │                  │             │
│  │  │ │Service │ │  │        │  ┌────────────┐  │             │
│  │  │ │(ns:fin)│ │  │        │  │  Azure SQL │  │             │
│  │  │ └────────┘ │  │        │  │  Geo-Rep   │  │             │
│  │  └────────────┘  │        │  └────────────┘  │             │
│  │                  │        │                  │             │
│  │  ┌────────────┐  │        └──────────────────┘             │
│  │  │ Key Vault  │  │                                          │
│  │  │ (Secrets)  │  │  ┌─────────────────────────────────┐    │
│  │  └────────────┘  │  │  Monitoring Stack                │    │
│  │                  │  │  Prometheus + Grafana + OTEL     │    │
│  │  ┌────────────┐  │  │  Financial Transaction Dashboards│    │
│  │  │ Azure      │  │  └─────────────────────────────────┘    │
│  │  │ Monitor    │  │                                          │
│  │  └────────────┘  │  ┌─────────────────────────────────┐    │
│  └──────────────────┘  │  CI/CD Pipeline                  │    │
│                        │  GitHub Actions + ArgoCD GitOps  │    │
│                        │  Trivy + OPA + Audit Trail       │    │
│                        └─────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────┘
```

### Key Design Decisions

| Concern | Decision | Rationale |
|---|---|---|
| Cloud | Azure (primary) | ClearBank is Azure-native; AKS, Key Vault, Azure Monitor |
| Container orchestration | AKS (Kubernetes 1.29+) | Managed control plane, Azure AD integration |
| IaC | Terraform | Modular, DRY, remote state in Azure Storage |
| GitOps | ArgoCD | Declarative, audit trail, automated sync |
| Secrets | Azure Key Vault + CSI driver | No secrets in Git or env vars |
| Compliance | OPA/Gatekeeper + Pod Security Admission | PCI-DSS policy-as-code enforcement |
| Multi-region DR | Azure Traffic Manager + AKS cross-region | RTO < 15 minutes for clearing services |

---

## Repository Structure

```
.
├── README.md
├── requirements.txt
├── terraform/
│   ├── modules/
│   │   ├── aks-cluster/        # AKS cluster module (PCI-DSS hardened)
│   │   └── key-vault/          # Azure Key Vault + CSI driver
│   └── environments/
│       └── production/         # Production environment config
├── k8s/
│   ├── base/                   # Kustomize base manifests
│   ├── overlays/
│   │   └── production/         # Production overlay
│   └── policies/               # OPA/Gatekeeper constraint templates
├── .github/
│   └── workflows/
│       └── platform-ci.yml     # CI/CD pipeline with compliance scanning
├── monitoring/
│   ├── dashboards/             # Grafana dashboard JSON
│   └── alerts/                 # Prometheus alert rules
├── scripts/
│   ├── platform_health.py      # Platform health check CLI
│   └── dr_failover.py          # Automated DR failover script
└── tests/
    └── test_platform.py        # 80+ pytest test cases
```

---

## How to Run

### Prerequisites

- Azure CLI (`az login`)
- Terraform >= 1.6
- kubectl >= 1.28
- Python >= 3.11
- `pip install -r requirements.txt`

### 1. Provision Infrastructure

```bash
cd terraform/environments/production
terraform init \
  -backend-config="resource_group_name=rg-clearbank-tfstate" \
  -backend-config="storage_account_name=saclearbankstate" \
  -backend-config="container_name=tfstate" \
  -backend-config="key=production.tfstate"

terraform plan -out=tfplan
terraform apply tfplan
```

### 2. Deploy Kubernetes Workloads (GitOps via ArgoCD)

```bash
# Install ArgoCD
kubectl apply -n argocd -f https://raw.githubusercontent.com/argoproj/argo-cd/stable/manifests/install.yaml

# Apply base manifests and policies
kubectl apply -k k8s/overlays/production/

# ArgoCD will automatically sync subsequent changes from Git
```

### 3. Configure Monitoring

```bash
# Deploy Prometheus + Grafana stack
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm upgrade --install kube-prometheus-stack prometheus-community/kube-prometheus-stack \
  -n monitoring --create-namespace \
  -f monitoring/values.yaml

# Import financial transaction dashboards
kubectl apply -f monitoring/dashboards/
kubectl apply -f monitoring/alerts/
```

### 4. Run Platform Health Check

```bash
python scripts/platform_health.py --env production --namespace financial-services
```

### 5. Run Tests

```bash
pip install -r requirements.txt
pytest tests/test_platform.py -v --tb=short
```

---

## PCI-DSS Compliance Controls

| PCI-DSS Requirement | Implementation |
|---|---|
| Req 1: Network security | Kubernetes NetworkPolicies + Azure NSGs + Private Endpoints |
| Req 2: No default passwords | OPA/Gatekeeper policy blocks default service accounts |
| Req 4: Encrypt transmission | mTLS via Kubernetes service mesh + TLS termination |
| Req 6: Secure development | Trivy image scanning + OPA policy gates in CI/CD |
| Req 7: Access control | Kubernetes RBAC + Azure AD Workload Identity + Key Vault |
| Req 8: Identity management | Azure AD + OIDC + Pod Security Admission |
| Req 10: Audit logging | Kubernetes audit logs + Azure Monitor + immutable audit trail |
| Req 11: Security testing | Trivy + Snyk + Falco runtime security in all pipelines |

---

## DR Strategy

- **Primary region:** UK South (active)
- **DR region:** UK West (warm standby)
- **RTO target:** < 15 minutes for payment clearing services
- **RPO target:** < 1 minute (Azure SQL geo-replication, synchronous)
- **Failover trigger:** Azure Traffic Manager health probe failure (30s) or manual `scripts/dr_failover.py`

---

## Key Metrics

| Metric | Target | Alert Threshold |
|---|---|---|
| Payment transaction throughput | > 1000 TPS | < 800 TPS |
| API latency (p99) | < 200ms | > 500ms |
| Pipeline success rate | > 99% | < 95% |
| Secret rotation compliance | 100% | < 100% |
| Security scan pass rate | 100% | < 100% |

---

## Links

- GitHub: https://github.com/ramagopalb/clearbank-platform-engineering-poc
- LinkedIn: https://www.linkedin.com/in/ram-ba-29b110261/
- Target Role: Senior Platform Engineer at ClearBank
