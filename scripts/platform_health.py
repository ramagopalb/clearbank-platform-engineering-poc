#!/usr/bin/env python3
"""
ClearBank Platform Health Check CLI

Checks the health of the ClearBank platform across:
- Kubernetes cluster and node pools
- Azure Key Vault connectivity and secret freshness
- Payment transaction SLO compliance
- PCI-DSS policy enforcement status
- Multi-region DR readiness

Usage:
    python platform_health.py --env production --namespace financial-services
    python platform_health.py --check slo --env production
    python platform_health.py --check security --namespace financial-services
"""

import argparse
import json
import sys
import time
from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime, timezone

import requests
import yaml

try:
    from kubernetes import client as k8s_client, config as k8s_config
    from kubernetes.client.rest import ApiException
    K8S_AVAILABLE = True
except ImportError:
    K8S_AVAILABLE = False

try:
    from azure.identity import DefaultAzureCredential
    from azure.keyvault.secrets import SecretClient
    AZURE_AVAILABLE = True
except ImportError:
    AZURE_AVAILABLE = False

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich import print as rprint
    RICH_AVAILABLE = True
    console = Console()
except ImportError:
    RICH_AVAILABLE = False
    console = None


# ── Data Classes ──────────────────────────────────────────────────────────────

@dataclass
class HealthCheck:
    name: str
    status: str  # "PASS", "FAIL", "WARN", "SKIP"
    message: str
    details: dict = field(default_factory=dict)
    duration_ms: float = 0.0


@dataclass
class PlatformHealthReport:
    environment: str
    timestamp: str
    checks: list = field(default_factory=list)
    overall_status: str = "UNKNOWN"

    def add_check(self, check: HealthCheck):
        self.checks.append(check)

    def compute_overall(self):
        statuses = [c.status for c in self.checks if c.status != "SKIP"]
        if any(s == "FAIL" for s in statuses):
            self.overall_status = "FAIL"
        elif any(s == "WARN" for s in statuses):
            self.overall_status = "WARN"
        elif all(s == "PASS" for s in statuses):
            self.overall_status = "PASS"
        else:
            self.overall_status = "UNKNOWN"
        return self.overall_status


# ── Kubernetes Health Checks ───────────────────────────────────────────────────

class KubernetesHealthChecker:
    """Checks Kubernetes cluster health for ClearBank platform."""

    def __init__(self, kubeconfig: Optional[str] = None):
        if not K8S_AVAILABLE:
            self.available = False
            return
        try:
            if kubeconfig:
                k8s_config.load_kube_config(config_file=kubeconfig)
            else:
                try:
                    k8s_config.load_incluster_config()
                except k8s_config.ConfigException:
                    k8s_config.load_kube_config()
            self.core_v1 = k8s_client.CoreV1Api()
            self.apps_v1 = k8s_client.AppsV1Api()
            self.available = True
        except Exception:
            self.available = False

    def check_node_health(self) -> HealthCheck:
        """Verify all nodes are Ready."""
        start = time.time()
        if not self.available:
            return HealthCheck("k8s_node_health", "SKIP", "Kubernetes client not available")

        try:
            nodes = self.core_v1.list_node()
            total = len(nodes.items)
            not_ready = []

            for node in nodes.items:
                for condition in node.status.conditions:
                    if condition.type == "Ready" and condition.status != "True":
                        not_ready.append(node.metadata.name)

            duration = (time.time() - start) * 1000
            if not_ready:
                return HealthCheck(
                    "k8s_node_health", "FAIL",
                    f"{len(not_ready)}/{total} nodes not Ready: {not_ready}",
                    {"not_ready_nodes": not_ready, "total_nodes": total},
                    duration
                )
            return HealthCheck(
                "k8s_node_health", "PASS",
                f"All {total} nodes are Ready",
                {"total_nodes": total},
                duration
            )
        except ApiException as e:
            return HealthCheck("k8s_node_health", "FAIL", f"API error: {e.reason}")

    def check_financial_deployments(self, namespace: str = "financial-services") -> HealthCheck:
        """Verify all deployments in financial namespace are available."""
        start = time.time()
        if not self.available:
            return HealthCheck("financial_deployments", "SKIP", "Kubernetes client not available")

        try:
            deployments = self.apps_v1.list_namespaced_deployment(namespace)
            unhealthy = []

            for dep in deployments.items:
                desired = dep.spec.replicas or 1
                available = dep.status.available_replicas or 0
                if available < desired:
                    unhealthy.append({
                        "name": dep.metadata.name,
                        "desired": desired,
                        "available": available
                    })

            duration = (time.time() - start) * 1000
            total = len(deployments.items)

            if unhealthy:
                return HealthCheck(
                    "financial_deployments", "FAIL",
                    f"{len(unhealthy)}/{total} deployments unhealthy in {namespace}",
                    {"unhealthy": unhealthy, "namespace": namespace},
                    duration
                )
            return HealthCheck(
                "financial_deployments", "PASS",
                f"All {total} deployments healthy in {namespace}",
                {"total_deployments": total, "namespace": namespace},
                duration
            )
        except ApiException as e:
            return HealthCheck("financial_deployments", "FAIL", f"API error: {e.reason}")

    def check_pod_security_policies(self, namespace: str = "financial-services") -> HealthCheck:
        """Check that all pods in financial namespace have required security context (PCI-DSS)."""
        start = time.time()
        if not self.available:
            return HealthCheck("pod_security_policies", "SKIP", "Kubernetes client not available")

        try:
            pods = self.core_v1.list_namespaced_pod(namespace)
            violations = []

            for pod in pods.items:
                for container in pod.spec.containers:
                    sc = container.security_context
                    if sc is None:
                        violations.append({
                            "pod": pod.metadata.name,
                            "container": container.name,
                            "issue": "No securityContext defined"
                        })
                        continue

                    if not sc.run_as_non_root:
                        violations.append({
                            "pod": pod.metadata.name,
                            "container": container.name,
                            "issue": "runAsNonRoot not set to true"
                        })

                    if sc.privileged:
                        violations.append({
                            "pod": pod.metadata.name,
                            "container": container.name,
                            "issue": "Privileged container (PCI-DSS violation)"
                        })

            duration = (time.time() - start) * 1000
            if violations:
                return HealthCheck(
                    "pod_security_policies", "FAIL",
                    f"{len(violations)} PCI-DSS security violations in {namespace}",
                    {"violations": violations[:10], "total_violations": len(violations)},
                    duration
                )
            return HealthCheck(
                "pod_security_policies", "PASS",
                f"All pods in {namespace} comply with PCI-DSS security policies",
                {"pods_checked": len(pods.items)},
                duration
            )
        except ApiException as e:
            return HealthCheck("pod_security_policies", "FAIL", f"API error: {e.reason}")


# ── Azure Key Vault Health Checks ─────────────────────────────────────────────

class KeyVaultHealthChecker:
    """Checks Azure Key Vault health and secret rotation compliance."""

    def __init__(self, vault_url: str):
        self.vault_url = vault_url
        if AZURE_AVAILABLE and vault_url:
            try:
                credential = DefaultAzureCredential()
                self.client = SecretClient(vault_url=vault_url, credential=credential)
                self.available = True
            except Exception:
                self.available = False
        else:
            self.available = False

    def check_vault_connectivity(self) -> HealthCheck:
        """Verify Key Vault is accessible."""
        start = time.time()
        if not self.available:
            return HealthCheck("key_vault_connectivity", "SKIP", "Azure SDK not available")

        try:
            list(self.client.list_properties_of_secrets())
            duration = (time.time() - start) * 1000
            return HealthCheck(
                "key_vault_connectivity", "PASS",
                f"Key Vault accessible: {self.vault_url}",
                {"vault_url": self.vault_url},
                duration
            )
        except Exception as e:
            return HealthCheck("key_vault_connectivity", "FAIL", f"Cannot reach Key Vault: {e}")

    def check_secret_rotation_compliance(self, max_age_days: int = 90) -> HealthCheck:
        """Check that no secrets exceed max_age_days (PCI-DSS rotation requirement)."""
        start = time.time()
        if not self.available:
            return HealthCheck("secret_rotation", "SKIP", "Azure SDK not available")

        try:
            now = datetime.now(timezone.utc)
            expired = []
            checked = 0

            for prop in self.client.list_properties_of_secrets():
                checked += 1
                if prop.updated_on:
                    age_days = (now - prop.updated_on).days
                    if age_days > max_age_days:
                        expired.append({
                            "name": prop.name,
                            "age_days": age_days,
                            "last_updated": prop.updated_on.isoformat()
                        })

            duration = (time.time() - start) * 1000
            if expired:
                return HealthCheck(
                    "secret_rotation", "FAIL",
                    f"{len(expired)}/{checked} secrets exceed {max_age_days}-day rotation requirement (PCI-DSS)",
                    {"expired_secrets": expired, "max_age_days": max_age_days},
                    duration
                )
            return HealthCheck(
                "secret_rotation", "PASS",
                f"All {checked} secrets rotated within {max_age_days} days",
                {"secrets_checked": checked, "max_age_days": max_age_days},
                duration
            )
        except Exception as e:
            return HealthCheck("secret_rotation", "FAIL", f"Error checking secrets: {e}")


# ── Prometheus SLO Health Checks ─────────────────────────────────────────────

class PrometheusHealthChecker:
    """Checks SLO compliance via Prometheus queries."""

    def __init__(self, prometheus_url: str = "http://localhost:9090"):
        self.url = prometheus_url.rstrip("/")
        self.session = requests.Session()
        self.session.timeout = 10

    def _query(self, promql: str) -> Optional[float]:
        try:
            resp = self.session.get(
                f"{self.url}/api/v1/query",
                params={"query": promql},
                timeout=10
            )
            resp.raise_for_status()
            data = resp.json()
            result = data.get("data", {}).get("result", [])
            if result:
                return float(result[0]["value"][1])
            return None
        except Exception:
            return None

    def check_payment_error_rate(self, threshold: float = 0.01) -> HealthCheck:
        """Check payment transaction error rate SLO."""
        start = time.time()
        value = self._query(
            "rate(payment_transactions_total{status='failed'}[5m]) / "
            "rate(payment_transactions_total[5m])"
        )
        duration = (time.time() - start) * 1000

        if value is None:
            return HealthCheck(
                "payment_error_rate", "SKIP",
                "Prometheus not reachable or no payment metrics",
                duration_ms=duration
            )

        pct = value * 100
        if value > threshold:
            return HealthCheck(
                "payment_error_rate", "FAIL",
                f"Payment error rate {pct:.3f}% exceeds SLO {threshold*100:.1f}%",
                {"error_rate_pct": pct, "threshold_pct": threshold * 100},
                duration
            )
        return HealthCheck(
            "payment_error_rate", "PASS",
            f"Payment error rate {pct:.4f}% within SLO {threshold*100:.1f}%",
            {"error_rate_pct": pct, "threshold_pct": threshold * 100},
            duration
        )

    def check_payment_throughput(self, min_tps: float = 800.0) -> HealthCheck:
        """Check payment throughput meets minimum TPS."""
        start = time.time()
        value = self._query(
            "rate(payment_transactions_total{status='success'}[5m])"
        )
        duration = (time.time() - start) * 1000

        if value is None:
            return HealthCheck(
                "payment_throughput", "SKIP",
                "Prometheus not reachable or no payment metrics",
                duration_ms=duration
            )

        if value < min_tps:
            return HealthCheck(
                "payment_throughput", "WARN" if value > min_tps * 0.8 else "FAIL",
                f"Payment throughput {value:.1f} TPS below target {min_tps} TPS",
                {"current_tps": value, "min_tps": min_tps},
                duration
            )
        return HealthCheck(
            "payment_throughput", "PASS",
            f"Payment throughput {value:.1f} TPS (target: {min_tps} TPS)",
            {"current_tps": value, "min_tps": min_tps},
            duration
        )


# ── Report Formatting ─────────────────────────────────────────────────────────

def format_report(report: PlatformHealthReport) -> str:
    """Format health report as text."""
    lines = [
        f"ClearBank Platform Health Report",
        f"Environment: {report.environment}",
        f"Timestamp: {report.timestamp}",
        f"Overall Status: {report.overall_status}",
        "=" * 60
    ]

    for check in report.checks:
        status_icon = {
            "PASS": "[OK]", "FAIL": "[FAIL]",
            "WARN": "[WARN]", "SKIP": "[SKIP]"
        }.get(check.status, "[?]")
        lines.append(f"  {status_icon} {check.name}: {check.message}")
        if check.duration_ms > 0:
            lines.append(f"       Duration: {check.duration_ms:.1f}ms")
        if check.details and check.status in ("FAIL", "WARN"):
            lines.append(f"       Details: {json.dumps(check.details, indent=8)}")

    lines.append("=" * 60)
    return "\n".join(lines)


# ── Main CLI ──────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="ClearBank Platform Health Check CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--env", default="production", help="Environment name")
    parser.add_argument("--namespace", default="financial-services",
                        help="Kubernetes namespace to check")
    parser.add_argument("--prometheus-url", default="http://localhost:9090",
                        help="Prometheus server URL")
    parser.add_argument("--vault-url", default="",
                        help="Azure Key Vault URL")
    parser.add_argument("--kubeconfig", default=None,
                        help="Path to kubeconfig file")
    parser.add_argument("--check",
                        choices=["all", "k8s", "slo", "security", "vault"],
                        default="all",
                        help="Which checks to run")
    parser.add_argument("--output", choices=["text", "json"], default="text",
                        help="Output format")
    args = parser.parse_args()

    report = PlatformHealthReport(
        environment=args.env,
        timestamp=datetime.now(timezone.utc).isoformat()
    )

    # Kubernetes checks
    if args.check in ("all", "k8s", "security"):
        k8s_checker = KubernetesHealthChecker(kubeconfig=args.kubeconfig)
        report.add_check(k8s_checker.check_node_health())
        report.add_check(k8s_checker.check_financial_deployments(args.namespace))
        if args.check in ("all", "security"):
            report.add_check(k8s_checker.check_pod_security_policies(args.namespace))

    # SLO / Prometheus checks
    if args.check in ("all", "slo"):
        prom_checker = PrometheusHealthChecker(prometheus_url=args.prometheus_url)
        report.add_check(prom_checker.check_payment_error_rate())
        report.add_check(prom_checker.check_payment_throughput())

    # Azure Key Vault checks
    if args.check in ("all", "vault") and args.vault_url:
        kv_checker = KeyVaultHealthChecker(vault_url=args.vault_url)
        report.add_check(kv_checker.check_vault_connectivity())
        report.add_check(kv_checker.check_secret_rotation_compliance())

    overall = report.compute_overall()

    if args.output == "json":
        output = {
            "environment": report.environment,
            "timestamp": report.timestamp,
            "overall_status": report.overall_status,
            "checks": [
                {
                    "name": c.name,
                    "status": c.status,
                    "message": c.message,
                    "details": c.details,
                    "duration_ms": c.duration_ms
                }
                for c in report.checks
            ]
        }
        print(json.dumps(output, indent=2))
    else:
        print(format_report(report))

    # Exit with appropriate code
    sys.exit(0 if overall in ("PASS", "WARN") else 1)


if __name__ == "__main__":
    main()
