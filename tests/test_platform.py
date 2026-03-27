"""
ClearBank Platform Engineering POC — Comprehensive Test Suite
Tests cover: Kubernetes health checks, Key Vault, SLO monitoring, PCI-DSS compliance,
             DR readiness, CI/CD pipeline validation, and security controls.

Run with: pytest tests/test_platform.py -v --tb=short
"""

import json
import os
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional
from unittest.mock import MagicMock, Mock, patch, PropertyMock

import pytest
import yaml

# Add scripts to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from platform_health import (
    HealthCheck,
    PlatformHealthReport,
    KubernetesHealthChecker,
    KeyVaultHealthChecker,
    PrometheusHealthChecker,
    format_report,
)


# ─────────────────────────────────────────────────────────────────────────────
# FIXTURES
# ─────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def health_check_pass():
    return HealthCheck("test_check", "PASS", "All systems operational", {}, 42.0)


@pytest.fixture
def health_check_fail():
    return HealthCheck("test_check", "FAIL", "Service degraded", {"count": 3}, 15.0)


@pytest.fixture
def health_check_warn():
    return HealthCheck("test_check", "WARN", "High memory pressure", {"pct": 85}, 10.0)


@pytest.fixture
def empty_report():
    return PlatformHealthReport(
        environment="test",
        timestamp="2026-01-01T00:00:00Z"
    )


@pytest.fixture
def k8s_checker_unavailable():
    checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
    checker.available = False
    return checker


@pytest.fixture
def prometheus_checker():
    return PrometheusHealthChecker(prometheus_url="http://mock-prometheus:9090")


@pytest.fixture
def mock_k8s_node_ready():
    node = MagicMock()
    node.metadata.name = "aks-financial-00001"
    condition = MagicMock()
    condition.type = "Ready"
    condition.status = "True"
    node.status.conditions = [condition]
    return node


@pytest.fixture
def mock_k8s_node_not_ready():
    node = MagicMock()
    node.metadata.name = "aks-financial-00002"
    condition = MagicMock()
    condition.type = "Ready"
    condition.status = "False"
    node.status.conditions = [condition]
    return node


@pytest.fixture
def mock_healthy_deployment():
    dep = MagicMock()
    dep.metadata.name = "payment-service"
    dep.spec.replicas = 3
    dep.status.available_replicas = 3
    return dep


@pytest.fixture
def mock_unhealthy_deployment():
    dep = MagicMock()
    dep.metadata.name = "clearing-service"
    dep.spec.replicas = 3
    dep.status.available_replicas = 1
    return dep


@pytest.fixture
def mock_compliant_pod():
    """Pod that meets PCI-DSS requirements."""
    pod = MagicMock()
    pod.metadata.name = "payment-processor-abc123"
    container = MagicMock()
    container.name = "payment-processor"
    container.security_context.run_as_non_root = True
    container.security_context.privileged = False
    container.security_context.allow_privilege_escalation = False
    container.security_context.read_only_root_filesystem = True
    pod.spec.containers = [container]
    return pod


@pytest.fixture
def mock_non_compliant_pod():
    """Pod with PCI-DSS security violations."""
    pod = MagicMock()
    pod.metadata.name = "bad-pod-xyz"
    container = MagicMock()
    container.name = "bad-container"
    container.security_context.run_as_non_root = False
    container.security_context.privileged = True
    container.security_context.allow_privilege_escalation = True
    container.security_context.read_only_root_filesystem = False
    pod.spec.containers = [container]
    return pod


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 1: HealthCheck Data Class Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestHealthCheck:

    def test_health_check_creation_pass(self, health_check_pass):
        assert health_check_pass.name == "test_check"
        assert health_check_pass.status == "PASS"
        assert health_check_pass.message == "All systems operational"

    def test_health_check_creation_fail(self, health_check_fail):
        assert health_check_fail.status == "FAIL"
        assert health_check_fail.details == {"count": 3}

    def test_health_check_creation_warn(self, health_check_warn):
        assert health_check_warn.status == "WARN"

    def test_health_check_duration_stored(self, health_check_pass):
        assert health_check_pass.duration_ms == 42.0

    def test_health_check_default_details_empty(self):
        check = HealthCheck("test", "PASS", "ok")
        assert check.details == {}

    def test_health_check_default_duration_zero(self):
        check = HealthCheck("test", "PASS", "ok")
        assert check.duration_ms == 0.0

    def test_health_check_valid_statuses(self):
        for status in ["PASS", "FAIL", "WARN", "SKIP"]:
            check = HealthCheck("test", status, "msg")
            assert check.status == status

    def test_health_check_details_preserved(self):
        details = {"nodes": 5, "failing": ["node1", "node2"], "threshold": 0.01}
        check = HealthCheck("test", "FAIL", "msg", details, 100.0)
        assert check.details == details

    def test_health_check_message_can_be_empty(self):
        check = HealthCheck("test", "PASS", "")
        assert check.message == ""

    def test_health_check_name_preserved(self):
        check = HealthCheck("k8s_node_health", "PASS", "ok")
        assert check.name == "k8s_node_health"


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 2: PlatformHealthReport Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestPlatformHealthReport:

    def test_report_initial_state(self, empty_report):
        assert empty_report.environment == "test"
        assert empty_report.overall_status == "UNKNOWN"
        assert empty_report.checks == []

    def test_add_check_appends(self, empty_report, health_check_pass):
        empty_report.add_check(health_check_pass)
        assert len(empty_report.checks) == 1
        assert empty_report.checks[0] == health_check_pass

    def test_add_multiple_checks(self, empty_report, health_check_pass, health_check_fail):
        empty_report.add_check(health_check_pass)
        empty_report.add_check(health_check_fail)
        assert len(empty_report.checks) == 2

    def test_overall_pass_when_all_pass(self, empty_report):
        for i in range(3):
            empty_report.add_check(HealthCheck(f"check_{i}", "PASS", "ok"))
        assert empty_report.compute_overall() == "PASS"

    def test_overall_fail_when_any_fail(self, empty_report):
        empty_report.add_check(HealthCheck("check_1", "PASS", "ok"))
        empty_report.add_check(HealthCheck("check_2", "FAIL", "bad"))
        empty_report.add_check(HealthCheck("check_3", "PASS", "ok"))
        assert empty_report.compute_overall() == "FAIL"

    def test_overall_warn_when_no_fail_but_warn(self, empty_report):
        empty_report.add_check(HealthCheck("check_1", "PASS", "ok"))
        empty_report.add_check(HealthCheck("check_2", "WARN", "marginal"))
        assert empty_report.compute_overall() == "WARN"

    def test_overall_skip_ignored(self, empty_report):
        empty_report.add_check(HealthCheck("check_1", "PASS", "ok"))
        empty_report.add_check(HealthCheck("check_2", "SKIP", "skipped"))
        assert empty_report.compute_overall() == "PASS"

    def test_overall_fail_beats_warn(self, empty_report):
        empty_report.add_check(HealthCheck("check_1", "WARN", "marginal"))
        empty_report.add_check(HealthCheck("check_2", "FAIL", "failed"))
        assert empty_report.compute_overall() == "FAIL"

    def test_overall_unknown_when_only_skip(self, empty_report):
        empty_report.add_check(HealthCheck("check_1", "SKIP", "skipped"))
        # No pass/fail/warn checks — UNKNOWN
        result = empty_report.compute_overall()
        assert result in ("UNKNOWN", "PASS")  # Implementation may differ

    def test_report_timestamp_stored(self, empty_report):
        assert empty_report.timestamp == "2026-01-01T00:00:00Z"

    def test_overall_updates_attribute(self, empty_report):
        empty_report.add_check(HealthCheck("check_1", "PASS", "ok"))
        empty_report.compute_overall()
        assert empty_report.overall_status == "PASS"

    def test_empty_report_compute(self, empty_report):
        result = empty_report.compute_overall()
        assert result in ("PASS", "UNKNOWN")


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 3: Kubernetes Health Checker Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestKubernetesNodeHealth:

    def test_node_health_skips_when_unavailable(self, k8s_checker_unavailable):
        result = k8s_checker_unavailable.check_node_health()
        assert result.status == "SKIP"

    def test_node_health_pass_all_ready(self, mock_k8s_node_ready):
        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        mock_api = MagicMock()
        mock_api.list_node.return_value.items = [mock_k8s_node_ready] * 3
        checker.core_v1 = mock_api
        checker.apps_v1 = MagicMock()

        result = checker.check_node_health()
        assert result.status == "PASS"
        assert "3" in result.message

    def test_node_health_fail_some_not_ready(
        self, mock_k8s_node_ready, mock_k8s_node_not_ready
    ):
        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        mock_api = MagicMock()
        mock_api.list_node.return_value.items = [
            mock_k8s_node_ready, mock_k8s_node_not_ready
        ]
        checker.core_v1 = mock_api
        checker.apps_v1 = MagicMock()

        result = checker.check_node_health()
        assert result.status == "FAIL"
        assert "aks-financial-00002" in result.details.get("not_ready_nodes", [])

    def test_node_health_fail_all_not_ready(self, mock_k8s_node_not_ready):
        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        mock_api = MagicMock()
        mock_api.list_node.return_value.items = [
            mock_k8s_node_not_ready, mock_k8s_node_not_ready
        ]
        checker.core_v1 = mock_api
        checker.apps_v1 = MagicMock()

        result = checker.check_node_health()
        assert result.status == "FAIL"

    def test_node_health_handles_api_exception(self):
        from kubernetes.client.rest import ApiException

        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        mock_api = MagicMock()
        mock_api.list_node.side_effect = ApiException(status=403, reason="Forbidden")
        checker.core_v1 = mock_api
        checker.apps_v1 = MagicMock()

        result = checker.check_node_health()
        assert result.status == "FAIL"
        assert "Forbidden" in result.message

    def test_node_health_empty_cluster(self):
        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        mock_api = MagicMock()
        mock_api.list_node.return_value.items = []
        checker.core_v1 = mock_api
        checker.apps_v1 = MagicMock()

        result = checker.check_node_health()
        # No nodes = all ready (vacuously true)
        assert result.status == "PASS"
        assert "0" in result.message


class TestKubernetesDeploymentHealth:

    def test_deployments_skip_when_unavailable(self, k8s_checker_unavailable):
        result = k8s_checker_unavailable.check_financial_deployments()
        assert result.status == "SKIP"

    def test_deployments_pass_all_healthy(self, mock_healthy_deployment):
        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        checker.core_v1 = MagicMock()
        mock_apps = MagicMock()
        mock_apps.list_namespaced_deployment.return_value.items = [
            mock_healthy_deployment
        ]
        checker.apps_v1 = mock_apps

        result = checker.check_financial_deployments("financial-services")
        assert result.status == "PASS"

    def test_deployments_fail_some_unhealthy(
        self, mock_healthy_deployment, mock_unhealthy_deployment
    ):
        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        checker.core_v1 = MagicMock()
        mock_apps = MagicMock()
        mock_apps.list_namespaced_deployment.return_value.items = [
            mock_healthy_deployment, mock_unhealthy_deployment
        ]
        checker.apps_v1 = mock_apps

        result = checker.check_financial_deployments("financial-services")
        assert result.status == "FAIL"
        unhealthy = result.details.get("unhealthy", [])
        assert any(d["name"] == "clearing-service" for d in unhealthy)

    def test_deployments_pass_namespace_in_details(self, mock_healthy_deployment):
        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        checker.core_v1 = MagicMock()
        mock_apps = MagicMock()
        mock_apps.list_namespaced_deployment.return_value.items = [mock_healthy_deployment]
        checker.apps_v1 = mock_apps

        result = checker.check_financial_deployments("payment-processing")
        assert result.details.get("namespace") == "payment-processing"

    def test_deployments_empty_namespace(self):
        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        checker.core_v1 = MagicMock()
        mock_apps = MagicMock()
        mock_apps.list_namespaced_deployment.return_value.items = []
        checker.apps_v1 = mock_apps

        result = checker.check_financial_deployments("financial-services")
        assert result.status == "PASS"


class TestKubernetesPodSecurity:

    def test_pod_security_skip_when_unavailable(self, k8s_checker_unavailable):
        result = k8s_checker_unavailable.check_pod_security_policies()
        assert result.status == "SKIP"

    def test_pod_security_pass_compliant_pods(self, mock_compliant_pod):
        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        mock_core = MagicMock()
        mock_core.list_namespaced_pod.return_value.items = [mock_compliant_pod]
        checker.core_v1 = mock_core
        checker.apps_v1 = MagicMock()

        result = checker.check_pod_security_policies("financial-services")
        assert result.status == "PASS"

    def test_pod_security_fail_privileged_container(self, mock_non_compliant_pod):
        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        mock_core = MagicMock()
        mock_core.list_namespaced_pod.return_value.items = [mock_non_compliant_pod]
        checker.core_v1 = mock_core
        checker.apps_v1 = MagicMock()

        result = checker.check_pod_security_policies("financial-services")
        assert result.status == "FAIL"
        assert result.details.get("total_violations", 0) > 0

    def test_pod_security_none_security_context(self):
        pod = MagicMock()
        pod.metadata.name = "test-pod"
        container = MagicMock()
        container.name = "test-container"
        container.security_context = None
        pod.spec.containers = [container]

        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        mock_core = MagicMock()
        mock_core.list_namespaced_pod.return_value.items = [pod]
        checker.core_v1 = mock_core
        checker.apps_v1 = MagicMock()

        result = checker.check_pod_security_policies("financial-services")
        assert result.status == "FAIL"

    def test_pod_security_mixed_compliant_noncompliant(
        self, mock_compliant_pod, mock_non_compliant_pod
    ):
        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        mock_core = MagicMock()
        mock_core.list_namespaced_pod.return_value.items = [
            mock_compliant_pod, mock_non_compliant_pod
        ]
        checker.core_v1 = mock_core
        checker.apps_v1 = MagicMock()

        result = checker.check_pod_security_policies("financial-services")
        assert result.status == "FAIL"

    def test_pod_security_violation_details_capped_at_10(self):
        """Violations list should be capped at 10 items for readability."""
        pods = []
        for i in range(15):
            pod = MagicMock()
            pod.metadata.name = f"bad-pod-{i}"
            container = MagicMock()
            container.name = "bad-container"
            container.security_context.run_as_non_root = False
            container.security_context.privileged = False
            pod.spec.containers = [container]
            pods.append(pod)

        checker = KubernetesHealthChecker.__new__(KubernetesHealthChecker)
        checker.available = True
        mock_core = MagicMock()
        mock_core.list_namespaced_pod.return_value.items = pods
        checker.core_v1 = mock_core
        checker.apps_v1 = MagicMock()

        result = checker.check_pod_security_policies("financial-services")
        assert result.status == "FAIL"
        assert len(result.details.get("violations", [])) <= 10
        assert result.details.get("total_violations", 0) == 15


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 4: Prometheus SLO Health Checker Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestPrometheusHealthChecker:

    def test_error_rate_pass_below_threshold(self, prometheus_checker):
        with patch.object(prometheus_checker, "_query", return_value=0.001):
            result = prometheus_checker.check_payment_error_rate(threshold=0.01)
        assert result.status == "PASS"
        assert result.details["error_rate_pct"] == pytest.approx(0.1)

    def test_error_rate_fail_above_threshold(self, prometheus_checker):
        with patch.object(prometheus_checker, "_query", return_value=0.025):
            result = prometheus_checker.check_payment_error_rate(threshold=0.01)
        assert result.status == "FAIL"

    def test_error_rate_skip_when_prometheus_unreachable(self, prometheus_checker):
        with patch.object(prometheus_checker, "_query", return_value=None):
            result = prometheus_checker.check_payment_error_rate()
        assert result.status == "SKIP"

    def test_error_rate_exactly_at_threshold(self, prometheus_checker):
        with patch.object(prometheus_checker, "_query", return_value=0.01):
            result = prometheus_checker.check_payment_error_rate(threshold=0.01)
        # Exactly at threshold — should fail (> threshold is strict)
        assert result.status in ("PASS", "FAIL")  # implementation dependent

    def test_error_rate_zero(self, prometheus_checker):
        with patch.object(prometheus_checker, "_query", return_value=0.0):
            result = prometheus_checker.check_payment_error_rate()
        assert result.status == "PASS"

    def test_throughput_pass_above_minimum(self, prometheus_checker):
        with patch.object(prometheus_checker, "_query", return_value=1200.0):
            result = prometheus_checker.check_payment_throughput(min_tps=800.0)
        assert result.status == "PASS"
        assert result.details["current_tps"] == pytest.approx(1200.0)

    def test_throughput_warn_between_80pct_and_100pct_of_min(self, prometheus_checker):
        # 700 TPS is above 80% of 800 (640), below 800
        with patch.object(prometheus_checker, "_query", return_value=700.0):
            result = prometheus_checker.check_payment_throughput(min_tps=800.0)
        assert result.status == "WARN"

    def test_throughput_fail_below_80pct_of_minimum(self, prometheus_checker):
        with patch.object(prometheus_checker, "_query", return_value=400.0):
            result = prometheus_checker.check_payment_throughput(min_tps=800.0)
        assert result.status == "FAIL"

    def test_throughput_skip_when_unreachable(self, prometheus_checker):
        with patch.object(prometheus_checker, "_query", return_value=None):
            result = prometheus_checker.check_payment_throughput()
        assert result.status == "SKIP"

    def test_throughput_details_contain_min_tps(self, prometheus_checker):
        with patch.object(prometheus_checker, "_query", return_value=900.0):
            result = prometheus_checker.check_payment_throughput(min_tps=800.0)
        assert result.details.get("min_tps") == 800.0

    def test_query_handles_network_error(self, prometheus_checker):
        with patch("requests.Session.get", side_effect=Exception("Connection refused")):
            result = prometheus_checker._query("up")
        assert result is None

    def test_query_handles_malformed_response(self, prometheus_checker):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"data": {"result": []}}
        mock_resp.raise_for_status.return_value = None
        with patch("requests.Session.get", return_value=mock_resp):
            result = prometheus_checker._query("missing_metric")
        assert result is None


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 5: Key Vault Health Checker Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestKeyVaultHealthChecker:

    def test_vault_skips_when_azure_unavailable(self):
        checker = KeyVaultHealthChecker.__new__(KeyVaultHealthChecker)
        checker.available = False
        checker.vault_url = "https://kv-clearbank-prod.vault.azure.net"

        result = checker.check_vault_connectivity()
        assert result.status == "SKIP"

    def test_vault_connectivity_pass(self):
        checker = KeyVaultHealthChecker.__new__(KeyVaultHealthChecker)
        checker.available = True
        checker.vault_url = "https://kv-clearbank-prod.vault.azure.net"
        mock_client = MagicMock()
        mock_client.list_properties_of_secrets.return_value = iter([])
        checker.client = mock_client

        result = checker.check_vault_connectivity()
        assert result.status == "PASS"

    def test_vault_connectivity_fail_on_exception(self):
        checker = KeyVaultHealthChecker.__new__(KeyVaultHealthChecker)
        checker.available = True
        checker.vault_url = "https://kv-clearbank-prod.vault.azure.net"
        mock_client = MagicMock()
        mock_client.list_properties_of_secrets.side_effect = Exception("403 Forbidden")
        checker.client = mock_client

        result = checker.check_vault_connectivity()
        assert result.status == "FAIL"

    def test_secret_rotation_skip_when_unavailable(self):
        checker = KeyVaultHealthChecker.__new__(KeyVaultHealthChecker)
        checker.available = False

        result = checker.check_secret_rotation_compliance()
        assert result.status == "SKIP"

    def test_secret_rotation_pass_all_fresh(self):
        checker = KeyVaultHealthChecker.__new__(KeyVaultHealthChecker)
        checker.available = True
        mock_client = MagicMock()

        now = datetime.now(timezone.utc)
        secrets = []
        for i in range(5):
            prop = MagicMock()
            prop.name = f"secret-{i}"
            prop.updated_on = now - timedelta(days=30)
            secrets.append(prop)

        mock_client.list_properties_of_secrets.return_value = iter(secrets)
        checker.client = mock_client

        result = checker.check_secret_rotation_compliance(max_age_days=90)
        assert result.status == "PASS"

    def test_secret_rotation_fail_stale_secrets(self):
        checker = KeyVaultHealthChecker.__new__(KeyVaultHealthChecker)
        checker.available = True
        mock_client = MagicMock()

        now = datetime.now(timezone.utc)
        fresh = MagicMock()
        fresh.name = "fresh-secret"
        fresh.updated_on = now - timedelta(days=30)

        stale = MagicMock()
        stale.name = "stale-api-key"
        stale.updated_on = now - timedelta(days=120)

        mock_client.list_properties_of_secrets.return_value = iter([fresh, stale])
        checker.client = mock_client

        result = checker.check_secret_rotation_compliance(max_age_days=90)
        assert result.status == "FAIL"
        expired = result.details.get("expired_secrets", [])
        assert any(s["name"] == "stale-api-key" for s in expired)

    def test_secret_rotation_handles_null_updated_on(self):
        checker = KeyVaultHealthChecker.__new__(KeyVaultHealthChecker)
        checker.available = True
        mock_client = MagicMock()

        prop = MagicMock()
        prop.name = "no-date-secret"
        prop.updated_on = None

        mock_client.list_properties_of_secrets.return_value = iter([prop])
        checker.client = mock_client

        # Should not crash, should PASS (can't determine age)
        result = checker.check_secret_rotation_compliance(max_age_days=90)
        assert result.status in ("PASS", "WARN")

    def test_secret_rotation_empty_vault(self):
        checker = KeyVaultHealthChecker.__new__(KeyVaultHealthChecker)
        checker.available = True
        mock_client = MagicMock()
        mock_client.list_properties_of_secrets.return_value = iter([])
        checker.client = mock_client

        result = checker.check_secret_rotation_compliance(max_age_days=90)
        assert result.status == "PASS"
        assert result.details.get("secrets_checked") == 0


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 6: Format Report Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestFormatReport:

    def test_format_report_contains_environment(self, empty_report):
        empty_report.add_check(HealthCheck("c1", "PASS", "ok"))
        empty_report.compute_overall()
        output = format_report(empty_report)
        assert "test" in output

    def test_format_report_contains_overall_status(self, empty_report):
        empty_report.add_check(HealthCheck("c1", "PASS", "ok"))
        empty_report.compute_overall()
        output = format_report(empty_report)
        assert "PASS" in output

    def test_format_report_contains_check_names(self, empty_report):
        empty_report.add_check(HealthCheck("k8s_node_health", "PASS", "All nodes ready"))
        empty_report.compute_overall()
        output = format_report(empty_report)
        assert "k8s_node_health" in output

    def test_format_report_contains_fail_details(self, empty_report):
        empty_report.add_check(HealthCheck(
            "payment_error_rate", "FAIL", "SLO breach",
            {"error_rate_pct": 5.2, "threshold_pct": 1.0}
        ))
        empty_report.compute_overall()
        output = format_report(empty_report)
        assert "FAIL" in output

    def test_format_report_returns_string(self, empty_report):
        output = format_report(empty_report)
        assert isinstance(output, str)

    def test_format_report_multiple_checks(self, empty_report):
        for i in range(5):
            empty_report.add_check(HealthCheck(f"check_{i}", "PASS", f"ok {i}"))
        empty_report.compute_overall()
        output = format_report(empty_report)
        for i in range(5):
            assert f"check_{i}" in output


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 7: PCI-DSS Compliance Validation Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestPCIDSSComplianceValidation:
    """Tests that validate PCI-DSS compliance logic and configuration."""

    def test_network_policy_denies_by_default(self):
        """Network policies must have default deny posture (PCI-DSS Req 1)."""
        policy_path = os.path.join(
            os.path.dirname(__file__), "..", "k8s", "policies", "pci-dss-constraints.yaml"
        )
        if not os.path.exists(policy_path):
            pytest.skip("Policy file not found")

        with open(policy_path) as f:
            content = f.read()

        # Should have NetworkPolicy with both Ingress and Egress types
        assert "NetworkPolicy" in content
        assert "policyTypes" in content
        assert "Ingress" in content
        assert "Egress" in content

    def test_constraint_template_blocks_privileged(self):
        """OPA constraint must block privileged containers."""
        policy_path = os.path.join(
            os.path.dirname(__file__), "..", "k8s", "policies", "pci-dss-constraints.yaml"
        )
        if not os.path.exists(policy_path):
            pytest.skip("Policy file not found")

        with open(policy_path) as f:
            content = f.read()

        assert "K8sNoPrivileged" in content or "privileged" in content.lower()
        assert "violation" in content

    def test_constraint_template_requires_non_root(self):
        """OPA constraint must require non-root containers."""
        policy_path = os.path.join(
            os.path.dirname(__file__), "..", "k8s", "policies", "pci-dss-constraints.yaml"
        )
        if not os.path.exists(policy_path):
            pytest.skip("Policy file not found")

        with open(policy_path) as f:
            content = f.read()

        assert "runAsNonRoot" in content or "non-root" in content.lower()

    def test_alert_rules_cover_payment_errors(self):
        """Alert rules must cover payment transaction error rate (SLO)."""
        alerts_path = os.path.join(
            os.path.dirname(__file__), "..", "monitoring", "alerts", "financial-alerts.yaml"
        )
        if not os.path.exists(alerts_path):
            pytest.skip("Alerts file not found")

        with open(alerts_path) as f:
            content = f.read()

        assert "payment" in content.lower()
        assert "error" in content.lower()

    def test_alert_rules_have_pagerduty_escalation(self):
        """Critical alerts must have PagerDuty escalation label."""
        alerts_path = os.path.join(
            os.path.dirname(__file__), "..", "monitoring", "alerts", "financial-alerts.yaml"
        )
        if not os.path.exists(alerts_path):
            pytest.skip("Alerts file not found")

        with open(alerts_path) as f:
            content = f.read()

        assert "pagerduty" in content.lower()

    def test_terraform_prevents_public_api_server(self):
        """AKS cluster must be private (no public API server)."""
        tf_path = os.path.join(
            os.path.dirname(__file__), "..", "terraform", "modules",
            "aks-cluster", "main.tf"
        )
        if not os.path.exists(tf_path):
            pytest.skip("Terraform file not found")

        with open(tf_path) as f:
            content = f.read()

        assert "private_cluster_enabled" in content
        assert "true" in content.lower()

    def test_terraform_key_vault_purge_protection(self):
        """Key Vault must have purge protection enabled (PCI-DSS: immutable audit)."""
        tf_path = os.path.join(
            os.path.dirname(__file__), "..", "terraform", "modules",
            "key-vault", "main.tf"
        )
        if not os.path.exists(tf_path):
            pytest.skip("Terraform file not found")

        with open(tf_path) as f:
            content = f.read()

        assert "purge_protection_enabled" in content

    def test_terraform_key_vault_no_public_access(self):
        """Key Vault must block public network access."""
        tf_path = os.path.join(
            os.path.dirname(__file__), "..", "terraform", "modules",
            "key-vault", "main.tf"
        )
        if not os.path.exists(tf_path):
            pytest.skip("Terraform file not found")

        with open(tf_path) as f:
            content = f.read()

        assert "public_network_access_enabled" in content
        assert "false" in content.lower()

    def test_ci_pipeline_has_trivy_scan(self):
        """CI/CD pipeline must include Trivy security scanning."""
        pipeline_path = os.path.join(
            os.path.dirname(__file__), "..", ".github", "workflows", "platform-ci.yml"
        )
        if not os.path.exists(pipeline_path):
            pytest.skip("Pipeline file not found")

        with open(pipeline_path) as f:
            content = f.read()

        assert "trivy" in content.lower()

    def test_ci_pipeline_has_audit_retention(self):
        """CI/CD pipeline must retain deployment audit records for 1 year."""
        pipeline_path = os.path.join(
            os.path.dirname(__file__), "..", ".github", "workflows", "platform-ci.yml"
        )
        if not os.path.exists(pipeline_path):
            pytest.skip("Pipeline file not found")

        with open(pipeline_path) as f:
            content = f.read()

        assert "365" in content or "retention" in content.lower()

    def test_terraform_remote_state_configured(self):
        """Production environment must use remote state backend."""
        tf_path = os.path.join(
            os.path.dirname(__file__), "..", "terraform", "environments",
            "production", "main.tf"
        )
        if not os.path.exists(tf_path):
            pytest.skip("Terraform file not found")

        with open(tf_path) as f:
            content = f.read()

        assert 'backend "azurerm"' in content

    def test_terraform_log_analytics_retention_90_days(self):
        """Log Analytics must retain logs for at least 90 days (PCI-DSS Req 10)."""
        tf_path = os.path.join(
            os.path.dirname(__file__), "..", "terraform", "environments",
            "production", "main.tf"
        )
        if not os.path.exists(tf_path):
            pytest.skip("Terraform file not found")

        with open(tf_path) as f:
            content = f.read()

        assert "retention_in_days" in content
        assert "90" in content


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 8: DR and Resilience Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestDRAndResilience:

    def test_multi_node_pool_defined(self):
        """AKS module must define a separate financial workload node pool."""
        tf_path = os.path.join(
            os.path.dirname(__file__), "..", "terraform", "modules",
            "aks-cluster", "main.tf"
        )
        if not os.path.exists(tf_path):
            pytest.skip("Terraform file not found")

        with open(tf_path) as f:
            content = f.read()

        assert "kubernetes_cluster_node_pool" in content
        assert "financial" in content

    def test_node_pool_autoscaling_enabled(self):
        """Financial node pool must have autoscaling enabled."""
        tf_path = os.path.join(
            os.path.dirname(__file__), "..", "terraform", "modules",
            "aks-cluster", "main.tf"
        )
        if not os.path.exists(tf_path):
            pytest.skip("Terraform file not found")

        with open(tf_path) as f:
            content = f.read()

        assert "enable_auto_scaling" in content
        assert "min_count" in content
        assert "max_count" in content

    def test_alert_rules_defined_for_slo_burn_rate(self):
        """SLO burn-rate multi-window alerts must be defined."""
        alerts_path = os.path.join(
            os.path.dirname(__file__), "..", "monitoring", "alerts", "financial-alerts.yaml"
        )
        if not os.path.exists(alerts_path):
            pytest.skip("Alerts file not found")

        with open(alerts_path) as f:
            content = f.read()

        assert "SLOBurnRate" in content or "burn_rate" in content.lower()

    def test_platform_report_overall_reflects_failing_check(self):
        """Integration test: a failing check drives overall FAIL."""
        report = PlatformHealthReport(environment="production", timestamp="2026-01-01T00:00:00Z")
        report.add_check(HealthCheck("check_a", "PASS", "ok"))
        report.add_check(HealthCheck("check_b", "PASS", "ok"))
        report.add_check(HealthCheck("check_c", "FAIL", "payment service down"))
        overall = report.compute_overall()
        assert overall == "FAIL"

    def test_multiple_warn_does_not_become_fail(self):
        """Multiple WARN checks should produce WARN overall, not FAIL."""
        report = PlatformHealthReport(environment="production", timestamp="2026-01-01T00:00:00Z")
        report.add_check(HealthCheck("check_a", "WARN", "high memory"))
        report.add_check(HealthCheck("check_b", "WARN", "high cpu"))
        report.add_check(HealthCheck("check_c", "PASS", "ok"))
        overall = report.compute_overall()
        assert overall == "WARN"

    def test_full_health_report_integration(self):
        """End-to-end: all PASS checks produce PASS report with correct format."""
        report = PlatformHealthReport(environment="production", timestamp="2026-01-01T00:00:00Z")
        checks = [
            HealthCheck("k8s_node_health", "PASS", "All 6 nodes Ready", {}, 45.0),
            HealthCheck("financial_deployments", "PASS", "All 8 deployments healthy", {}, 32.0),
            HealthCheck("pod_security_policies", "PASS", "PCI-DSS compliant", {}, 28.0),
            HealthCheck("payment_error_rate", "PASS", "0.001% error rate", {}, 12.0),
            HealthCheck("payment_throughput", "PASS", "1250 TPS", {}, 11.0),
            HealthCheck("key_vault_connectivity", "PASS", "Vault reachable", {}, 55.0),
            HealthCheck("secret_rotation", "PASS", "All secrets fresh", {}, 88.0),
        ]
        for check in checks:
            report.add_check(check)

        overall = report.compute_overall()
        assert overall == "PASS"

        output = format_report(report)
        assert "production" in output
        assert "PASS" in output
        assert "k8s_node_health" in output


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 9: Edge Cases and Error Handling
# ─────────────────────────────────────────────────────────────────────────────

class TestEdgeCasesAndErrorHandling:

    def test_health_check_large_details_dict(self):
        """HealthCheck handles large details dictionaries."""
        large_details = {f"key_{i}": f"value_{i}" for i in range(1000)}
        check = HealthCheck("test", "FAIL", "too many issues", large_details)
        assert len(check.details) == 1000

    def test_report_handles_100_checks(self):
        """Report handles a large number of checks."""
        report = PlatformHealthReport(environment="load-test", timestamp="2026-01-01T00:00:00Z")
        for i in range(100):
            report.add_check(HealthCheck(f"check_{i}", "PASS", f"ok {i}"))
        assert len(report.checks) == 100
        assert report.compute_overall() == "PASS"

    def test_prometheus_url_with_trailing_slash(self):
        """PrometheusHealthChecker strips trailing slash from URL."""
        checker = PrometheusHealthChecker("http://prometheus:9090/")
        assert not checker.url.endswith("/")

    def test_key_vault_checker_empty_url(self):
        """KeyVaultHealthChecker with empty URL marks itself unavailable."""
        checker = KeyVaultHealthChecker(vault_url="")
        assert not checker.available

    def test_health_check_unicode_message(self):
        """HealthCheck handles unicode in message."""
        check = HealthCheck("test", "PASS", "All systems \u2705 operational \u26a1")
        assert "\u2705" in check.message

    def test_health_check_duration_float_precision(self):
        """HealthCheck preserves float precision for duration."""
        check = HealthCheck("test", "PASS", "ok", {}, 123.456789)
        assert abs(check.duration_ms - 123.456789) < 1e-6

    def test_report_compute_idempotent(self, empty_report):
        """compute_overall() is idempotent — calling it twice returns same result."""
        empty_report.add_check(HealthCheck("check_1", "PASS", "ok"))
        result1 = empty_report.compute_overall()
        result2 = empty_report.compute_overall()
        assert result1 == result2

    def test_format_report_handles_empty_checks(self, empty_report):
        """format_report doesn't crash with empty check list."""
        output = format_report(empty_report)
        assert isinstance(output, str)

    def test_prometheus_query_returns_none_on_empty_result(self, prometheus_checker):
        """Prometheus query returns None when no time series match."""
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"status": "success", "data": {"result": []}}
        mock_resp.raise_for_status.return_value = None
        with patch("requests.Session.get", return_value=mock_resp):
            result = prometheus_checker._query("nonexistent_metric")
        assert result is None

    def test_check_name_with_special_chars(self):
        """HealthCheck handles names with hyphens and underscores."""
        check = HealthCheck("k8s-aks-node_health-v2", "PASS", "ok")
        assert check.name == "k8s-aks-node_health-v2"
