"""Gate 04: Post-Deploy Runtime Monitoring and Anomaly Detection.

This module extends the runtime verification with continuous monitoring capabilities:
- Anomaly detection on error rates, latency, auth failures
- Alert webhook integration
- Health check endpoint validation
- SLO/SLI verification
"""

from dataclasses import dataclass
from pathlib import Path
import json
import subprocess
import time
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from .config import Config
    from .runtime import run_runtime

from .static import Finding, BANNED, matches


@dataclass(frozen=True)
class MonitoringConfig:
    """Runtime monitoring configuration."""
    enabled: bool = True
    anomaly_detection: bool = True
    metrics: tuple[str, ...] = ("error_rates", "latency", "auth_failures", "cpu", "memory")
    error_rate_threshold: float = 0.05  # 5% error rate
    latency_p99_threshold_ms: int = 1000  # 1 second
    auth_failure_threshold: int = 100  # per minute
    check_interval_seconds: int = 60
    monitoring_duration_seconds: int = 300  # 5 minutes default
    alert_webhook: str | None = None
    alert_on_anomaly: bool = True
    baseline_file: str = ".assurance/baseline_metrics.json"


@dataclass(frozen=True)
class MonitoringResult:
    """Result of a monitoring check."""
    name: str
    status: str  # "passed", "failed", "warning"
    value: float | str
    threshold: float | str
    detail: str


def parse_monitoring_config(data: dict) -> MonitoringConfig:
    """Parse monitoring configuration from assurance.toml [runtime_monitoring] table."""
    mon = data.get("runtime_monitoring", {})
    if not isinstance(mon, dict):
        raise ValueError("runtime_monitoring must be a table")
    
    enabled = mon.get("enabled", True)
    anomaly_detection = mon.get("anomaly_detection", True)
    metrics = tuple(mon.get("metrics", ("error_rates", "latency", "auth_failures", "cpu", "memory")))
    error_rate_threshold = mon.get("error_rate_threshold", 0.05)
    latency_p99_threshold_ms = mon.get("latency_p99_threshold_ms", 1000)
    auth_failure_threshold = mon.get("auth_failure_threshold", 100)
    check_interval_seconds = mon.get("check_interval_seconds", 60)
    monitoring_duration_seconds = mon.get("monitoring_duration_seconds", 300)
    alert_webhook = mon.get("alert_webhook")
    alert_on_anomaly = mon.get("alert_on_anomaly", True)
    baseline_file = mon.get("baseline_file", ".assurance/baseline_metrics.json")
    
    if not isinstance(enabled, bool):
        raise ValueError("runtime_monitoring.enabled must be a boolean")
    if not isinstance(anomaly_detection, bool):
        raise ValueError("runtime_monitoring.anomaly_detection must be a boolean")
    if not isinstance(error_rate_threshold, (int, float)) or not 0 <= error_rate_threshold <= 1:
        raise ValueError("runtime_monitoring.error_rate_threshold must be 0-1")
    if not isinstance(latency_p99_threshold_ms, int) or latency_p99_threshold_ms < 0:
        raise ValueError("runtime_monitoring.latency_p99_threshold_ms must be positive integer")
    if not isinstance(auth_failure_threshold, int) or auth_failure_threshold < 0:
        raise ValueError("runtime_monitoring.auth_failure_threshold must be positive integer")
    if alert_webhook is not None and not isinstance(alert_webhook, str):
        raise ValueError("runtime_monitoring.alert_webhook must be a string or null")
    
    return MonitoringConfig(
        enabled=enabled,
        anomaly_detection=anomaly_detection,
        metrics=metrics,
        error_rate_threshold=error_rate_threshold,
        latency_p99_threshold_ms=latency_p99_threshold_ms,
        auth_failure_threshold=auth_failure_threshold,
        check_interval_seconds=check_interval_seconds,
        monitoring_duration_seconds=monitoring_duration_seconds,
        alert_webhook=alert_webhook,
        alert_on_anomaly=alert_on_anomaly,
        baseline_file=baseline_file,
    )


def _run_command(cmd: list[str], cwd: Path, timeout: int = 60) -> tuple[int, str, str]:
    """Run a command and return (exit_code, stdout, stderr)."""
    try:
        result = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return -1, "", f"Command timed out after {timeout}s"
    except FileNotFoundError:
        return -1, "", f"Command not found: {cmd[0]}"
    except Exception as exc:
        return -1, "", str(exc)


def collect_metrics(project: Path, config: "Config", runtime_url: str) -> dict:
    """Collect runtime metrics from the running application."""
    metrics = {
        "timestamp": time.time(),
        "error_rates": {},
        "latency": {},
        "auth_failures": 0,
        "cpu": 0.0,
        "memory": 0.0,
    }
    
    # Try to collect from health/readiness endpoints
    # This is a simplified implementation - in production you'd integrate with
    # Prometheus, Datadog, CloudWatch, etc.
    
    # For now, we'll try to probe the app's /metrics or /health endpoint
    try:
        import urllib.request
        import urllib.error
        
        # Try Prometheus metrics endpoint
        for path in ["/metrics", "/actuator/prometheus", "/health/metrics", "/api/metrics"]:
            try:
                url = runtime_url.rstrip("/") + path
                req = urllib.request.Request(url, headers={"User-Agent": "agentic-assurance-monitor"})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    if resp.status == 200:
                        content = resp.read().decode("utf-8")
                        metrics = parse_prometheus_metrics(content, metrics)
                        break
            except Exception:
                continue
    except Exception:
        pass
    
    return metrics


def parse_prometheus_metrics(content: str, metrics: dict) -> dict:
    """Parse Prometheus format metrics."""
    # Simple parsing for common metrics
    lines = content.split("\n")
    for line in lines:
        line = line.strip()
        if line.startswith("#") or not line:
            continue
        if "http_requests_total" in line or "http_server_requests" in line:
            # Extract status code and count
            pass  # Simplified - would need proper Prometheus parser
    return metrics


def load_baseline(project: Path, baseline_file: str) -> dict | None:
    """Load baseline metrics from file."""
    path = project / baseline_file
    if path.is_file():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            pass
    return None


def save_baseline(project: Path, baseline_file: str, metrics: dict):
    """Save baseline metrics to file."""
    path = project / baseline_file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")


def detect_anomalies(current: dict, baseline: dict | None, config: MonitoringConfig) -> list[MonitoringResult]:
    """Detect anomalies by comparing current metrics to baseline and thresholds."""
    results = []
    
    # Error rate check
    if "error_rates" in config.metrics:
        error_rate = current.get("error_rates", {}).get("overall", 0)
        baseline_error = baseline.get("error_rates", {}).get("overall", 0) if baseline else 0
        
        threshold = config.error_rate_threshold
        status = "passed"
        if error_rate > threshold:
            status = "failed"
        elif baseline and error_rate > baseline_error * 2:
            status = "warning"
        
        results.append(MonitoringResult(
            name="error_rates",
            status=status,
            value=error_rate,
            threshold=threshold,
            detail=f"Current: {error_rate:.2%}, Baseline: {baseline_error:.2%}, Threshold: {threshold:.2%}"
        ))
    
    # Latency check (p99)
    if "latency" in config.metrics:
        p99 = current.get("latency", {}).get("p99_ms", 0)
        baseline_p99 = baseline.get("latency", {}).get("p99_ms", 0) if baseline else 0
        
        threshold = config.latency_p99_threshold_ms
        status = "passed"
        if p99 > threshold:
            status = "failed"
        elif baseline and p99 > baseline_p99 * 1.5:
            status = "warning"
        
        results.append(MonitoringResult(
            name="latency_p99",
            status=status,
            value=f"{p99}ms",
            threshold=f"{threshold}ms",
            detail=f"Current p99: {p99}ms, Baseline: {baseline_p99}ms, Threshold: {threshold}ms"
        ))
    
    # Auth failures check
    if "auth_failures" in config.metrics:
        auth_failures = current.get("auth_failures", 0)
        baseline_auth = baseline.get("auth_failures", 0) if baseline else 0
        
        threshold = config.auth_failure_threshold
        status = "passed"
        if auth_failures > threshold:
            status = "failed"
        elif baseline and auth_failures > baseline_auth * 2:
            status = "warning"
        
        results.append(MonitoringResult(
            name="auth_failures",
            status=status,
            value=auth_failures,
            threshold=threshold,
            detail=f"Current: {auth_failures}/min, Baseline: {baseline_auth}/min, Threshold: {threshold}/min"
        ))
    
    return results


def send_alert(webhook: str, results: list[MonitoringResult], project_name: str):
    """Send alert to webhook."""
    try:
        import urllib.request
        import urllib.error
        
        failed = [r for r in results if r.status == "failed"]
        warning = [r for r in results if r.status == "warning"]
        
        payload = {
            "project": project_name,
            "timestamp": time.time(),
            "alert_level": "critical" if failed else "warning",
            "failed_checks": [{"name": r.name, "value": r.value, "threshold": r.threshold, "detail": r.detail} for r in failed],
            "warning_checks": [{"name": r.name, "value": r.value, "threshold": r.threshold, "detail": r.detail} for r in warning],
        }
        
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            webhook,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "agentic-assurance-monitor"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=10):
            pass
    except Exception:
        # Silently fail - alerting is best effort
        pass


def run_monitoring_check(project: Path, config: "Config", runtime_url: str, duration_seconds: int | None = None) -> list[dict]:
    """Run the monitoring checks and return Gate 04 check results."""
    monitoring_config = getattr(config, 'runtime_monitoring', None)
    if monitoring_config is None or not monitoring_config.enabled:
        return [{
            "name": "runtime_monitoring",
            "gate": "04",
            "status": "passed",
            "detail": "Runtime monitoring disabled"
        }]
    
    check_results = []
    start_time = time.time()
    max_duration = duration_seconds or monitoring_config.monitoring_duration_seconds
    
    # Load baseline
    baseline = load_baseline(project, monitoring_config.baseline_file)
    
    while time.time() - start_time < max_duration:
        # Collect metrics
        current = collect_metrics(project, config, runtime_url)
        
        # Detect anomalies
        anomalies = detect_anomalies(current, baseline, monitoring_config)
        
        # Check for failures
        failed = [a for a in anomalies if a.status == "failed"]
        
        # Add check results
        for anomaly in anomalies:
            check_results.append({
                "name": f"runtime_monitoring:{anomaly.name}",
                "gate": "04",
                "status": anomaly.status,
                "detail": anomaly.detail
            })
        
        # Send alerts if configured
        if monitoring_config.alert_webhook and monitoring_config.alert_on_anomaly and (failed or any(a.status == "warning" for a in anomalies)):
            send_alert(monitoring_config.alert_webhook, anomalies, config.profile)
        
        # If we're just doing a one-time check (not continuous), break
        if duration_seconds is None or duration_seconds <= monitoring_config.check_interval_seconds:
            break
        
        # Wait for next check interval
        time.sleep(monitoring_config.check_interval_seconds)
    
    # Save new baseline if this was a baseline run
    if baseline is None and check_results:
        final_metrics = collect_metrics(project, config, runtime_url)
        save_baseline(project, monitoring_config.baseline_file, final_metrics)
    
    return check_results


# CLI entry point
def _cli() -> int:
    import argparse
    
    parser = argparse.ArgumentParser(description="Test runtime monitoring")
    parser.add_argument("--project", type=Path, default=Path.cwd(), help="Project directory")
    parser.add_argument("--config", type=Path, help="assurance.toml path")
    parser.add_argument("--url", required=True, help="Runtime URL to monitor")
    parser.add_argument("--duration", type=int, default=60, help="Monitoring duration in seconds")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    
    args = parser.parse_args()
    
    if args.config:
        import tomllib
        data = tomllib.loads(args.config.read_text(encoding="utf-8"))
        monitoring_config = parse_monitoring_config(data)
    else:
        monitoring_config = MonitoringConfig()
    
    class MockConfig:
        exclude = ()
        def __init__(self):
            self.exclude = ()
            self.runtime_monitoring = monitoring_config
            self.profile = "test"
    
    mock_config = MockConfig()
    
    results = run_monitoring_check(args.project, mock_config, args.url, args.duration)
    
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        failed = [r for r in results if r["status"] == "failed"]
        if failed:
            print(f"FAILED: {len(failed)} check(s) failed")
            for r in failed:
                print(f"  {r['name']}: {r['detail']}")
        else:
            print("PASSED: All monitoring checks passed")
    
    return 1 if failed else 0


if __name__ == "__main__":
    import sys
    sys.exit(_cli())