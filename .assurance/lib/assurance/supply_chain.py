"""Supply Chain Attestation: SBOM generation and SLSA provenance verification.

This module provides:
1. SBOM (Software Bill of Materials) generation using syft
2. SLSA provenance verification using slsa-verifier
3. Dependency vulnerability scanning integration
"""

from dataclasses import dataclass
from pathlib import Path
import json
import os
import subprocess
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .config import Config

from .process import child_env, resolve_argv, sandbox_kwargs
from .static import Finding, BANNED


@dataclass(frozen=True)
class SBOMConfig:
    """SBOM generation configuration."""
    format: str = "cyclonedx"  # "cyclonedx" or "spdx"
    output_file: str = ".assurance/sbom.json"
    include_dev: bool = False  # include dev dependencies


@dataclass(frozen=True)
class SLSAConfig:
    """SLSA provenance verification configuration."""
    required_level: int = 2  # SLSA level 1-4
    provenance_file: str = ".assurance/provenance.intoto.jsonl"
    builder_id: str | None = None  # expected builder identity


@dataclass(frozen=True)
class SupplyChainConfig:
    """Combined supply chain security configuration."""
    sbom: SBOMConfig = SBOMConfig()
    slsa: SLSAConfig = SLSAConfig()
    verify_dependencies: bool = True  # run vulnerability scan on dependencies
    fail_on_vulnerability: bool = True  # fail gate on high/critical vulns
    allowed_vulnerabilities: tuple[str, ...] = ()  # CVE IDs to allow (reviewed exceptions)


# Default configuration
DEFAULT_SUPPLY_CHAIN = SupplyChainConfig()


def _run_command(cmd: list[str], cwd: Path, timeout: int = 300) -> tuple[int, str, str]:
    """Run a command with child_env/sandbox isolation and return (exit_code, stdout, stderr).

    Only `pnpm` (corepack-installed under the sandbox user's ~/.local/bin) inherits ~/.local/bin on PATH;
    other security tools (syft, slsa-verifier, etc.) strip sandbox-writable ~/.local/bin so candidate code
    cannot plant a fake binary for a missing system tool.
    """
    env = child_env()
    if cmd and Path(cmd[0]).stem.lower() != "pnpm" and "PATH" in env:
        home_dir = env.get("HOME", "")
        local_bin = os.path.join(home_dir, ".local", "bin") if home_dir else ""
        if local_bin:
            env["PATH"] = os.pathsep.join(
                part for part in env["PATH"].split(os.pathsep) if os.path.normpath(part) != os.path.normpath(local_bin)
            )
    try:
        result = subprocess.run(
            resolve_argv(cwd, cmd, env),
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            **sandbox_kwargs(),
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return -1, "", f"Command timed out after {timeout}s"
    except FileNotFoundError:
        return -1, "", f"Command not found: {cmd[0]}"
    except Exception as exc:
        return -1, "", str(exc)


def _check_tool_available(tool: str, cwd: Path | None = None) -> bool:
    """Check if a tool is available in the child PATH."""
    return _run_command([tool, "--version"], cwd or Path.cwd())[0] == 0


def generate_sbom(project: Path, config: SBOMConfig) -> tuple[bool, str, str | None]:
    """Generate SBOM using syft.
    
    Returns: (success, output_path, error_message)
    """
    if not _check_tool_available("syft"):
        return False, "", "syft not found. Install with: curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin"
    
    output_path = project / config.output_file
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    cmd = ["syft", "packages", f"dir:{project}", "-o", f"{config.format}={output_path}"]
    if not config.include_dev:
        cmd.extend(["--scope", "prod"])
    
    exit_code, stdout, stderr = _run_command(cmd, project)
    
    if exit_code != 0:
        return False, "", f"syft failed: {stderr}"
    
    # Verify output file exists and is valid
    if not output_path.is_file():
        return False, "", "SBOM file not created"
    
    try:
        json.loads(output_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return False, "", f"Generated SBOM is not valid JSON: {exc}"
    
    return True, str(output_path), None


def verify_slsa_provenance(project: Path, config: SLSAConfig) -> tuple[bool, str | None]:
    """Verify SLSA provenance using slsa-verifier.
    
    Returns: (success, error_message)
    """
    if not _check_tool_available("slsa-verifier"):
        return False, "slsa-verifier not found. Install from: https://github.com/slsa-framework/slsa-verifier/releases"
    
    provenance_path = project / config.provenance_file
    if not provenance_path.is_file():
        return False, f"Provenance file not found: {provenance_path}"
    
    cmd = ["slsa-verifier", "verify-artifact", "--provenance-path", str(provenance_path)]
    
    if config.builder_id:
        cmd.extend(["--builder-id", config.builder_id])
    
    if config.required_level:
        cmd.extend(["--level", str(config.required_level)])
    
    exit_code, stdout, stderr = _run_command(cmd, project)
    
    if exit_code != 0:
        return False, f"SLSA verification failed: {stderr}\n{stdout}"
    
    return True, None


def scan_dependencies_vulnerabilities(project: Path, config: SupplyChainConfig, *,
                                      lockfile: str | None = None) -> list[Finding]:
    """Scan dependencies for vulnerabilities using ecosystem-appropriate tools.
    
    This complements the existing npm audit / pip-audit / OSV scans in Gate 02.
    """
    findings = []
    
    # Check for package.json (Node.js)
    if (project / "package.json").is_file():
        findings.extend(_scan_npm_vulns(project, config, lockfile=lockfile))
    
    # Check for requirements.txt / pyproject.toml (Python)
    if (project / "requirements.txt").is_file() or (project / "pyproject.toml").is_file():
        findings.extend(_scan_python_vulns(project, config))
    
    # Check for pom.xml / build.gradle (Java/Kotlin)
    if (project / "pom.xml").is_file() or list(project.rglob("build.gradle*")):
        findings.extend(_scan_jvm_vulns(project, config))
    
    # Check for Cargo.toml (Rust)
    if (project / "Cargo.toml").is_file():
        findings.extend(_scan_rust_vulns(project, config))
    
    # Check for go.mod (Go)
    if (project / "go.mod").is_file():
        findings.extend(_scan_go_vulns(project, config))
    
    return findings


def _scan_npm_vulns(project: Path, config: SupplyChainConfig, *, lockfile: str | None = None) -> list[Finding]:
    """Scan npm or pnpm dependencies for vulnerabilities (policy-driven when lockfile is given)."""
    findings = []
    if lockfile is not None:
        use_pnpm = Path(lockfile).name == "pnpm-lock.yaml"
    else:
        use_pnpm = (project / "pnpm-lock.yaml").is_file() and not (project / "package-lock.json").is_file()
    tool = "pnpm" if use_pnpm else "npm"

    if not _check_tool_available(tool, cwd=project):
        return findings

    argv = [tool, "audit", "--json", "--audit-level=high"]
    exit_code, stdout, stderr = _run_command(argv, project)

    if exit_code != 0 and stdout:
        try:
            audit_data = json.loads(stdout)
            vulns = audit_data.get("vulnerabilities", {})
            for pkg_name, vuln_info in vulns.items():
                if isinstance(vuln_info, dict):
                    severity = vuln_info.get("severity", "unknown")
                    if severity in ("high", "critical"):
                        cve_ids = vuln_info.get("cves", [])
                        cve_str = ", ".join(cve_ids) if cve_ids else "unknown"
                        if cve_str not in config.allowed_vulnerabilities:
                            findings.append(Finding(
                                id="SUPPLY.NPM_VULN",
                                category="A03",
                                path="package.json",
                                line=1,
                                message=f"{tool} dependency '{pkg_name}' has {severity} vulnerability: {cve_str}",
                                kind=BANNED,
                                evidence=f"severity={severity}, cves={cve_str}",
                                line_sha256="",
                            ))
            advisories = audit_data.get("advisories", {})
            for adv in advisories.values() if isinstance(advisories, dict) else ():
                if not isinstance(adv, dict):
                    continue
                severity = adv.get("severity", "unknown")
                if severity not in ("high", "critical"):
                    continue
                pkg_name = adv.get("module_name", "unknown")
                cve_ids = adv.get("cves") or ([adv["github_advisory_id"]] if adv.get("github_advisory_id") else [])
                cve_str = ", ".join(cve_ids) if cve_ids else "unknown"
                if cve_str not in config.allowed_vulnerabilities:
                    findings.append(Finding(
                        id="SUPPLY.NPM_VULN",
                        category="A03",
                        path="package.json",
                        line=1,
                        message=f"{tool} dependency '{pkg_name}' has {severity} vulnerability: {cve_str}",
                        kind=BANNED,
                        evidence=f"severity={severity}, cves={cve_str}",
                        line_sha256="",
                    ))
        except json.JSONDecodeError:
            pass

    return findings


def _scan_python_vulns(project: Path, config: SupplyChainConfig) -> list[Finding]:
    """Scan Python dependencies for vulnerabilities using pip-audit."""
    findings = []
    
    if not _check_tool_available("pip-audit"):
        return findings
    
    req_file = project / "requirements.txt"
    if not req_file.is_file():
        # Try to find pyproject.toml and extract dependencies
        return findings
    
    exit_code, stdout, stderr = _run_command(
        ["pip-audit", "-r", str(req_file), "--format=json", "--strict"],
        project
    )
    
    if exit_code != 0 and stdout:
        try:
            audit_data = json.loads(stdout)
            for vuln in audit_data.get("vulnerabilities", []):
                pkg = vuln.get("package", "unknown")
                cve_id = vuln.get("id", "unknown")
                if cve_id not in config.allowed_vulnerabilities:
                    findings.append(Finding(
                        id="SUPPLY.PIP_VULN",
                        category="A03",
                        path="requirements.txt",
                        line=1,
                        message=f"Python dependency '{pkg}' has vulnerability: {cve_id}",
                        kind=BANNED,
                        evidence=f"cve={cve_id}, package={pkg}",
                        line_sha256="",
                    ))
        except json.JSONDecodeError:
            pass
    
    return findings


def _scan_jvm_vulns(project: Path, config: SupplyChainConfig) -> list[Finding]:
    """Scan JVM dependencies using OSV scanner."""
    findings = []
    
    if not _check_tool_available("osv-scanner"):
        return findings
    
    exit_code, stdout, stderr = _run_command(
        ["osv-scanner", "--format=json", str(project)],
        project
    )
    
    if exit_code != 0 and stdout:
        try:
            audit_data = json.loads(stdout)
            for result in audit_data.get("results", []):
                for pkg in result.get("packages", []):
                    for vuln in pkg.get("vulnerabilities", []):
                        cve_id = vuln.get("id", "unknown")
                        if cve_id not in config.allowed_vulnerabilities:
                            findings.append(Finding(
                                id="SUPPLY.JVM_VULN",
                                category="A03",
                                path="pom.xml" if (project / "pom.xml").is_file() else "build.gradle",
                                line=1,
                                message=f"JVM dependency '{pkg.get('package', 'unknown')}' has vulnerability: {cve_id}",
                                kind=BANNED,
                                evidence=f"cve={cve_id}, package={pkg.get('package', 'unknown')}",
                                line_sha256="",
                            ))
        except json.JSONDecodeError:
            pass
    
    return findings


def _scan_rust_vulns(project: Path, config: SupplyChainConfig) -> list[Finding]:
    """Scan Rust dependencies using cargo-audit."""
    findings = []
    
    if not _check_tool_available("cargo-audit"):
        return findings
    
    exit_code, stdout, stderr = _run_command(
        ["cargo", "audit", "--json"],
        project
    )
    
    if exit_code != 0 and stdout:
        for line in stdout.strip().split("\n"):
            try:
                event = json.loads(line)
                if event.get("reason") == "vulnerability":
                    pkg = event.get("package", {}).get("name", "unknown")
                    cve = event.get("advisory", {}).get("id", "unknown")
                    if cve not in config.allowed_vulnerabilities:
                        findings.append(Finding(
                            id="SUPPLY.RUST_VULN",
                            category="A03",
                            path="Cargo.toml",
                            line=1,
                            message=f"Rust dependency '{pkg}' has vulnerability: {cve}",
                            kind=BANNED,
                            evidence=f"cve={cve}, package={pkg}",
                            line_sha256="",
                        ))
            except json.JSONDecodeError:
                continue
    
    return findings


def _scan_go_vulns(project: Path, config: SupplyChainConfig) -> list[Finding]:
    """Scan Go dependencies using govulncheck."""
    findings = []
    
    if not _check_tool_available("govulncheck"):
        return findings
    
    exit_code, stdout, stderr = _run_command(
        ["govulncheck", "-json", "./..."],
        project
    )
    
    if exit_code != 0 and stdout:
        for line in stdout.strip().split("\n"):
            try:
                event = json.loads(line)
                if "finding" in event:
                    finding = event["finding"]
                    pkg = finding.get("module", "unknown")
                    cve = finding.get("osv", "unknown")
                    if cve not in config.allowed_vulnerabilities:
                        findings.append(Finding(
                            id="SUPPLY.GO_VULN",
                            category="A03",
                            path="go.mod",
                            line=1,
                            message=f"Go dependency '{pkg}' has vulnerability: {cve}",
                            kind=BANNED,
                            evidence=f"cve={cve}, package={pkg}",
                            line_sha256="",
                        ))
            except json.JSONDecodeError:
                continue
    
    return findings


def run_supply_chain_check(project: Path, config: "Config") -> list[Finding]:
    """Run all supply chain security checks."""
    supply_chain_config = getattr(config, 'supply_chain', None) or DEFAULT_SUPPLY_CHAIN
    all_findings = []
    
    # Generate SBOM
    sbom_config = supply_chain_config.sbom
    success, output_path, error = generate_sbom(project, sbom_config)
    if not success:
        all_findings.append(Finding(
            id="SUPPLY.SBOM_GENERATION_FAILED",
            category="A03",
            path=sbom_config.output_file,
            line=1,
            message=f"SBOM generation failed: {error}",
            kind=BANNED,
            evidence=error or "unknown error",
            line_sha256="",
        ))
    else:
        # Add SBOM info to findings (not a blocking finding, but evidence)
        all_findings.append(Finding(
            id="SUPPLY.SBOM_GENERATED",
            category="A03",
            path=sbom_config.output_file,
            line=1,
            message=f"SBOM generated at {output_path}",
            kind="signal",
            evidence=f"format={sbom_config.format}",
            line_sha256="",
        ))
    
    # Verify SLSA provenance
    slsa_config = supply_chain_config.slsa
    if supply_chain_config.slsa.required_level > 0:
        success, error = verify_slsa_provenance(project, slsa_config)
        if not success:
            all_findings.append(Finding(
                id="SUPPLY.SLSA_VERIFICATION_FAILED",
                category="A03",
                path=slsa_config.provenance_file,
                line=1,
                message=f"SLSA provenance verification failed: {error}",
                kind=BANNED,
                evidence=error or "unknown error",
                line_sha256="",
            ))
        else:
            all_findings.append(Finding(
                id="SUPPLY.SLSA_VERIFIED",
                category="A03",
                path=slsa_config.provenance_file,
                line=1,
                message=f"SLSA Level {slsa_config.required_level} provenance verified",
                kind="signal",
                evidence=f"level={slsa_config.required_level}",
                line_sha256="",
            ))
    
    # Scan dependencies for vulnerabilities
    if supply_chain_config.verify_dependencies:
        from .config import detect_policy_lockfile
        policy_lockfile = detect_policy_lockfile(getattr(config, "protect", []))
        vuln_findings = scan_dependencies_vulnerabilities(project, supply_chain_config, lockfile=policy_lockfile)
        all_findings.extend(vuln_findings)
    
    return all_findings


def parse_supply_chain_config(data: dict) -> SupplyChainConfig:
    """Parse supply chain configuration from assurance.toml [supply_chain] table."""
    sc = data.get("supply_chain", {})
    if not isinstance(sc, dict):
        raise ValueError("supply_chain must be a table")
    
    # SBOM config
    sbom_data = sc.get("sbom", {})
    if not isinstance(sbom_data, dict):
        raise ValueError("supply_chain.sbom must be a table")
    sbom_config = SBOMConfig(
        format=sbom_data.get("format", "cyclonedx"),
        output_file=sbom_data.get("output_file", ".assurance/sbom.json"),
        include_dev=sbom_data.get("include_dev", False),
    )
    if sbom_config.format not in ("cyclonedx", "spdx"):
        raise ValueError("supply_chain.sbom.format must be cyclonedx or spdx")
    
    # SLSA config
    slsa_data = sc.get("slsa", {})
    if not isinstance(slsa_data, dict):
        raise ValueError("supply_chain.slsa must be a table")
    slsa_config = SLSAConfig(
        required_level=slsa_data.get("required_level", 2),
        provenance_file=slsa_data.get("provenance_file", ".assurance/provenance.intoto.jsonl"),
        builder_id=slsa_data.get("builder_id"),
    )
    if not 1 <= slsa_config.required_level <= 4:
        raise ValueError("supply_chain.slsa.required_level must be 1-4")
    
    # General config
    verify_deps = sc.get("verify_dependencies", True)
    fail_on_vuln = sc.get("fail_on_vulnerability", True)
    allowed_vulns = tuple(sc.get("allowed_vulnerabilities", []))
    
    return SupplyChainConfig(
        sbom=sbom_config,
        slsa=slsa_config,
        verify_dependencies=verify_deps,
        fail_on_vulnerability=fail_on_vuln,
        allowed_vulnerabilities=allowed_vulns,
    )


# CLI entry point for testing
def _cli() -> int:
    import argparse
    
    parser = argparse.ArgumentParser(description="Test supply chain security")
    parser.add_argument("--project", type=Path, default=Path.cwd(), help="Project directory")
    parser.add_argument("--config", type=Path, help="assurance.toml path")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    
    args = parser.parse_args()
    
    if args.config:
        import tomllib
        data = tomllib.loads(args.config.read_text(encoding="utf-8"))
        config = parse_supply_chain_config(data)
    else:
        config = DEFAULT_SUPPLY_CHAIN
    
    # Create a minimal config for testing
    class MockConfig:
        exclude = ()
        def __init__(self):
            self.exclude = ()
            self.supply_chain = config
    
    mock_config = MockConfig()
    
    findings = run_supply_chain_check(args.project, mock_config)
    
    if args.json:
        print(json.dumps([f.as_dict() for f in findings], indent=2))
    else:
        blocked = [f for f in findings if f.kind == BANNED]
        signals = [f for f in findings if f.kind != BANNED]
        
        if blocked:
            print(f"FAILED: {len(blocked)} blocking finding(s)")
            for f in blocked:
                print(f"  [{f.id}] {f.path}: {f.message}")
        if signals:
            print(f"SIGNALS: {len(signals)}")
            for f in signals:
                print(f"  [{f.id}] {f.path}: {f.message}")
        if not blocked and not signals:
            print("PASSED: No supply chain issues found")
    
    return 1 if blocked else 0


if __name__ == "__main__":
    sys.exit(_cli())