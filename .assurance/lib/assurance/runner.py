"""High-assurance loop: Gate 00 integrity, 01 rules, 02 tests, 03 runtime, then seam patrol.

Every gate is a verdict the agent can loop against. The model judge is the
advisory seam patrol from the talk: it never replaces a deterministic gate.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import date
from hashlib import sha256
from pathlib import Path
import json
import os
import subprocess
import time

from . import __version__
from . import architecture, baseline, guardrails, js_ast, mcp_security, provenance as provenance_gate
from . import runtime_monitoring, skills, suites, validate, ui_quality
from . import supply_chain
from .catalog import BANNED
from .config import (JS_SECURITY_TOOLS, PROVIDER_KEYS, Config, enabled_judge_providers, is_custom_evidence,
                     judge_chain)
from .evidence_contract import run_evidence_command
from .init import MARKER
from .guidance import report_guidance
from .jvm_ast import missing_parser_dependencies
from .integrity import check_against_base, check_manifest, coverage_config_issues, default_manifest, seal_info
from .judge import JudgeError, blocks, review_block
from .process import child_env, resolve_argv, sandbox_kwargs
from .android import check_lint_report, run_android
from .quality import quality_issues, run_quality
from .runtime import run_runtime
from .secrets import redact
from .static import ScanError, matches, scan, scan_extra, scan_secrets, source_files, tree_findings


JUDGE_CALL_LIMIT = 1100
NON_RENDERING_MANIFESTS = {"requirements.txt", "pyproject.toml", "pom.xml", "package.json"}


def _command(project: Path, name: str, argv: list[str], gate: str = "", timeout: int = 600):
    if not argv:
        return {"name": name, "gate": gate, "status": "missing", "detail": "No command configured"}
    env = child_env()
    try:
        # Explicit UTF-8: the Windows locale codec would crash on tool output and turn a verdict into a traceback.
        completed = subprocess.run(resolve_argv(project, argv, env), cwd=project, env=env, encoding="utf-8",
                                   errors="replace", capture_output=True, timeout=timeout, check=False, **sandbox_kwargs())
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"name": name, "gate": gate, "status": "failed", "detail": type(exc).__name__}
    output = redact((completed.stdout + completed.stderr)[-2000:]) if completed.returncode else ""
    return {"name": name, "gate": gate, "status": "passed" if completed.returncode == 0 else "failed",
            "exit_code": completed.returncode, "detail": output}


def shadow_selected(project: Path, percent: int, pr_id: str) -> bool:
    if not pr_id or not 0 <= percent <= 100:
        return False
    salt = os.environ.get("ASSURANCE_SHADOW_SALT", "")
    if 0 < percent < 100 and not salt:
        raise ValueError("Missing protected ASSURANCE_SHADOW_SALT for PR sampling")
    digest = sha256((salt + ":" + pr_id).encode()).digest()
    return int.from_bytes(digest[:8], "big") % 100 < percent


def _is_exempt(finding, exemptions) -> bool:
    return any(item["rule"] == finding.id and item["path"] == finding.path and item["line_sha256"] == finding.line_sha256
               for item in exemptions)


def _gate_integrity(project: Path, config: Config, policy_root, manifest):
    if policy_root is not None and policy_root.resolve() != project.resolve():
        violations, reference = check_against_base(project, policy_root, config.protect, config.allow_pin_bumps), "protected base checkout"
    else:
        sealed = manifest or default_manifest(project)
        violations, reference = check_manifest(project, config.protect, sealed), "local sealed manifest" + seal_info(sealed)
    issues = coverage_config_issues(project, config, policy_root)
    if not violations and not issues:
        return {"name": "integrity", "gate": "00", "status": "passed", "detail": reference}
    detail = "; ".join(f"{v['path']}: {v['change']}" for v in violations)
    if not violations:
        return {"name": "integrity", "gate": "00", "status": "failed", "detail": "; ".join(issues)}
    return {"name": "integrity", "gate": "00", "status": "failed",
            "detail": f"Harness changed vs {reference}. Restore these files; harness changes need a human-reviewed PR. {detail}"
                      + ("; " + "; ".join(issues) if issues else "")}


def _today() -> date:
    return date.today()


def scan_all(project: Path, config: Config, *, fresh_checkout=False):
    """Every Gate 01 static finding. Raises ScanError for code the scan cannot read."""
    found = scan(project, exclude=config.exclude, trusted_boundary=config.trusted_boundary, profile=config.profile,
                 js_ast=config.js_ast, js_aliases=(config.architecture or {}).get("aliases", {}))
    found += scan_extra(project, config.controls, exclude=config.exclude)
    found += tree_findings(project, exclude=config.exclude, profile=config.profile, fresh_checkout=fresh_checkout)
    found += scan_secrets(project, exclude=config.secrets_exclude, profile=config.profile, fresh_checkout=fresh_checkout)
    return found


def banned_findings(found, config: Config):
    """The findings that block unless baselined: banned and not exempted."""
    return [f for f in found if f.kind == BANNED and not _is_exempt(f, config.exemptions)]


def _baseline_state(config: Config, candidates):
    """(lapsed, known_ids, stale): baseline coverage after expiry and strictness."""
    lapsed = bool(config.baseline_path) and baseline.expired(config.baseline_expires, _today())
    covering = {} if lapsed else config.baseline
    _, known, stale = baseline.partition(candidates, covering) if config.baseline_path else (candidates, [], [])
    stale = [] if lapsed else stale
    return lapsed, {id(f) for f in known}, stale


def _sort_findings(report, found, config: Config, known_ids: set):
    for finding in found:
        if _is_exempt(finding, config.exemptions):
            report["exempted"].append(finding.as_dict())
        elif finding.kind == BANNED and id(finding) in known_ids:
            report["baselined"].append(finding.as_dict())
        elif finding.kind == BANNED:
            report["findings"].append(finding.as_dict())
        else:
            report["signals"].append(finding.as_dict())


def _report_baseline(report, config: Config, lapsed: bool, stale: list):
    if lapsed:
        report["checks"].append({"name": "baseline-expired", "gate": "01", "status": "failed",
                                 "detail": f"baseline expired on {config.baseline_expires}: its legacy findings block again. "
                                           "Fix them, or a human extends baseline.expires in a reviewed harness PR"})
    report["baseline_stale"] = [{"rule": rule, "path": path, "line_sha256": digest, "missing": missing}
                                for rule, path, digest, missing in stale]
    if config.baseline_path and config.baseline_strict:
        # The ratchet: a fixed finding must leave the baseline, so it can never be reintroduced unnoticed.
        detail = (f"{len(stale)} baseline entr(ies) no longer match a finding; remove them with `baseline --prune`: "
                  + "; ".join(f"{rule} {path}" for rule, path, _, _ in stale[:5])) if stale else ""
        report["checks"].append({"name": "baseline-stale", "gate": "01", "status": "failed" if stale else "passed", "detail": detail})


def _normalize_scope(project: Path, scope) -> tuple[str, ...]:
    if not scope:
        return ()
    root = project.resolve()
    cleaned = []
    for raw in scope:
        if not isinstance(raw, str) or not raw.strip() or "\0" in raw:
            raise ValueError("scope entry must be a non-empty relative path")
        candidate = (root / raw).resolve()
        if not candidate.is_relative_to(root) or candidate == root:
            raise ValueError(f"scope path is outside the project: {raw}")
        cleaned.append(candidate.relative_to(root).as_posix())
    return tuple(dict.fromkeys(cleaned))


def _in_scope(rel_path: str, scope: tuple[str, ...]) -> bool:
    return not scope or any(rel_path == item or rel_path.startswith(item.rstrip("/") + "/") or matches(rel_path, item)
                            for item in scope)


# Files likely to contain LLM prompts, context, or generated content
GUARDRAILS_SUFFIXES = {".md", ".txt", ".prompt", ".context", ".json", ".yaml", ".yml", ".toml"}
GUARDRAILS_NAMES = {"prompt", "context", "system", "instructions", "agent", "assistant", "copilot"}


def _is_guardrails_target(path: Path) -> bool:
    """Check if a file is a likely target for guardrails (prompts, context, agent configs)."""
    suffix = path.suffix.lower()
    if suffix in GUARDRAILS_SUFFIXES:
        return True
    name_lower = path.name.lower()
    return any(keyword in name_lower for keyword in GUARDRAILS_NAMES)


def _run_guardrails_check(project: Path, config: Config, report, *, scope: tuple[str, ...] = ()):
    """Run LLM guardrails on likely prompt/context files."""
    from .static import read_source, ScanError
    
    guardrails_config = config.guardrails
    if guardrails_config is None:
        return
    
    findings = []
    errors = []
    
    # Find files to check
    for path in project.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(project).as_posix()
        if any(matches(rel, pattern) for pattern in config.exclude):
            continue
        if scope and not _in_scope(rel, scope):
            continue
        if not _is_guardrails_target(path):
            continue
        if path.stat().st_size > 256_000:  # Same limit as static scan
            continue
        
        try:
            source = read_source(path, project)
        except ScanError:
            continue
        
        result = guardrails.run_guardrails(source, guardrails_config)
        if not result.passed:
            for finding in result.findings:
                findings.append({
                    "id": f"GUARDRAILS.{finding['type'].upper()}",
                    "category": "A05" if "injection" in finding["type"] else "A10",
                    "path": rel,
                    "line": 1,
                    "message": finding["message"],
                    "kind": "banned",
                    "evidence": finding.get("detail", "")[:180],
                    "line_sha256": "",
                    "origin": "guardrails",
                })
    
    if findings:
        report["checks"].append({
            "name": "guardrails",
            "gate": "01",
            "status": "failed",
            "detail": f"{len(findings)} guardrails finding(s): injection or context bloat detected in prompt/context files"
        })
        for finding in findings:
            report["findings"].append(finding)
    else:
        report["checks"].append({
            "name": "guardrails",
            "gate": "01",
            "status": "passed",
            "detail": ""
        })


def _run_mcp_security_check(project: Path, config: Config, report, *, scope: tuple[str, ...] = ()):
    """Run MCP security validation on all MCP configs in the project."""
    from . import mcp_security
    
    mcp_security_config = config.mcp_security
    if mcp_security_config is None:
        return
    
    findings = mcp_security.run_mcp_security_check(project, config)
    
    # Filter by scope if provided
    if scope:
        findings = [f for f in findings if _in_scope(f.path, scope)]
    
    if findings:
        report["checks"].append({
            "name": "mcp_security",
            "gate": "01",
            "status": "failed",
            "detail": f"{len(findings)} MCP security finding(s): unallowed servers, auto-approve, or unsafe configuration"
        })
        for finding in findings:
            report["findings"].append(finding)
    else:
        report["checks"].append({
            "name": "mcp_security",
            "gate": "01",
            "status": "passed",
            "detail": ""
        })


def _run_supply_chain_check(project: Path, config: Config, report):
    """Run supply chain attestation checks (SBOM + SLSA + vulnerability scanning)."""
    findings = supply_chain.run_supply_chain_check(project, config)
    
    blocked = [f for f in findings if f.kind == "banned"]
    signals = [f for f in findings if f.kind != "banned"]
    
    if blocked:
        report["checks"].append({
            "name": "supply_chain",
            "gate": "02",
            "status": "failed",
            "detail": f"{len(blocked)} supply chain finding(s): SBOM/SLSA failures or high/critical vulnerabilities"
        })
        for finding in blocked:
            report["findings"].append(finding)
    else:
        report["checks"].append({
            "name": "supply_chain",
            "gate": "02",
            "status": "passed",
            "detail": ""
        })
    
    # Add signals as informational
    for signal in signals:
        report["signals"].append(signal.as_dict())


def _run_runtime_monitoring_check(project: Path, config: Config, report):
    """Run post-deploy runtime monitoring checks."""
    from . import runtime_monitoring
    
    # Only run if we have a runtime URL
    runtime_url = config.runtime.get("url", "")
    if not runtime_url:
        report["checks"].append({
            "name": "runtime_monitoring",
            "gate": "04",
            "status": "passed",
            "detail": "No runtime URL configured; skipping monitoring"
        })
        return
    
    # Run monitoring check (one-time, not continuous)
    checks = runtime_monitoring.run_monitoring_check(project, config, runtime_url, duration_seconds=60)
    
    for check in checks:
        report["checks"].append(check)


def _gate_rules(project: Path, config: Config, report, *, fresh_checkout=False, scope: tuple[str, ...] = ()):
    """fresh_checkout: protected CI preflight, before any install, where build output cannot exist yet."""
    try:
        found = scan_all(project, config, fresh_checkout=fresh_checkout)
    except ScanError as exc:
        report["checks"].append({"name": "rules", "gate": "01", "status": "failed", "detail": str(exc)})
        return
    if scope:
        found = [f for f in found if _in_scope(f.path, scope)]
    lapsed, known_ids, stale = _baseline_state(config, banned_findings(found, config))
    _sort_findings(report, found, config, known_ids)
    banned = len(report["findings"])
    report["checks"].append({"name": "rules", "gate": "01", "status": "failed" if banned else "passed",
                             "detail": f"{banned} banned finding(s): banned APIs outside the trusted boundary, secrets or unreviewable files" if banned else ""})
    _report_baseline(report, config, lapsed, stale)

    # Guardrails check (LLM input/output security)
    if config.guardrails is not None and config.guardrails.enabled:
        _run_guardrails_check(project, config, report, scope=scope)

    # MCP security check
    if config.mcp_security is not None:
        _run_mcp_security_check(project, config, report, scope=scope)


def _run_parallel(tasks: list, serialized: bool) -> dict:
    if serialized or len(tasks) <= 1:
        return {key: fn() for key, fn in tasks}
    with ThreadPoolExecutor(max_workers=min(4, len(tasks))) as pool:
        futures = [(key, pool.submit(fn)) for key, fn in tasks]
        return {key: future.result() for key, future in futures}


def _category_task(project: Path, config: Config, category: str):
    argv = config.evidence[category]
    contract = config.evidence_contracts.get(category)
    if contract:
        return lambda: run_evidence_command(project, category, argv, contract, config.command_timeout)
    if config.require_evidence_contracts and is_custom_evidence(config, category):
        return lambda: {"name": category, "gate": "02", "status": "failed",
                        "detail": "Custom evidence command needs a reviewed evidence_contracts entry"}
    return lambda: _command(project, category, argv, "02", config.command_timeout)


def _deterministic(project: Path, config: Config, report, *, base=None):
    serialized = config.profile in {"android", "spring-boot", "jvm"}
    _gate_rules(project, config, report)
    gate_tasks = [(name, lambda n=name, a=argv: _command(project, n, a, "01", config.command_timeout))
                  for name, argv in config.gates.items()]
    gate_results = _run_parallel(gate_tasks, serialized)
    report["checks"].extend(gate_results[name] for name in config.gates)
    report["checks"].extend(run_quality(project, config))
    report["checks"].extend(architecture.run(project, config))
    # Gate 04: UI Quality
    if config.ui_quality is not None:
        report["checks"].extend(ui_quality.run_ui_quality_gate(project, config, config.ui_quality))
    if config.runtime["kind"] == "android":
        # An exit code alone can be emptied by the build script; the lint report is the evidence.
        error = check_lint_report(project)
        report["checks"].append({"name": "lint-report", "gate": "01", "status": "failed" if error else "passed", "detail": error})
    stage2_tasks = [(f"cat:{category}", _category_task(project, config, category))
                    for category in config.taxonomy.categories if category not in config.waived]
    stage2_tasks += [(f"ctl:{cid}", lambda c=cid, cmd=spec["command"]: _command(project, c, cmd, "02", config.command_timeout))
                     for cid, spec in config.controls.items()]
    stage2_results = _run_parallel(stage2_tasks, serialized)
    for category in config.taxonomy.categories:
        if category in config.waived:
            report["waived"].append({"category": category, "reason": config.waived[category]})
            report["coverage"][category] = {"focused_test": "waived"}
            continue
        result = stage2_results[f"cat:{category}"]
        report["checks"].append(result)
        report["coverage"][category] = {"focused_test": result["status"]}
    report["checks"].extend(suites.run(project, config, base=base))
    if config.provenance is not None and config.provenance["enabled"]:
        provenance_checks, manifest = provenance_gate.evaluate(project, config, config.provenance)
        report["checks"].extend(provenance_checks)
        report["provenance"] = manifest
    for control_id in config.controls:
        result = stage2_results[f"ctl:{control_id}"]
        report["checks"].append(result)
        report["coverage"][control_id] = {"focused_test": result["status"]}
    
    # Supply chain attestation (Gate 02)
    if config.supply_chain is not None:
        _run_supply_chain_check(project, config, report)
    
    if config.runtime["kind"] == "android":
        runtime = run_android(project, config.runtime, config.command_timeout)
    elif config.runtime["kind"] == "none":
        runtime = []  # a profile without a web runtime (jvm): Gate 03 does not apply
    else:
        runtime = run_runtime(project, config.runtime)
    for check in runtime:
        report["checks"].append({**check, "gate": "03"})
    
    # Runtime monitoring (Gate 04 extension)
    if config.runtime_monitoring is not None and config.runtime_monitoring.enabled:
        _run_runtime_monitoring_check(project, config, report)


def _changed_files(project: Path, files, policy_root):
    if policy_root is None or policy_root.resolve() == project.resolve():
        return files
    changed = []
    for path in files:
        base = policy_root / path.relative_to(project)
        if not base.is_file() or base.read_bytes() != path.read_bytes():
            changed.append(path)
    return changed


def _judge_skip_reason(block, domain):
    if block.path in NON_RENDERING_MANIFESTS and domain == "A05_XSS":
        return "Dependency/build manifest has no HTML rendering surface; other domains remain reviewed"
    return ""


def _ask(block, provider: str, model: str, judge: dict, *, domain, domains):
    return review_block(block, provider, model, domain=domain, domains=domains,
                        base_url=judge.get("base_urls", {}).get(provider, ""),
                        data_collection=judge.get("openrouter_data_collection", "deny"), probes=judge.get("probes", False))


def _review_with_fallback(block, chain, failed: dict, judge: dict, review, *, domain, domains):
    """First judge in the chain that answers within the schema. A judge that fails once is skipped for the
    rest of this review, so an outage or an exhausted free quota costs one timeout, not one per call."""
    for provider, model in chain:
        label = f"{provider}:{model}" if model else provider
        if label in failed:
            continue
        try:
            if not model:
                raise JudgeError(f"Missing model ID for {provider}")
            found = _ask(block, provider, model, judge, domain=domain, domains=domains)
        except JudgeError as exc:
            failed[label] = str(exc)
            review["fallbacks"].append({"judge": label, "error": str(exc)})
            continue
        review["served"][label] = review["served"].get(label, 0) + 1
        if provider not in review["providers"]:
            review["providers"].append(provider)
        return found
    raise JudgeError("Every judge in the chain failed: " + "; ".join(f"{k}: {v}" for k, v in failed.items()))


def _blocking_candidates(judge: dict, candidates: list[dict]) -> list[dict]:
    """block_on = "all": every candidate. "confirmed": only those a replay confirmed, so a run that could not replay
    (the keyed judge job) blocks nothing; pair it with --validate-url in a local or keyless run."""
    if judge.get("block_on", "all") == "all":
        return candidates
    return [item for item in candidates if (item.get("validation") or {}).get("status") == validate.CONFIRMED]


def _validate_candidates(review: dict, url: str):
    """Replay each candidate's probe against an already running instance (never in the keyed judge job)."""
    try:
        review["candidates"] = validate.validate(review["candidates"], url)
    except ValueError as exc:
        review["errors"].append(str(exc))
        return
    review["validation"] = validate.summary(review["candidates"])


def _collect_assignments(chunks, domains, review):
    """(assignments, skipped): every domain x block pair, minus manifest renders."""
    assignments, skipped = [], set()
    for domain in domains:
        for block in chunks:
            reason = _judge_skip_reason(block, domain)
            if reason:
                skipped.add((block.path, domain, reason))
            else:
                assignments.append((domain, block))
                review["domains_reviewed"][domain] = review["domains_reviewed"].get(domain, 0) + 1
    review["skipped"] = [{"path": path, "domain": domain, "reason": reason} for path, domain, reason in sorted(skipped)]
    return assignments


def _select_shadow(project, judge, pr_id, calls, review):
    """Shadow providers for sampled PRs, or [] when unsampled or too large."""
    if not (pr_id and judge["shadow"] and shadow_selected(project, judge["shadow_percent"], pr_id)):
        return []
    if calls * (1 + len(judge["shadow"])) <= JUDGE_CALL_LIMIT:
        return judge["shadow"]
    review["errors"].append("Shadow providers skipped: change too large for a multi-provider review")
    return []


def _run_assignments(assignments, chain, failed, judge, review, domains):
    for domain, block in assignments:
        found = _review_with_fallback(block, chain, failed, judge, review, domain=domain, domains=domains)
        review["candidates"].extend(f.as_dict() for f in found)


def _run_shadow(assignments, shadow, judge, review, domains):
    for provider in shadow:
        if not judge["models"][provider]:
            raise JudgeError(f"Missing model ID for {provider}")
        for domain, block in assignments:
            found = _ask(block, provider, judge["models"][provider], judge, domain=domain, domains=domains)
            review["candidates"].extend(f.as_dict() for f in found)
        review["providers"].append(provider)


def _seam_review(project: Path, config: Config, report, *, pr_id, policy_root, validate_url=""):
    judge = config.judge
    review = {"mode": judge["mode"], "providers": [], "files": 0, "candidates": [], "errors": [],
              "domains_reviewed": {}, "skipped": [], "served": {}, "fallbacks": []}
    report["seam_review"] = review
    if judge["mode"] == "off":
        return
    try:
        files = _changed_files(project, list(source_files(project, config.exclude)), policy_root)
        review["files"] = len(files)
        chunks = list(blocks(files, project))
        domains = {**config.taxonomy.domains, **{name: (name, spec["judge_focus"]) for name, spec in config.controls.items()}}
        assignments = _collect_assignments(chunks, domains, review)
        if len(assignments) > JUDGE_CALL_LIMIT:
            raise JudgeError(f"Seam review would need {len(assignments)} calls (limit {JUDGE_CALL_LIMIT}); split the change")
        shadow = _select_shadow(project, judge, pr_id, len(assignments), review)
        chain, failed = judge_chain(judge), {}
        _run_assignments(assignments, chain, failed, judge, review, domains)
        _run_shadow(assignments, shadow, judge, review, domains)
    except (JudgeError, ScanError, ValueError) as exc:  # ValueError: e.g. shadow sampling without its salt
        review["errors"].append(str(exc))
    if validate_url and review["candidates"]:
        _validate_candidates(review, validate_url)
    if judge["mode"] == "blocking":
        report["findings"].extend(_blocking_candidates(judge, review["candidates"]))
        report["errors"].extend(review["errors"])


def _new_report(project: Path, config: Config, mode: str) -> dict:
    return {"policy_version": __version__, "profile": config.profile, "mode": mode, "project": str(project),
            "checks": [], "findings": [], "signals": [], "exempted": [], "baselined": [], "baseline_stale": [], "waived": [],
            "coverage": {}, "seam_review": None, "errors": [], "status": "failed"}


def _run_gates(project: Path, config: Config, report, *, mode: str, policy_root, manifest, scope: tuple[str, ...] = ()):
    """Gate 00, then Gate 01/02/03 unless preflight or scoped. A Gate 00 failure stops everything that executes project code;
    preflight and scoped runs still run the read-only rules scan."""
    integrity = _gate_integrity(project, config, policy_root, manifest)
    report["checks"].append(integrity)
    if integrity["status"] != "passed":
        # Nothing the PR controls may execute once the harness changed, but the banned-API scan only reads files
        # with the base policy: run it so the author sees every finding in one pass, not only the integrity failure.
        if mode == "preflight" or scope:
            _gate_rules(project, config, report, fresh_checkout=(mode == "preflight"), scope=scope)
        return
    if mode == "preflight" or scope:
        _gate_rules(project, config, report, fresh_checkout=(mode == "preflight"), scope=scope)
        return
    same = policy_root is not None and policy_root.resolve() != project.resolve()
    _deterministic(project, config, report, base=policy_root if same else None)


def _finalize(report, *, mode: str, start: float, scoped: bool = False) -> dict:
    failed = bool(report["findings"] or report["errors"] or any(check["status"] != "passed" for check in report["checks"]))
    report["status"] = "failed" if failed else ("passed" if mode == "full" and not scoped else "partial")
    report["duration_seconds"] = round(time.time() - start, 2)
    return report


def verify(project: Path, config: Config, *, mode="full", pr_id="", policy_root=None, manifest=None, run_judge=False,
           validate_url="", scope=()):
    """mode: full (local loop); preflight, deterministic-only or judge-only (protected CI steps).

    preflight runs only reads (Gate 00 and the banned-API scan), so CI can run it before
    installing dependencies, i.e. before any candidate-controlled code executes.
    """
    start = time.time()
    clean_scope = _normalize_scope(project, scope)
    if clean_scope and mode == "judge-only":
        raise ValueError("scope is not supported with judge-only mode")
    report = _new_report(project, config, mode)
    if clean_scope:
        report["scope"] = list(clean_scope)
    if mode != "judge-only":
        _run_gates(project, config, report, mode=mode, policy_root=policy_root, manifest=manifest, scope=clean_scope)
    if mode == "judge-only" and config.judge["mode"] == "blocking" and config.judge["block_on"] == "confirmed":
        report["errors"].append(
            'The judge-only job cannot block on confirmed probes. Set block_on = "all" for blocking CI '
            'or mode = "advisory" for replay. For local confirmed blocking, use verify --judge --validate-url.'
        )
    elif mode == "judge-only" or (mode == "full" and run_judge and not clean_scope):
        _seam_review(project, config, report, pr_id=pr_id, policy_root=policy_root, validate_url=validate_url)
    _finalize(report, mode=mode, start=start, scoped=bool(clean_scope))
    report["guidance"] = report_guidance(report, config)
    return report


def _js_tooling_issues(project: Path):
    package = project / "package.json"
    if not package.is_file():
        return ["Missing package.json: scaffold the app, then add the safe-by-default tooling"]
    try:
        data = json.loads(package.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, ValueError):
        return ["package.json is not valid JSON"]
    issues = [f"Missing {section} entry for {name} in package.json" for section, names in JS_SECURITY_TOOLS.items()
              for name in names if name not in (data.get(section) or {})]
    typescript = (data.get("devDependencies") or {}).get("typescript", "")
    if typescript and not typescript.lstrip("^~=v").startswith("5."):
        issues.append("typescript must be 5.x: tsec, typescript-eslint and safety-web do not support TypeScript 7")
    return issues


def _android_issues(project: Path, runtime: dict):
    issues = []
    if not (project / "gradlew").is_file():
        issues.append("Missing Gradle wrapper (gradlew): the gates run through the pinned wrapper")
    wrapper = project / "gradle" / "wrapper" / "gradle-wrapper.properties"
    if not wrapper.is_file() or "distributionSha256Sum=" not in wrapper.read_text(encoding="utf-8"):
        issues.append("Pin distributionSha256Sum in gradle-wrapper.properties so a swapped Gradle distribution is refused (M2)")
    if not (project / "gradle" / "verification-metadata.xml").is_file():
        issues.append("Missing gradle/verification-metadata.xml: enable Gradle dependency verification (M2)")
    if not (project / "app" / "src" / "main" / "res" / "xml" / "network_security_config.xml").is_file():
        issues.append("Missing app/src/main/res/xml/network_security_config.xml")
    if not runtime["instrumented"]:
        issues.append("Missing runtime.instrumented: the StrictMode emulator gate is required")
    scripts = [project / "app" / name for name in ("build.gradle.kts", "build.gradle")]
    if not any(script.is_file() and "AssuranceTestRunner" in script.read_text(encoding="utf-8") for script in scripts):
        issues.append("Set testInstrumentationRunner to <package>.security.AssuranceTestRunner in app/build.gradle(.kts)")
    return issues


def _doctor_harness(project: Path, config: Config) -> list[str]:
    issues = []
    if not (project / ".assurance" / "verify.py").is_file():
        issues.append("Missing vendored runner")
    for name in ("AGENTS.md", "CLAUDE.md", ".agents/rules/agentic-assurance.md"):
        file = project / name
        if not file.is_file() or MARKER not in file.read_text(encoding="utf-8"):
            issues.append(f"Missing assurance instructions in {name}")
    workflow = project / ".github" / "workflows" / "assurance-deterministic.yml"
    if not workflow.is_file() or "agentic-assurance:v2" not in workflow.read_text(encoding="utf-8"):
        issues.append("Missing generated deterministic CI workflow")
    issues += [f"Missing {name} gate command" for name, argv in config.gates.items() if not argv]
    issues += [f"Missing focused evidence command for {c}" for c in config.taxonomy.categories
               if not config.evidence[c] and c not in config.waived]
    if config.require_evidence_contracts:
        issues += [f"Custom evidence command for {c} needs an evidence_contracts entry"
                   for c in config.taxonomy.categories
                   if is_custom_evidence(config, c) and not config.evidence_contracts.get(c)]
    return issues


def _doctor_parsers(config: Config) -> list[str]:
    issues = []
    if config.profile == "spring-boot":
        missing = missing_parser_dependencies()
        issues += [missing] if missing else []
    if config.js_ast:
        missing = js_ast.missing_parser_dependencies()
        issues += [missing] if missing else []
    return issues


def _doctor_runtime(project: Path, config: Config, manifest) -> list[str]:
    runtime = config.runtime
    if runtime["kind"] == "android":
        issues = _android_issues(project, runtime)
    elif runtime["kind"] == "none":
        issues = []
    elif not runtime["url"] or not (runtime["paths"] or runtime["isolated_paths"] or runtime["discovery"] != "none"):
        issues = ["Missing runtime url/paths: Gate 03 cannot verify browser-enforced invariants"]
    else:
        issues = []
    if not (manifest or default_manifest(project)).is_file():
        issues.append("Missing local integrity manifest: a human must run `seal` after reviewing the harness")
    if config.profile in {"nextjs", "vite-react"}:
        issues += _js_tooling_issues(project)
    return issues


def _doctor_judge(config: Config, issues: list, notes: list):
    if config.judge["mode"] == "off":
        return
    # An advisory seam review is not a gate, so its prerequisites are notes unless it blocks.
    target = issues if config.judge["mode"] == "blocking" else notes
    judge = config.judge
    chain = judge_chain(judge)
    shadow = judge["shadow"] if judge["shadow_percent"] else []
    notes.append("Judge chain: " + " -> ".join(f"{p}:{m}" if m else p for p, m in chain)
                 + (f"; shadow {', '.join(shadow)} on {judge['shadow_percent']}% of PRs" if shadow else ""))
    missing_models = [p for p, m in chain if not m] + [p for p in shadow if not judge["models"][p]]
    target += [f"Missing judge model ID for {provider}" for provider in dict.fromkeys(missing_models)]
    for provider in enabled_judge_providers(judge):
        if not os.environ.get(PROVIDER_KEYS[provider]):
            target.append(f"Missing {PROVIDER_KEYS[provider]} in this environment")


def doctor(project: Path, config: Config, manifest=None):
    """Returns (issues, notes). Issues block; notes are external steps doctor cannot prove."""
    issues = _doctor_harness(project, config) + _doctor_parsers(config)
    issues += _doctor_runtime(project, config, manifest)
    issues += quality_issues(project, config.quality)
    issues += suites.issues(config)
    issues += coverage_config_issues(project, config)
    notes = ["Protected CI, required status checks and branch rules need external admin verification"]
    absent = skills.missing(project, config.profile)
    if absent:
        notes.append("Agent skills not installed (guidance only); run `assurance skills` from the kit: " + ", ".join(absent[:3])
                     + (" ..." if len(absent) > 3 else ""))
    _doctor_judge(config, issues, notes)
    return issues, notes


def _format_checks(lines: list, report):
    for check in report["checks"]:
        lines.append(f"  [gate {check.get('gate') or '--'}] {check['name']}: {check['status']}")
        if check.get("detail") and check["status"] != "passed":
            lines.append("    " + check["detail"].replace("\n", "\n    "))


def _format_blocked(lines: list, report):
    for finding in report["findings"]:
        lines.append(f"  BLOCKED {finding['id']} {finding['path']}:{finding['line']} {finding['message']}")
        if finding.get("line_sha256"):
            lines.append(f"    line_sha256={finding['line_sha256']}")
    if report.get("waived"):
        lines.append("  waived (reviewed, no surface): " + ", ".join(item["category"] for item in report["waived"]))
    if report.get("baselined"):
        lines.append(f"  baselined: {len(report['baselined'])} known legacy finding(s) do not block; fix them and prune the baseline")
    for finding in report["signals"]:
        lines.append(f"  signal {finding['id']} {finding['path']}:{finding['line']} {finding['message']}")


def _format_review(lines: list, report):
    review = report.get("seam_review")
    if not review:
        return
    lines.append(f"  seam review ({review['mode']}): {len(review['candidates'])} candidate(s) over {review['files']} changed file(s)")
    for finding in review["candidates"]:
        status = (finding.get("validation") or {}).get("status")
        lines.append(f"    candidate {finding['category']} {finding['path']}:{finding['line']} {finding['message']}"
                     + (f" [{status}]" if status else ""))
    for error in review["errors"]:
        lines.append(f"    review error: {error}")


def format_text(report):
    lines = [f"Assurance {report['status']} ({report['mode']}, policy {report['policy_version']})"]
    _format_checks(lines, report)
    _format_blocked(lines, report)
    _format_review(lines, report)
    for error in report["errors"]:
        lines.append(f"  ERROR {error}")
    guidance = report.get("guidance") or {}
    action = guidance.get("next_action")
    if action:
        lines.append(f"  Next action [{action['owner']}]: {action['summary']}")
        if action.get("scope"):
            lines.append("    Scope: " + ", ".join(action["scope"]))
        lines += ["    " + step for step in action["steps"]]
        count = len(guidance["human_review"]["items"])
        if count:
            lines.append(f"  Prepare one human review packet for {count} item(s): diff, evidence, limits and recommendations.")
    if report["status"] == "partial":
        lines.append("  Partial gate only: the protected deterministic CI status must also be required")
    return "\n".join(lines)
