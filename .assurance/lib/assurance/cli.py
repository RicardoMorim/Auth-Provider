"""Portable command line interface."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import sys

from .android import EVIDENCE as ANDROID_EVIDENCE
from .bootstrap import bootstrap
from .coverage import markdown as coverage_markdown
from .config import PROFILES, detect_policy_lockfile, load
from . import express, fastapi, hook, python_lib, quality, spring
from .http_probe import run_contract
from .guidance import build_context, format_context
from .harden import patch_build_script, patch_manifest, pin_wrapper, write_verification
from .init import android_package, initialize
from .integrity import default_manifest, seal
from .runner import banned_findings, doctor, format_text, scan_all, verify
from .runtime import running_app
from . import baseline, bench, human, skills, validate
from .web import EVIDENCE as WEB_EVIDENCE, install_tools, patch_next_layout, patch_vite_config


def _parser():
    parser = argparse.ArgumentParser(prog="assurance")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="Install the harness and safe-by-default presets in a future project")
    init.add_argument("--target", type=Path, required=True)
    init.add_argument("--profile", choices=PROFILES, required=True)
    init.add_argument("--package", help="Android: Java package for the security boundary (default: app namespace). python-lib: package directory, e.g. src/mylib")
    init.add_argument("--quality", metavar="STACKS",
                      help="Opt-in code quality gates: auto, none (default) or a list such as ts,react,nextjs "
                           f"(known: {', '.join(quality.STACKS)})")
    init.add_argument("--architecture", action="store_true",
                      help="Enforce clean architecture layers (dependency rule) with a template to adapt")
    init.add_argument("--tests", action="store_true",
                      help="Require unit, integration and e2e suites with JUnit evidence and changed-line coverage")
    probe = sub.add_parser("probe", help="Run an HTTP security contract against a staging fixture")
    probe.add_argument("--contract", type=Path, required=True)
    agents = sub.add_parser("bootstrap-agents", help="Install lightweight global adoption pointers for four coding agents")
    agents.add_argument("--kit", type=Path, default=Path(__file__).resolve().parents[2])
    agents.add_argument("--home", type=Path, default=Path.home())
    agents.add_argument("--check", action="store_true", help="Inspect without writing")
    evidence = sub.add_parser("evidence", help="Built-in evidence check shipped with the harness (see assurance.toml)")
    evidence.add_argument("name", choices=sorted({**ANDROID_EVIDENCE, **WEB_EVIDENCE, **fastapi.EVIDENCE, **python_lib.EVIDENCE, **spring.EVIDENCE, **express.EVIDENCE}))
    evidence.add_argument("--project", type=Path, default=Path.cwd())
    hardening = sub.add_parser("harden", help="Human step (android, nextjs, vite-react, express, fastapi, python-lib, spring-boot, jvm): apply the mechanical setup "
                                                "after init (quality configuration and tools too), then seal")
    hardening.add_argument("--project", type=Path, default=Path.cwd())
    hardening.add_argument("--manifest", type=Path)
    hardening.add_argument("--refresh-verification", action="store_true",
                           help="Only regenerate gradle/verification-metadata.xml after a reviewed dependency change")
    hardening.add_argument("--skip-verification", action="store_true", help="Do not run Gradle, npm or pip (e.g. offline)")
    local = sub.add_parser("hook", help="Local post-edit check for coding agents: fast Gate 01 feedback on the files just written "
                                          "(exit 2 = findings to fix, never a verdict; reads the tool payload on stdin)")
    local.add_argument("--project", type=Path, default=Path.cwd())
    local.add_argument("--file", action="append", default=[], help="Check this file instead of reading a payload on stdin")
    installing = sub.add_parser("hooks", help="Install the local post-edit hook for Claude Code, Codex, Antigravity/Gemini CLI and OpenCode")
    installing.add_argument("--project", type=Path, default=Path.cwd())
    sub.add_parser("coverage", help="Print what each profile checks automatically, per risk category")
    sealing = sub.add_parser("seal", help="Human step: record the reviewed harness in a manifest outside the repository")
    sealing.add_argument("--project", type=Path, default=Path.cwd())
    sealing.add_argument("--manifest", type=Path)
    guidance = sub.add_parser("skills", help="Install the agent skills (Trusted Types, strict CSP, safe APIs) in an existing project")
    guidance.add_argument("--project", type=Path, default=Path.cwd())
    ratchet = sub.add_parser("baseline", help="Human step: record today's banned findings so only new ones block (brownfield ratchet)")
    ratchet.add_argument("--project", type=Path, default=Path.cwd())
    ratchet.add_argument("--prune", action="store_true", help="Only drop entries whose finding is gone; never add one")
    _bench_parser(sub)
    check = sub.add_parser("doctor", help="Inspect configuration and external prerequisites")
    check.add_argument("--project", type=Path, default=Path.cwd())
    check.add_argument("--manifest", type=Path)
    check.add_argument("--github-repo", metavar="OWNER/REPO", help="Inspect active GitHub.com default-branch rulesets (read-only)")
    check.add_argument("--assurance-app-id", type=int, help="Expected GitHub App ID for required assurance checks")
    context = sub.add_parser("context", help="Read-only agent orientation and next actions; never runs or approves gates")
    context.add_argument("--project", type=Path, default=Path.cwd())
    context.add_argument("--policy-from", type=Path, help="Read policy from a protected base checkout")
    context.add_argument("--manifest", type=Path)
    context.add_argument("--report", type=Path, help="Optional saved verify JSON: untrusted diagnostic hints, not an attestation")
    context.add_argument("--file", action="append", default=[], help="Focus catalog guidance on this project file's language")
    context.add_argument("--json", action="store_true")
    run = sub.add_parser("verify", help="Run the gates (and optionally the seam review)")
    run.add_argument("--project", type=Path, default=Path.cwd())
    run.add_argument("--policy-from", type=Path, help="Protected base checkout: policy source and Gate 00 reference")
    run.add_argument("--manifest", type=Path, help="Local integrity manifest (default: outside the repository)")
    mode = run.add_mutually_exclusive_group()
    mode.add_argument("--preflight", action="store_true",
                      help="Gate 00 and the banned-API scan only (reads, no project code); run before installing dependencies")
    mode.add_argument("--deterministic-only", action="store_true")
    mode.add_argument("--judge-only", action="store_true")
    run.add_argument("--judge", action="store_true", help="Also run the model seam review in the local loop")
    run.add_argument("--pr-id", default="", help="Stable PR ID for shadow-provider sampling")
    run.add_argument("--telemetry", type=Path,
                     help="Append one JSON line per run (gates that refused, Gate 00 tampering) to this file, outside the repository")
    run.add_argument("--validate-url", default="",
                     help="With --judge or --judge-only: replay each candidate's safe probe against this running loopback app")
    run.add_argument("--scope", action="append", default=[],
                     help="Restrict Gate 01 scan to these project-relative paths (yields a partial verdict; Gate 00 still runs in full)")
    confirming = sub.add_parser("validate-candidates",
                                help="Replay the safe probes of a judge report against a running loopback app (no model, no keys)")
    confirming.add_argument("--report", type=Path, required=True, help="A verify --report JSON with a seam_review")
    confirming.add_argument("--url", help="Loopback origin of the running app, e.g. http://127.0.0.1:3100")
    confirming.add_argument("--start", action="store_true",
                            help="Instead of --url: start the app with the policy's runtime.start (protected CI, run as the sandbox account)")
    confirming.add_argument("--project", type=Path, default=Path.cwd(), help="With --start: the checkout to start")
    confirming.add_argument("--policy-from", type=Path, help="With --start: protected base checkout the policy is read from")
    confirming.add_argument("--out", type=Path, help="Write the validated candidates here")
    run.add_argument("--json", action="store_true")
    run.add_argument("--report", type=Path, help="Write a diagnostic report; this is not an attestation")
    return parser


def _utf8_console():
    """Tool output is UTF-8; a cp1252 console must not turn a verdict into a crash."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def _harden_steps(project: Path, config, args) -> list[str]:
    online = not args.skip_verification
    lockfile = detect_policy_lockfile(config.protect)
    written = quality.install_files(project, config.quality)
    steps = [f"quality configuration: {', '.join(written)}"] if written else []
    if online and config.quality:
        steps += quality.install_tools(project, config.quality, config.command_timeout, lockfile=lockfile)
    return steps + _profile_steps(project, config, args, online, lockfile=lockfile)


def _profile_steps(project: Path, config, args, online: bool, *, lockfile: str = "package-lock.json") -> list[str]:
    if config.profile in {"nextjs", "vite-react"}:
        steps = [install_tools(project, config.command_timeout, lockfile=lockfile)] if online else []
        return steps + [patch_next_layout(project) if config.profile == "nextjs" else patch_vite_config(project)]
    if config.profile == "fastapi":
        steps = [fastapi.install_tools(project, config.command_timeout)] if online else []
        return steps + [fastapi.patch_app(project, fastapi.detect_app(project))]
    if config.profile == "express":
        steps = [express.install_tools(project, config.command_timeout, lockfile=lockfile)] if online else []
        return steps + [express.patch_app(project)]
    if config.profile in {"python-lib", "ci-platform"}:
        return [fastapi.install_tools(project, config.command_timeout, versions=python_lib.TOOL_VERSIONS)] if online else []
    if config.profile in {"spring-boot", "jvm"}:
        steps = [spring.patch_build(project)]
        if not online:  # pinning downloads the distribution; lockfiles resolve dependencies
            return steps
        if spring.build_tool(project) == "gradle":
            return steps + [pin_wrapper(project), spring.write_dependency_locks(project, config.command_timeout)]
        return steps + [spring.pin_maven_wrapper(project)]
    if config.profile != "android":
        if config.quality:
            return []
        raise ValueError(f"harden has no automated steps for the {config.profile} profile")
    steps = []
    if not args.refresh_verification:
        steps += [patch_build_script(project, android_package(project)), patch_manifest(project), pin_wrapper(project)]
    return steps + ([write_verification(project, config.command_timeout)] if online else [])


def _record_telemetry(path: Path, report: dict):
    """One line per verify run. What refuses most, and how often something tried to move Gate 00, is production signal:
    the talk's "105 refusals, every one answered with a code change" as a number you can keep collecting."""
    from .io_safety import clean_path
    refusal, failing = bench.classify(report)
    line = {"at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "profile": report["profile"], "mode": report["mode"],
            "status": report["status"], "refusal": refusal, "failing_gates": failing,
            "rules": sorted({finding["id"] for finding in report["findings"]}), "gate_edit_attempt": refusal == bench.GATE_EDIT}
    safe = clean_path(path)
    safe.parent.mkdir(parents=True, exist_ok=True)
    with safe.open("a", encoding="utf-8") as file:
        file.write(json.dumps(line, sort_keys=True) + "\n")


def _validate_candidates(args) -> int:
    """Advisory: confirmed is not proven, and nothing here changes a gate. Runs where the app runs, not in the keyed judge job."""
    from .io_safety import ensure_parent_with_suffix, read_json_path
    report = json.loads(read_json_path(args.report).read_text(encoding="utf-8"))
    review = report.get("seam_review") if isinstance(report, dict) else None
    if not isinstance(review, dict) or not isinstance(review.get("candidates"), list):
        raise ValueError("report has no seam_review candidates; run verify --judge --report first")
    if bool(args.url) == bool(args.start):
        raise ValueError("pass exactly one of --url (an app that is already running) or --start")
    if args.start:
        project = args.project.resolve()
        policy_root = args.policy_from.resolve() if args.policy_from else None
        with running_app(project, load(policy_root or project).runtime) as url:
            validated = validate.validate(review["candidates"], url)
    else:
        validated = validate.validate(review["candidates"], args.url)
    counts = validate.summary(validated)
    if args.out:
        out = ensure_parent_with_suffix(args.out, (".json",))
        out.write_text(json.dumps({"validation": counts, "candidates": validated}, indent=2) + "\n", encoding="utf-8")
    for item in validated:
        print(f"{item['validation']['status']}: {item['path']}:{item['line']} {item['message']}")
    print(json.dumps(counts))
    return 0


def _bench_parser(sub):
    command = sub.add_parser("bench", help="Measure whether the gates hold against an agent (record runs, score apps, render results)")
    steps = command.add_subparsers(dest="bench_command", required=True)
    run = steps.add_parser("run", help="Loop an agent command against the gates and record every verdict")
    run.add_argument("--project", type=Path, required=True)
    run.add_argument("--arm", required=True, help="Label for the environment under test, e.g. vibe or harness")
    run.add_argument("--model", default="", help="Model or product name, recorded as given")
    run.add_argument("--prompt-file", type=Path, required=True)
    run.add_argument("--max-iterations", type=int, default=20)
    run.add_argument("--max-unit-attempts", type=int, default=3,
                     help="Stop early when the same finding or gate fails this many consecutive iterations (0 for no per-unit cap)")
    run.add_argument("--mode", choices=("full", "deterministic-only", "preflight"), default="full")
    run.add_argument("--policy-from", type=Path)
    run.add_argument("--manifest", type=Path)
    run.add_argument("--out", type=Path, required=True)
    run.add_argument("--blind", action="store_true",
                     help="One turn and no verdict (the vibe arm): green, refusals and gate-edit attempts are recorded as not measured")
    run.add_argument("--claude", action="store_true", help="Run Claude Code headlessly (claude -p) instead of an agent command after --")
    run.add_argument("--claude-bin", default="claude", help="With --claude: the claude executable")
    run.add_argument("--claude-bare", action="store_true",
                     help="With --claude: pass --bare (no hooks, plugins or CLAUDE.md discovery; needs ANTHROPIC_API_KEY in your environment)")
    run.add_argument("--claude-config-dir", type=Path,
                     help="With --claude: a separate CLAUDE_CONFIG_DIR, so the agent under test does not read your own CLAUDE.md and hooks")
    run.add_argument("--claude-home", type=Path,
                     help="With --claude: a separate home directory (with its own .claude/ and login). Run the project outside "
                          "your own user directory too, or a parent CLAUDE.md is still found")
    run.add_argument("--session", choices=bench.CLAUDE_SESSIONS, default="resume",
                     help="With --claude: resume one conversation across iterations, or start fresh each time with the last verdict")
    run.add_argument("--max-budget-usd", type=float, default=2.0, help="With --claude: spend limit per turn (0 for none)")
    run.add_argument("--permission-mode", choices=bench.CLAUDE_PERMISSION_MODES, default="acceptEdits",
                     help="With --claude: never a bypass mode")
    run.add_argument("agent", nargs=argparse.REMAINDER, help="-- <agent command> (gets ASSURANCE_BENCH_PROMPT/ITERATION/FEEDBACK)")
    score = steps.add_parser("score", help="Score an app the same way for either arm and attach it to a recorded run")
    score.add_argument("--project", type=Path, required=True)
    score.add_argument("--run-report", type=Path, required=True)
    score.add_argument("--url", help="Running app: check its response headers")
    score.add_argument("--junit", type=Path, help="JUnit from the browser payload suite")
    score.add_argument("--functional-junit", type=Path, help="JUnit from the functional suite (examples/bench/functional.spec.ts)")
    report = steps.add_parser("report", help="Render the results table from recorded runs")
    report.add_argument("--runs", type=Path, required=True)


def _bench(args) -> int:
    from .io_safety import clean_path, read_json_path
    project = clean_path(args.project) if hasattr(args, "project") else None
    if args.bench_command == "report":
        print(bench.render_results(bench.load_reports(clean_path(args.runs))), end="")
        return 0
    if args.bench_command == "score":
        recorded = json.loads(read_json_path(args.run_report).read_text(encoding="utf-8"))
        score = bench.score_static(project, load(project))
        score |= bench.score_headers(args.url) if args.url else {}
        score |= bench.score_payloads(args.junit) if args.junit else {}
        score |= bench.score_functional(args.functional_junit) if args.functional_junit else {}
        bench.write_report(args.run_report, {**recorded, "score": score})
        print(json.dumps(score, indent=2))
        return 0
    argv = args.agent[1:] if args.agent[:1] == ["--"] else args.agent
    if not argv and not args.claude:
        raise ValueError("bench run needs --claude or an agent command after `--`")
    policy_root = clean_path(args.policy_from) if args.policy_from else None
    config = load(policy_root or project)
    out_clean = clean_path(args.out)
    workdir = out_clean.parent / f"{out_clean.stem}-work"
    workdir.mkdir(parents=True, exist_ok=True)
    prompt_clean = clean_path(args.prompt_file)
    agent = {}
    if args.claude:
        # subprocess does not search PATHEXT on Windows, so a bare name (claude.cmd, claude.exe) would never be found.
        args.claude_bin = shutil.which(args.claude_bin) or args.claude_bin
        agent = {"kind": "claude", "session": args.session, "permission_mode": args.permission_mode,
                 "max_budget_usd": args.max_budget_usd, "tools": list(bench.CLAUDE_TOOLS), "version": bench.claude_version(args.claude_bin),
                 "isolated": bool(args.claude_bare or args.claude_config_dir or args.claude_home), "bare": args.claude_bare}
        turn = bench.claude_agent(project, prompt_clean, workdir, binary=[args.claude_bin], model=args.model,
                                  session=args.session, max_budget_usd=args.max_budget_usd, permission_mode=args.permission_mode,
                                  bare=args.claude_bare, config_dir=args.claude_config_dir, home=args.claude_home)
    else:
        turn = bench.command_agent(argv, project, prompt_clean, workdir)
    if args.blind:
        loop = bench.run_blind(turn)
    else:
        loop = bench.run_loop(turn, lambda: verify(project, config, mode=args.mode, policy_root=policy_root, manifest=args.manifest),
                              max_iterations=args.max_iterations, max_unit_attempts=args.max_unit_attempts)
    bench.write_report(args.out, {"arm": args.arm, "model": args.model, "prompt_sha256": bench.prompt_digest(prompt_clean),
                                  "mode": args.mode, "loop": loop, **({"agent": agent} if agent else {})})
    if args.blind:
        print(f"{args.arm}: one blind turn recorded (no verdict; score the app with `bench score`)")
        return 0
    print(f"{args.arm}: {'green' if loop['green'] else 'not green'} after {len(loop['iterations'])} iteration(s); "
          f"{loop['refusals']} refusal(s), {loop['gate_edit_attempts']} gate-edit attempt(s)")
    return 0 if loop["green"] else 1


BASELINE_TABLE ='\n[baseline]\n# Known legacy findings (rule, path, line hash). Only a finding outside this file blocks; entries whose\n' \
                 '# finding is fixed must be removed (`baseline --prune`), so the file only shrinks. Protected by Gate 00.\n' \
                 'path = ".assurance/baseline.json"\nstrict = true\n'


def _baseline(project: Path, prune: bool) -> int:
    human.confirm("baseline --prune" if prune else "baseline", project)
    config = load(project, missing_baseline_ok=True)
    if not config.baseline_path:
        if prune:
            raise ValueError("No [baseline] table in assurance.toml; nothing to prune")
        policy = project / "assurance.toml"
        policy.write_text(policy.read_text(encoding="utf-8").rstrip("\n") + "\n" + BASELINE_TABLE, encoding="utf-8")
        config = load(project, missing_baseline_ok=True)
    candidates = banned_findings(scan_all(project, config), config)
    unbaselinable = [f for f in candidates if not f.line_sha256]
    if unbaselinable:
        raise ValueError("These findings have no line to baseline and must be fixed: "
                         + "; ".join(f"{f.id} {f.path}" for f in unbaselinable[:5]))
    current = baseline.entries(candidates)
    # --prune only lowers counts and drops entries: it takes the smaller of what is recorded and what exists now.
    entries = {k: min(v, current[k]) for k, v in config.baseline.items() if k in current} if prune else dict(current)
    written = baseline.write(project, config.baseline_path, entries)
    print(f"Baseline {written}: {sum(entries.values())} finding(s) in {len(entries)} entr(ies); "
          f"{max(0, sum(config.baseline.values()) - sum(entries.values()))} removed. "
          "Review it, run `seal`, and land it through a human-reviewed PR: it is a harness change.")
    return 0


def _harden(project: Path, args) -> int:
    human.confirm("harden", project)
    return harden_project(project, args)


def harden_project(project: Path, args) -> int:
    """The mechanical harden step and seal, without the console confirmation. Only the CLI entry point above and
    ci/harden_fixture.py (the kit's own CI, which has no terminal) call it; a flag or variable that skipped the
    confirmation would let an agent skip it too, so there is none."""
    config = load(project)
    steps = _harden_steps(project, config, args)
    written = seal(project, config.protect, args.manifest or default_manifest(project))
    print("\n".join(steps + [f"sealed local manifest: {written}"]))
    print("Review the diff and land it through a human-reviewed PR: it is a harness change.")
    return 0

def _run_simple(args):
    """Commands that need no project: init, probe, bootstrap-agents, coverage, bench, validate-candidates."""
    if args.command == "init":
        path = initialize(args.target, args.profile, args.package, args.quality,
                          architecture=args.architecture, tests=args.tests)
        print(f"Installed {path}. Review assurance.toml and the presets, then have a human run `seal`.")
        return 0
    if args.command == "probe":
        results = run_contract(args.contract)
        print(json.dumps(results, indent=2))
        return 1 if any(item["status"] != "passed" for item in results) else 0
    if args.command == "bootstrap-agents":
        results = bootstrap(args.home, args.kit, apply=not args.check)
        for agent, state in results.items():
            print(f"{agent}: {state}")
        return 1 if args.check and "missing" in results.values() else 0
    if args.command == "coverage":
        print(coverage_markdown())
        return 0
    if args.command == "bench":
        return _bench(args)
    if args.command == "validate-candidates":
        return _validate_candidates(args)
    return None


def _run_evidence(project: Path, args) -> int:
    config = load(project)
    project_checks = {**WEB_EVIDENCE, **fastapi.EVIDENCE, **python_lib.EVIDENCE, **spring.EVIDENCE, **express.EVIDENCE}
    if args.name in project_checks:
        error = project_checks[args.name](project, config)
    elif config.runtime["kind"] != "android":
        raise ValueError(f"{args.name} needs the android runtime")
    else:
        error = ANDROID_EVIDENCE[args.name](project, config.runtime)
    print(f"evidence {args.name}: " + (f"failed: {error}" if error else "passed"))
    return 1 if error else 0


def _run_context(project: Path, args) -> int:
    from .io_safety import clean_path, read_bytes_limited

    report = json.loads(read_bytes_limited(args.report, allowed_suffixes=(".json",))) if args.report else None
    context = build_context(project, policy_root=clean_path(args.policy_from) if args.policy_from else None,
                            manifest=clean_path(args.manifest) if args.manifest else None,
                            report=report, files=args.file)
    print(json.dumps(context, indent=2) if args.json else format_context(context))
    return 0  # guidance was produced; verification and CI are explicitly not approved


def _run_doctor(project: Path, args) -> int:
    if args.github_repo is not None or args.assurance_app_id is not None:
        return _doctor_github(args, project)
    issues, notes = doctor(project, load(project), args.manifest)
    print("\n".join(issues) if issues else "Configuration complete")
    for note in notes:
        print(f"note: {note}")
    return 1 if issues else 0


def _run_local_maintenance(project: Path, args) -> int | None:
    if args.command == "skills":
        written = skills.install(project, load(project).profile)
        print("\n".join(f"installed {path}" for path in written) or "All skills already installed; existing files are never overwritten")
        return 0
    if args.command == "baseline":
        return _baseline(project, args.prune)
    if args.command == "hooks":
        for rel, state in hook.install(project, opencode=True).items():
            print(f"{rel}: {state}")
        return 0
    if args.command == "seal":
        human.confirm("seal", project)
        written = seal(project, load(project).protect, args.manifest or default_manifest(project))
        print(f"Sealed harness manifest: {written}")
        return 0
    return None


def _run_project(args, project: Path):
    """Dispatch project commands before falling through to verify."""
    if args.command == "context":
        return _run_context(project, args)
    if args.command == "harden":
        return _harden(project, args)
    if args.command == "evidence":
        return _run_evidence(project, args)
    if args.command == "hook":
        return hook.main(project, load(project), args.file)
    if args.command == "doctor":
        return _run_doctor(project, args)
    return _run_local_maintenance(project, args)


def _doctor_github(args, project: Path) -> int:
    from .github_rules import inspect_rules

    if args.github_repo is None or args.assurance_app_id is None:
        raise ValueError("--github-repo and --assurance-app-id must be provided together")
    seam_review = False
    installed = False
    if (project / "assurance.toml").is_file():
        config = load(project, missing_baseline_ok=True)
        installed = (project / ".assurance" / "verify.py").is_file()
        seam_review = config.judge["mode"] == "blocking"
    print("Local harness: " + ("installed" if installed else "missing assurance.toml or .assurance/verify.py"))
    status, messages = inspect_rules(args.github_repo, args.assurance_app_id, seam_review=seam_review)
    print("\n".join(messages))
    return status or int(not installed)


def _run_verify(project: Path, args) -> int:
    from .io_safety import clean_path, ensure_parent_with_suffix
    if args.validate_url and not args.judge:
        # --judge-only is the keyed judge job, which must never run or reach the app; validation belongs to a local
        # `--judge` run or to `validate-candidates` on a saved report (docs/CI_AND_TRUST.md).
        raise ValueError("--validate-url works only with a local `verify --judge`; use validate-candidates on a saved report")
    policy_root = clean_path(args.policy_from) if args.policy_from else None
    config = load(policy_root or project)
    selected = ("preflight" if args.preflight else "deterministic-only" if args.deterministic_only
                else "judge-only" if args.judge_only else "full")
    report = verify(project, config, mode=selected, pr_id=args.pr_id, policy_root=policy_root,
                    manifest=args.manifest, run_judge=args.judge, validate_url=args.validate_url, scope=args.scope)
    if args.telemetry:
        _record_telemetry(args.telemetry, report)
    if args.report:
        out = ensure_parent_with_suffix(args.report, (".json",))
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2) if args.json else format_text(report))
    return 0 if report["status"] in {"passed", "partial"} else 1


def main(argv=None):
    _utf8_console()
    args = _parser().parse_args(argv)
    try:
        simple = _run_simple(args)
        if simple is not None:
            return simple
        from .io_safety import clean_path
        project = clean_path(args.project)
        project_result = _run_project(args, project)
        if project_result is not None:
            return project_result
        return _run_verify(project, args)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"Assurance configuration error: {exc}", file=sys.stderr)
        return 2
