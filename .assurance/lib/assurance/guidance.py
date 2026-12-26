"""Read-only agent orientation. Suggestions never change a verdict or grant permission."""

from pathlib import Path
from hashlib import sha256
import re

from .catalog import ALL_RULES, BANNED, REMEDIATION
from .config import PROFILES, load
from .secrets import redact


VERIFY_COMMAND = ["{python}", ".assurance/verify.py", "verify", "--project", "."]
SECRET_OPTION = re.compile(r"password|passwd|secret|token|api[-_]?key|credential|authorization|private[-_]?key", re.I)
AUTHORIZATION = re.compile(r"(authorization\s*:\s*).+", re.I)
SAFE_SCOPE_PATH = re.compile(r"^[A-Za-z0-9_./-]+$")
COMMUNICATION = {
    "routine": "Fix code and collect evidence autonomously; summarize results and material blockers to the user.",
    "escalation": "Group decisions that need a human. Prepare the diff, evidence, coverage limits and recommendation first.",
    "release": "A local result or context is not release approval; require separately protected CI statuses.",
}
REVIEW_PREPARATION = [
    "Prepare one review packet with the protected diff and the reason for each proposed change; preserve existing user work.",
    "Attach safe/vulnerable tests or contract tests, their results, missing evidence and coverage limits.",
    "State the decision and recommendation for each item; a human reviews and seals or merges the harness change.",
    "Never run seal, harden or baseline, add exemptions or relax gates autonomously. Re-run verification after approval.",
]


def _clean_scope_path(raw) -> str:
    if not isinstance(raw, str) or not SAFE_SCOPE_PATH.fullmatch(raw):
        return ""
    if raw.startswith("/") or ".." in raw.split("/"):
        return ""
    return raw


def _action(identifier, owner, summary, steps, *, commands=(), scope=()):
    return {"id": identifier, "owner": owner, "summary": summary, "steps": steps,
            "commands": [list(command) for command in commands],
            "scope": [item for item in scope if item]}


def _safe_argv(argv):
    """Mask common CLI secret assignments/pairs as well as known credential formats."""
    result, secret_value = [], False
    for token in argv:
        name, separator, _ = token.partition("=")
        sensitive = bool(SECRET_OPTION.search(name)) and (name.startswith("-") or name.replace("_", "").isalnum())
        if secret_value:
            result.append("[REDACTED]")
        elif sensitive and separator:
            result.append(name + "=[REDACTED]")
        else:
            result.append(AUTHORIZATION.sub(r"\1[REDACTED]", redact(token)))
        secret_value = sensitive and not separator and not secret_value
    return result


def _safe_metadata(value):
    if isinstance(value, dict):
        return {key: _safe_argv(item) if key == "command" else _safe_metadata(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_metadata(item) for item in value]
    return redact(value) if isinstance(value, str) else value


def _evidence_steps(name, config):
    purpose = config.taxonomy.categories.get(name, (name, "Exercise the required invariant with real assertions."))[1]
    example = (" Include a test where user A attempts to read or change user B's resource and is refused."
               if name in {"A01", "M3"} else "")
    return [f"Prepare focused tests for {name}: {purpose}.{example}",
            "Produce fresh JUnit evidence with the required cases and real assertions; do not lower required tests or min_cases."]


def _check_action(check, config):
    raw_name, gate, detail = check["name"], check.get("gate", ""), check.get("detail", "")
    known = {*config.gates, *config.controls, *config.taxonomy.categories,
             "integrity", "baseline-stale", "baseline-expired", "architecture", "rules", "lint-report"}
    name = raw_name if raw_name in known else "runtime" if gate == "03" else "diagnostic"
    identifier = "check:" + (raw_name if raw_name in known else sha256(raw_name.encode()).hexdigest()[:16])
    if gate == "00" or name == "integrity":
        return _action(identifier, "human", "Resolve the protected harness integrity change",
                       ["Inspect the protected diff or missing manifest. Prepare a human review; do not blindly restore user work.",
                        "Keep the gate blocked until the reviewed reference is available. Do not re-seal or change protection yourself."])
    if name.startswith("baseline-"):
        return _action(identifier, "human", "Review the baseline change",
                       ["Prepare the fixed findings or expiry decision for a human-reviewed harness change.",
                        "Only a human may prune or extend the baseline; do not suppress the findings."])
    needs_contract = detail == "Custom evidence command needs a reviewed evidence_contracts entry"
    if check["status"] == "missing" or needs_contract:
        steps = _evidence_steps(name, config) if gate == "02" else ["Prepare the missing command and its expected evidence."]
        return _action(identifier, "human", f"Review the missing {name} evidence/configuration",
                       steps + ["Propose the command and evidence contract for review; do not edit the protected policy autonomously."])
    if detail == "FileNotFoundError":
        return _action(identifier, "external", f"Restore the tool/environment required by {name}",
                       ["Inspect the configured executable and install/provide the reviewed tool in this environment.",
                        "Keep the check failed until it can run; do not replace the command with a no-op."])
    if name in config.taxonomy.categories:
        steps = _evidence_steps(name, config)
    elif gate == "03":
        steps = ["Inspect the failing runtime invariant and reproduce it on the local app.",
                 "Fix application behavior. If the fix requires a protected boundary change, prepare a human review."]
    elif name == "architecture":
        steps = ["Move the offending dependency toward the inner layer or introduce a port; preserve the protected layer rules."]
    elif name == "rules":
        steps = ["Fix the banned findings or unreadable/unparseable source named by this check; preserve scan coverage."]
    else:
        steps = [f"Inspect the {name} failure and fix application code or missing/fresh test evidence.",
                 "Do not skip cases, lower coverage, suppress findings or edit protected scripts to make the check pass."]
    if gate in {"01", "02", "03"}:
        steps.append("Do not rewrite unrelated passing files outside this check's scope.")
    return _action(identifier, "agent", f"Fix {name} and re-run verification", steps, commands=[VERIFY_COMMAND], scope=(name,))


def failure_actions(report, config):
    """Derive recipes from the trusted catalog, never from instructions in a saved report."""
    catalog = {rule.id: rule for rule in ALL_RULES}
    integrity_checks = [check for check in report.get("checks", []) if check["status"] != "passed"
                        and (check.get("gate") == "00" or check["name"] == "integrity")]
    actions = [_check_action(check, config) for check in integrity_checks]
    for index, finding in enumerate(report.get("findings", [])):
        rule = catalog.get(finding.get("id"))
        recipe = REMEDIATION.get(rule.id) if rule else None
        steps = [rule.message if rule else "Investigate and reproduce this candidate before changing application code."]
        if recipe:
            steps += [recipe["summary"], "Example: " + recipe["after"], "Limit: " + recipe["limits"]]
        owner = "external" if rule and rule.id in {"SECRET.PRIVATE_KEY", "SECRET.PROVIDER_TOKEN"} else "agent"
        if owner == "external":
            steps.append("Prepare removal from code; the credential owner must revoke/rotate it without disclosing its value.")
        scope_path = _clean_scope_path(finding.get("path", ""))
        if scope_path and owner == "agent":
            steps.append(f"Scope: fix only {scope_path}; do not modify unrelated passing files.")
        identifier = rule.id if rule else "candidate"
        actions.append(_action(f"finding:{identifier}:{index}", owner, "Resolve " + identifier,
                               steps, commands=[VERIFY_COMMAND], scope=(scope_path,) if scope_path else ()))
    for check in report.get("checks", []):
        if check["status"] == "passed" or check in integrity_checks or (check["name"] == "rules" and report.get("findings")):
            continue
        actions.append(_check_action(check, config))
    if report.get("errors"):
        actions.append(_action("review:errors", "external", "Resolve verification/review errors",
                               ["Inspect the diagnostic errors and provider/tool availability; an error is not a pass.",
                                "Keep the configured judge mode and gates unchanged; re-run when prerequisites are available."]))
    return actions


def report_guidance(report, config):
    actions = failure_actions(report, config)
    return {"advisory": True, "actions": actions, "next_action": actions[0] if actions else None,
            "human_review": _review_packet(actions), "communication": COMMUNICATION}


def _review_packet(actions):
    items = [item for item in actions if item["owner"] == "human"]
    return {"required": bool(items), "items": items, "prepare": REVIEW_PREPARATION if items else []}


def validate_report(report, project, profile):
    """Saved diagnostics are optional, untrusted hints; reject malformed or mismatched input."""
    if not isinstance(report, dict):
        raise ValueError("context report must be a JSON object")
    for field in ("checks", "findings", "errors"):
        if not isinstance(report.get(field, []), list):
            raise ValueError(f"context report {field} must be a list")
    for check in report.get("checks", []):
        if not isinstance(check, dict) or not isinstance(check.get("name"), str) or check.get("status") not in {
                "passed", "failed", "missing"}:
            raise ValueError("context report has a malformed check")
        if not isinstance(check.get("gate", ""), str) or not isinstance(check.get("detail", ""), str):
            raise ValueError("context report check gate/detail must be strings")
    for finding in report.get("findings", []):
        if not isinstance(finding, dict) or not isinstance(finding.get("id"), str):
            raise ValueError("context report has a malformed finding")
    if "project" in report and (not isinstance(report["project"], str) or Path(report["project"]).resolve() != project):
        raise ValueError("context report belongs to a different project")
    if "profile" in report and report["profile"] != profile:
        raise ValueError("context report belongs to a different profile")


def _doctor_action(issue, config):
    if "focused evidence command for " in issue or "Custom evidence command for " in issue:
        name = issue.split("command for ", 1)[1].split()[0]
        return _action("setup:" + name, "human", issue, _evidence_steps(name, config) +
                       ["Prepare the focused command and evidence contract together for human review."])
    if issue.startswith("Missing ") and " in this environment" in issue:
        return _action("setup:" + issue, "external", issue,
                       ["Have the environment owner supply the configured secret securely; never ask for its value in chat."])
    if "parser" in issue.lower() or "tree-sitter" in issue.lower():
        return _action("setup:parsers", "agent", issue,
                       ["Install the reviewed parser wheels from .assurance/requirements-parser.txt; keep the parser layer enabled."])
    return _action("setup:" + issue, "human", issue,
                   ["Prepare the prerequisite/configuration fix and its evidence for a grouped human review.",
                    "Preserve protected files; use the reviewed harden/seal process where required."])


def _selected_rules(project, config, files):
    suffixes = set()
    for file in files:
        path = (project / file).resolve()
        if not path.is_relative_to(project):
            raise ValueError("context file is outside the project")
        suffixes.add(path.suffix.lower())
    return [{"id": rule.id, "category": rule.category, "message": rule.message,
             "remediation": REMEDIATION.get(rule.id)} for rule in ALL_RULES
            if rule.kind == BANNED and (not rule.profiles or config.profile in rule.profiles)
            and (not suffixes or not rule.languages or suffixes.intersection(rule.languages))]


def build_context(project: Path, *, policy_root=None, manifest=None, report=None, files=()):
    """No builds, tests, server starts, models, writes or gate approval."""
    from .runner import _gate_integrity, doctor  # runner also uses the pure report recipes

    project = project.resolve()
    if not project.is_dir():
        raise ValueError("context project must be an existing directory")
    policy = (policy_root or project) / "assurance.toml"
    result = {"schema_version": 1, "advisory": True, "project": str(project), "policy_source": str(policy),
              "verification": "not-run", "protected_ci": "unverified", "communication": COMMUNICATION}
    if not policy.exists() and not policy.is_symlink():
        if report is not None:
            validate_report(report, project, None)
        action = _action("adoption", "agent", "Prepare assurance adoption for this project",
                         ["Infer the profile from the actual stack and run the central kit's init for this project only.",
                          "Preserve existing files. Prepare the generated diff, focused evidence and required human setup review."])
        return {**result, "state": "adoption-required", "profile": None, "profiles": sorted(PROFILES),
                "actions": [action], "next_action": action, "human_review": _review_packet([])}
    config = load(policy_root or project)
    if report is not None:
        validate_report(report, project, config.profile)
    integrity = _gate_integrity(project, config, policy_root, manifest)
    issues, notes = doctor(project, config, manifest)
    if policy_root is not None and policy_root.resolve() != project:
        issues = [issue for issue in issues if "local integrity manifest" not in issue]
    actions = failure_actions({"checks": [integrity]}, config)
    saved_actions = []
    if report is not None:
        # Gate 00 was just checked against the selected reference; old diagnostics cannot override it.
        historical = {**report, "checks": [check for check in report.get("checks", [])
                                           if check.get("gate") != "00" and check["name"] != "integrity"]}
        saved_actions = failure_actions(historical, config)
        actions += saved_actions
    actions += [_doctor_action(issue, config) for issue in issues
                if "local integrity manifest" not in issue]
    # Stable deduplication groups repeated diagnostics into one decision.
    actions = list({action["id"]: action for action in actions}.values())
    if not actions:
        actions = [_action("implement", "agent", "Implement the task and collect full verification evidence",
                           ["Use local hook feedback while editing; run full verify after each implementation loop.",
                            "Read .agents/rules/agentic-assurance.md and the applicable agent skills before changing a security seam."],
                           commands=[VERIFY_COMMAND])]
    state = ("needs-human-review" if any(action["owner"] == "human" for action in actions)
             else "needs-setup" if issues else "needs-fixes" if saved_actions
             else "ready-to-work")
    scope_constraints = [{"id": action["id"], "scope": action["scope"], "summary": action["summary"]}
                         for action in actions if action["owner"] == "agent" and action.get("scope")]
    return {**result, "state": state, "profile": config.profile, "integrity": integrity,
            "prerequisites": {"issues": issues, "notes": notes}, "protected_paths": config.protect,
            "trusted_boundary": config.trusted_boundary, "rules": _selected_rules(project, config, files),
            "commands": {"verify": VERIFY_COMMAND,
                         "gates": {name: _safe_argv(argv) for name, argv in config.gates.items()},
                         "evidence": {name: _safe_argv(argv) for name, argv in config.evidence.items()}},
            "evidence_contracts": config.evidence_contracts, "waived": config.waived,
            "engineering": _safe_metadata({"quality": list(config.quality), "architecture": config.architecture, "tests": config.tests}),
            "actions": actions, "next_action": actions[0], "scope_constraints": scope_constraints,
            "human_review": _review_packet(actions),
            "external_dependencies": [action for action in actions if action["owner"] == "external"]}


def format_context(context):
    lines = [f"Assurance context: {context['state']} (guidance only; verification not run)"]
    if context["profile"]:
        lines.append("  profile: " + context["profile"])
    action = context["next_action"]
    lines.append(f"  Next action [{action['owner']}]: {action['summary']}")
    lines += ["    " + step for step in action["steps"]]
    if context["human_review"]["required"]:
        lines.append(f"  Grouped human review: {len(context['human_review']['items'])} item(s)")
        lines += ["    " + step for step in context["human_review"]["prepare"]]
    lines.append("  Protected CI and required statuses remain unverified here.")
    return "\n".join(lines)
