"""Local post-edit hook: instant Gate 01 feedback for the agent that just wrote a file.

This is a development accelerator, never a gate. It scans only the files the agent touched, with the
project's own rules, and reports banned sinks and committed credentials so the agent can fix them before
the next full `verify` run. A clean result means "no direct finding in these files", not "safe": the
sealed manifest check, the tests, the runtime probes and above all the protected CI run still decide.
Nothing here writes to the project, starts a project command or calls a model.
"""

from pathlib import Path
import json
import re
import sys

from .catalog import BANNED, SECRET_RULES, category_for
from .config import Config
from .runner import _baseline_state, _is_exempt
from .secrets import redact
from .static import (MAX_FILE_BYTES, Finding, ScanError, _eligible, _scan_one, line_digest, matches, read_source)
from . import guardrails


PATH_KEYS = ("file_path", "filePath", "path", "file", "notebook_path", "target_file")
PATCH_FILE = re.compile(r"^\*\*\* (?:Add|Update) File: (.+?)\s*$", re.MULTILINE)
MAX_FILES = 25  # one tool call touches a handful of files; refuse to turn a hook into a project scan
MAX_PAYLOAD_BYTES = 5_000_000

FEEDBACK_HEADER = ("agentic-assurance local check: the file(s) you just wrote contain a direct finding. "
                   "Fix the code, not the gates; the protected CI run decides regardless of this hook.")


def payload_paths(payload) -> list[str]:
    """File paths named by a post-tool-use payload of Claude Code, Codex, Gemini CLI/Antigravity or OpenCode.

    The agents disagree on field names, so every known spelling is accepted; `apply_patch` carries paths
    only inside the patch text. Unknown shapes yield nothing, which the hook reports as "nothing to check".
    """
    found: list[str] = []

    def visit(node, depth=0):
        if depth > 6 or len(found) > 4 * MAX_FILES:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if key in PATH_KEYS and isinstance(value, str):
                    found.append(value)
                elif isinstance(value, str) and key in {"command", "patch", "input", "diff"}:
                    found.extend(PATCH_FILE.findall(value))
                else:
                    visit(value, depth + 1)
        elif isinstance(node, list):
            for item in node:
                visit(item, depth + 1)

    visit(payload)
    return list(dict.fromkeys(found))[:MAX_FILES]


def _inside(project: Path, raw: str) -> Path | None:
    """The file as a path under the project, or None for anything outside it, symlinked or not a file."""
    if "\0" in raw:
        return None
    candidate = Path(raw).expanduser()
    candidate = candidate if candidate.is_absolute() else project / candidate
    try:
        if candidate.is_symlink() or not candidate.is_file():
            return None
        resolved = candidate.resolve()
        resolved.relative_to(project)
    except (OSError, ValueError, RuntimeError):
        return None
    return resolved


def _secret_findings(rel: str, source: str, profile: str) -> list[Finding]:
    found = []
    for number, line in enumerate(source.splitlines(), 1):
        for rule in SECRET_RULES:
            if rule.pattern and re.search(rule.pattern, line):
                found.append(Finding(rule.id, category_for(rule, profile), rel, number, rule.message, rule.kind,
                                     evidence=redact(line.strip())[:180], line_sha256=line_digest(line)))
    return found


def _is_guardrails_target(path: Path) -> bool:
    """Check if a file is a likely target for guardrails (prompts, context, agent configs)."""
    suffix = path.suffix.lower()
    if suffix in {".md", ".txt", ".prompt", ".context", ".json", ".yaml", ".yml", ".toml"}:
        return True
    name_lower = path.name.lower()
    return any(keyword in name_lower for keyword in ("prompt", "context", "system", "instructions", "agent", "assistant", "copilot"))


def check_file(project: Path, config: Config, path: Path) -> list[Finding]:
    """Banned findings (after exemptions and the baseline) for one file; ScanError if it cannot be read."""
    rel = path.relative_to(project).as_posix()
    if any(matches(rel, pattern) for pattern in config.exclude):
        return []
    found: list[Finding] = []
    if _eligible(path, rel, config.profile == "android"):
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ScanError(f"Eligible source file exceeds {MAX_FILE_BYTES} bytes: {rel}")
        in_boundary = any(matches(rel, pattern) for pattern in config.trusted_boundary)
        # Cross-file JS constant folding needs the whole project; the full gate does it, this fast path does not.
        source, suffix = read_source(path, project), path.suffix.lower()
        try:
            found += _scan_one(path, rel, source, suffix, config.profile, in_boundary, config.js_ast, None)
        except ScanError:
            if not config.js_ast:
                raise
            # A missing or failing parser must not hide what the line rules see; the file still counts as unverified.
            regex_only = _scan_one(path, rel, source, suffix, config.profile, in_boundary, False, None)
            if not [f for f in regex_only if f.kind == BANNED]:
                raise
            found += regex_only
    if not path.name.startswith(".env") and not any(matches(rel, p) for p in config.secrets_exclude):
        data = path.read_bytes()
        if len(data) <= MAX_FILE_BYTES and b"\0" not in data[:8192]:
            found += _secret_findings(rel, data.decode("utf-8", errors="replace"), config.profile)
    
    # Guardrails check for prompt/context files
    if config.guardrails is not None and config.guardrails.enabled and _is_guardrails_target(path):
        try:
            source = read_source(path, project)
            result = guardrails.run_guardrails(source, config.guardrails)
            if not result.passed:
                for finding in result.findings:
                    found.append(Finding(
                        id=f"GUARDRAILS.{finding['type'].upper()}",
                        category="A05" if "injection" in finding["type"] else "A10",
                        path=rel,
                        line=1,
                        message=finding["message"],
                        kind=BANNED,
                        evidence=finding.get("detail", "")[:180],
                        line_sha256="",
                        origin="guardrails",
                    ))
        except (OSError, UnicodeDecodeError):
            pass
    
    candidates = [f for f in found if f.kind == BANNED and not _is_exempt(f, config.exemptions)]
    _, known, _ = _baseline_state(config, candidates)
    return [f for f in candidates if id(f) not in known]


def _format(finding: Finding) -> str:
    line = f"  {finding.path}:{finding.line} [{finding.id}] {finding.message}"
    if finding.evidence:
        line += f"\n    found: {finding.evidence}"
    if finding.remediation:
        line += f"\n    use:   {finding.remediation.get('after') or finding.remediation.get('summary', '')}"
    return line


def run(project: Path, config: Config, raw_paths: list[str]) -> tuple[int, str]:
    """(exit code, feedback). 0: nothing found; 2: findings the agent should fix; 1: could not check.

    Exit 2 is the "feed stderr back to the agent" code of the four agents. It is feedback, not a verdict.
    """
    # Paths outside the project, symlinks and non-files are not this hook's business: the agent did not write project code.
    files = [path for path in (_inside(project, raw) for raw in raw_paths[:MAX_FILES]) if path is not None]
    findings, errors = [], []
    for path in files:
        try:
            findings += check_file(project, config, path)
        except ScanError as exc:
            errors.append(str(exc))
    if findings:
        return 2, "\n".join([FEEDBACK_HEADER, *map(_format, findings)])
    if errors:
        # Fail closed in wording: an unreadable file is not a clean file. The full verify run fails on it too.
        return 1, "agentic-assurance local check could not verify: " + "; ".join(errors)
    return 0, ""


def main(project: Path, config: Config, explicit: list[str]) -> int:
    """Entry point of `assurance hook`: explicit --file paths, otherwise the JSON payload on stdin."""
    paths = list(explicit)
    if not paths:
        text = sys.stdin.read(MAX_PAYLOAD_BYTES + 1)
        if len(text) > MAX_PAYLOAD_BYTES:
            print("agentic-assurance local check could not verify: hook payload too large", file=sys.stderr)
            return 1
        try:
            paths = payload_paths(json.loads(text)) if text.strip() else []
        except json.JSONDecodeError:
            print("agentic-assurance local check could not verify: hook payload is not JSON", file=sys.stderr)
            return 1
    code, message = run(project, config, paths)
    if message:
        print(message, file=sys.stderr)
    return code


def _command() -> str:
    return "py .assurance/verify.py hook --project ." if sys.platform == "win32" else "python3 .assurance/verify.py hook --project ."


def _json(data: dict) -> str:
    return json.dumps(data, indent=2) + "\n"


def _command_hook(matcher: str, event: str, extra: dict | None = None) -> str:
    entry = {"type": "command", "command": _command(), **(extra or {})}
    return _json({"hooks": {event: [{"matcher": matcher, "hooks": [entry]}]}})


OPENCODE_PLUGIN = """// agentic-assurance: local post-edit check. A development accelerator, never a gate: protected CI decides.
import { spawnSync } from "node:child_process"

const EDIT_TOOLS = new Set(["write", "edit", "patch", "multiedit"])

export const AgenticAssurance = async ({ directory }) => ({
  "tool.execute.after": async (input, output) => {
    if (!EDIT_TOOLS.has(String(input.tool).toLowerCase())) return
    const run = spawnSync(%(program)s, %(args)s, { cwd: directory, input: JSON.stringify({ tool_input: input.args ?? output.args ?? {} }),
                                       encoding: "utf8", timeout: 30000 })
    if (run.status === 2) throw new Error(run.stderr.trim())
  },
})
"""


def hook_files() -> dict[str, str]:
    """Project-relative path -> content of each agent's hook configuration."""
    program, *args = _command().split()
    return {
        ".claude/settings.json": _command_hook("Write|Edit|MultiEdit", "PostToolUse"),
        ".codex/hooks.json": _command_hook("apply_patch|Edit|Write", "PostToolUse"),
        ".gemini/settings.json": _command_hook("write_file|replace", "AfterTool", {"name": "agentic-assurance"}),
        ".opencode/plugins/agentic-assurance.js": OPENCODE_PLUGIN % {"program": json.dumps(program), "args": json.dumps(args)},
    }


def install(project: Path, *, opencode: bool = False) -> dict[str, str]:
    """Write the hook files that do not exist yet. An existing agent settings file is never merged or overwritten:
    it is reported as `exists` and the human adds the hook by hand (docs/LOCAL_HOOKS.md).

    The OpenCode plugin is JavaScript, so in a JS/TS project the source scan and tsec would check it like app code
    (and tsec reports it as outside the program). `init` therefore leaves it out; `assurance hooks` installs it.
    """
    results = {}
    for rel, text in hook_files().items():
        if rel.endswith(".js") and not opencode:
            continue
        path = project / rel
        if path.is_symlink() or path.exists():
            results[rel] = "exists"
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        results[rel] = "installed"
    return results
