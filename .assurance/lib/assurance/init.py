"""Install the harness into a future project: policy, pinned runner and safe-by-default presets.

Nothing existing is overwritten. The presets are the talk's "harness turns them on by
default": lint/compile bans, a tiny trusted boundary, strict headers and browser XSS evidence.
"""

from pathlib import Path
import json
import re
import shutil

from .config import PROFILES, default_text
from .fastapi import detect_app, package_dir
from . import express, python_lib, quality, skills, spring


MARKER = "<!-- agentic-assurance:v2 -->"
PRESETS = Path(__file__).resolve().parent / "presets"
JS_PROFILES = {"nextjs", "vite-react"}
RULES_FILES = {"android": "agent-rules-android.md", "fastapi": "agent-rules-fastapi.md", "spring-boot": "agent-rules-spring.md",
               "express": "agent-rules-express.md", "jvm": "agent-rules-jvm.md", "python-lib": "agent-rules-python-lib.md",
               "ci-platform": "agent-rules-python-lib.md"}
WORKFLOWS = {"android": "assurance-android.yml", "fastapi": "assurance-fastapi.yml", "spring-boot": "assurance-spring.yml",
             "express": "assurance-express.yml", "jvm": "assurance-spring.yml", "python-lib": "assurance-python-lib.yml",
             "ci-platform": "assurance-ci-platform.yml"}
NAMESPACE = re.compile(r"""\bnamespace\s*=?\s*["']([\w.]+)["']""")
PACKAGE = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+")
SERVER_COMMANDS = {
    "nextjs": "npx --no-install next start -H 127.0.0.1 -p 3100",
    "vite-react": "npx --no-install vite preview --host 127.0.0.1 --port 3100 --strictPort",
}

CLAUDE_TEXT = MARKER + """
@AGENTS.md
"""

AGENTS_TEXT = MARKER + """
# Assurance workflow

Before implementation, run `python .assurance/verify.py context --project . --json` (`py` on Windows).
Follow its next actions; read `.agents/rules/agentic-assurance.md` and the applicable skills for profile details.
Use hook feedback while editing and run `python .assurance/verify.py verify --project .` after each implementation loop.
Fix application code and collect real evidence autonomously; never weaken gates or edit protected controls.
Prepare one concrete review packet before involving a human for protected changes, exemptions or missing evidence contracts.
Never run `seal`, `harden` or `baseline` autonomously. Summarize results and material blockers instead of each check.
Model findings are candidates. Release requires separately protected CI statuses; local green is not release approval.
"""

LAUNCHER = """from pathlib import Path
import sys
sys.dont_write_bytecode = True  # keep the protected harness byte-identical across runs
_lib = Path(__file__).resolve().parent / 'lib'
if not (_lib / 'assurance').is_dir():
    sys.stderr.write(
        f"Assurance harness library not found at {_lib / 'assurance'}.\\n"
        "In a monorepo, invoke the initialized target's runner instead "
        "(e.g. base/<target>/.assurance/verify.py --project candidate/<target> --policy-from base/<target>).\\n"
    )
    raise SystemExit(2)
sys.path.insert(0, str(_lib))
from assurance.cli import main
raise SystemExit(main())
"""


def _write_new(path: Path, text: str):
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _append_instructions(path: Path, text: str):
    if not path.exists():
        path.write_text(text, encoding="utf-8")
    elif MARKER not in path.read_text(encoding="utf-8"):
        with path.open("a", encoding="utf-8") as file:
            file.write("\n\n" + text)


def _copy_tree(source: Path, target: Path, replacements: dict[str, str]):
    for path in sorted(source.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
            text = path.read_text(encoding="utf-8")
            relative = path.relative_to(source).as_posix()
            for old, new in replacements.items():
                text = text.replace(old, new)
                relative = relative.replace(old, new)
            _write_new(target / relative, text)


def android_package(target: Path, explicit: str | None = None) -> str:
    """The app namespace: --package, or `namespace` in app/build.gradle(.kts)."""
    package = explicit
    if not package:
        for name in ("build.gradle.kts", "build.gradle"):
            script = target / "app" / name
            if script.is_file():
                match = NAMESPACE.search(script.read_text(encoding="utf-8"))
                if match:
                    package = match.group(1)
                    break
    if not package:
        raise ValueError("Android namespace not found in app/build.gradle(.kts); pass --package")
    if not PACKAGE.fullmatch(package):
        raise ValueError(f"Invalid Java package: {package}")
    return package


def tsconfig_base(target: Path) -> str:
    """The tsconfig that holds the app's compiler options. A Vite root tsconfig.json has only
    project references (`files: []`), so extending it would give tsec an empty program."""
    root = target / "tsconfig.json"
    if root.is_file() and '"references"' in root.read_text(encoding="utf-8") and (target / "tsconfig.app.json").is_file():
        return "./tsconfig.app.json"
    return "./tsconfig.json"


def _install_proxy(target: Path):
    """Next.js only reads proxy.ts next to the app/ directory: under src/ when the app uses src/app."""
    text = (PRESETS / "nextjs" / "proxy.ts").read_text(encoding="utf-8")
    if (target / "src" / "app").is_dir():
        _write_new(target / "src" / "proxy.ts", text.replace("'./src/security/headers'", "'./security/headers'"))
        policy = target / "assurance.toml"
        policy.write_text(policy.read_text(encoding="utf-8").replace('"proxy.ts"', '"src/proxy.ts"'), encoding="utf-8")
    else:
        _write_new(target / "proxy.ts", text)


def quality_stacks(target: Path, profile: str, requested: str | None) -> list[str]:
    """`--quality`: none (default), `auto` (what the project uses) or a comma-separated list."""
    if not requested or requested == "none":
        return []
    if requested == "auto":
        return quality.detect(target, profile)
    return [stack.strip() for stack in requested.split(",") if stack.strip()]


def _detect_init_lockfile(target: Path) -> tuple[str, str]:
    """Return (lockfile_path, workspace_rel) for local or workspace-root JS lockfiles; refuse ambiguous dual lockfiles."""
    has_pnpm = (target / "pnpm-lock.yaml").is_file()
    has_npm = (target / "package-lock.json").is_file()
    has_shrinkwrap = (target / "npm-shrinkwrap.json").is_file()
    if (has_pnpm and (has_npm or has_shrinkwrap)) or (has_npm and has_shrinkwrap):
        raise ValueError("Multiple JS lockfiles exist (pnpm-lock.yaml / package-lock.json / npm-shrinkwrap.json); remove unused lockfiles before init")
    if has_shrinkwrap:
        raise ValueError("npm-shrinkwrap.json is not supported; use package-lock.json or pnpm-lock.yaml")
    if has_pnpm:
        return "pnpm-lock.yaml", ""
    if has_npm:
        return "package-lock.json", ""
    # Check ancestor directories (up to repo root) for a pnpm or npm workspace lockfile.
    rel_parts: list[str] = []
    current = target.resolve()
    for parent in current.parents:
        rel_parts.append("..")
        parent_pnpm = (parent / "pnpm-workspace.yaml").is_file() and (parent / "pnpm-lock.yaml").is_file()
        parent_shrinkwrap = (parent / "npm-shrinkwrap.json").is_file()
        parent_npm = False
        parent_pkg = parent / "package.json"
        if parent_pkg.is_file() and (parent / "package-lock.json").is_file():
            try:
                data = json.loads(parent_pkg.read_text(encoding="utf-8"))
                parent_npm = isinstance(data, dict) and bool(data.get("workspaces"))
            except (OSError, ValueError):
                parent_npm = False
        if (parent_pnpm and (parent_npm or parent_shrinkwrap)) or (parent_npm and parent_shrinkwrap):
            raise ValueError("Ancestor workspace has multiple JS lockfiles; remove unused lockfiles before init")
        if parent_pnpm:
            return "/".join([*rel_parts, "pnpm-lock.yaml"]), current.relative_to(parent).as_posix()
        if parent_npm:
            return "/".join([*rel_parts, "package-lock.json"]), current.relative_to(parent).as_posix()
        if (parent / ".git").exists():
            break
    return "package-lock.json", ""


def initialize(target: Path, profile: str, package: str | None = None, quality_request: str | None = None, *,
               architecture: bool = False, tests: bool = False):
    target = target.resolve()
    if not target.is_dir():
        raise ValueError(f"Target is not a directory: {target}")
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    if (target / "assurance.toml").exists() or (target / ".assurance").exists():
        raise ValueError("Assurance already installed; no automatic overwrite")
    # Resolve everything that can fail before writing anything.
    library_dir = python_lib.package_dir(target, package) if profile == "python-lib" else None
    ci_platform_dir = python_lib.package_dir(target, package) if (profile == "ci-platform" and package) else ("scripts/" if profile == "ci-platform" else None)
    lockfile, workspace_rel = _detect_init_lockfile(target) if profile in (JS_PROFILES | {"express"}) else ("package-lock.json", "")
    package = android_package(target, package) if profile == "android" else None
    app_ref = detect_app(target) if profile == "fastapi" else None
    variant = spring.build_tool(target) if profile in {"spring-boot", "jvm"} else None
    stacks = quality.validate(quality_stacks(target, profile, quality_request), profile)
    express_app = express.detect_app(target) if profile == "express" else None
    if profile == "spring-boot":
        package = spring.detect_package(target)
    runner_dir = target / ".assurance"
    (runner_dir / "lib").mkdir(parents=True)
    shutil.copytree(Path(__file__).resolve().parent, runner_dir / "lib" / "assurance",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "presets", ".*"))
    shutil.copyfile(PRESETS / "common" / "requirements-parser.txt", runner_dir / "requirements-parser.txt")
    (runner_dir / "verify.py").write_text(LAUNCHER, encoding="utf-8")
    policy = default_text(profile, variant, stacks, architecture=architecture, tests=tests, lockfile=lockfile, workspace_rel=workspace_rel)
    if app_ref:
        policy = policy.replace("__APP__", app_ref).replace("__PKG_DIR__", package_dir(app_ref))
    if library_dir is not None:
        policy = policy.replace("__PKG_DIR__", library_dir)
    if ci_platform_dir is not None:
        policy = policy.replace("__PKG_DIR__", ci_platform_dir)
    (target / "assurance.toml").write_text(policy, encoding="utf-8")
    rules_file = RULES_FILES.get(profile, "agent-rules.md")
    rules = (PRESETS / "common" / rules_file).read_text(encoding="utf-8")
    _append_instructions(target / "AGENTS.md", AGENTS_TEXT)
    _append_instructions(target / "CLAUDE.md", CLAUDE_TEXT)
    _write_new(target / ".agents" / "rules" / "agentic-assurance.md", rules)
    workflow = WORKFLOWS.get(profile, "assurance-deterministic.yml")
    _write_new(target / ".github" / "workflows" / "assurance-deterministic.yml",
               (PRESETS / "common" / workflow).read_text(encoding="utf-8"))
    if profile in JS_PROFILES:
        _copy_tree(PRESETS / "js", target, {"__SERVER_COMMAND__": SERVER_COMMANDS[profile], "__TSCONFIG_BASE__": tsconfig_base(target)})
    if profile == "nextjs":
        _install_proxy(target)
    if profile == "vite-react":
        _copy_tree(PRESETS / "vite", target, {})
    if express_app:
        _copy_tree(PRESETS / "express", target, {"__APP_MODULE__": express.app_module_from_tests(express_app[0]),
                                                  "__APP_EXPORT__": express_app[2]})
    if profile == "spring-boot":
        _copy_tree(PRESETS / "spring-boot", target, {"__PACKAGE_PATH__": package.replace(".", "/"), "__PACKAGE__": package})
    if profile == "jvm":
        _copy_tree(PRESETS / "spring-boot" / "config", target / "config", {})
    if app_ref:
        _copy_tree(PRESETS / "fastapi", target, {"__PKG_DIR__/": package_dir(app_ref), "__APP__": app_ref})
    if profile == "android":
        _copy_tree(PRESETS / "android", target, {"__PACKAGE_PATH__": package.replace(".", "/"), "__PACKAGE__": package})
    quality.install_files(target, stacks)
    skills.install(target, profile)
    from . import hook  # runner imports this module, and the hook imports runner
    hook.install(target)
    return runner_dir
