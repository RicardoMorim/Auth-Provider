"""FastAPI profile: the protected security suite as evidence, and the mechanical setup.

The suite runs with the protected pytest.ini, --noconftest and plugin autoloading off, so no
conftest.py, project pytest config or installed plugin can skip or rewrite it. The verdict is the
JUnit report of this run (every required test present and passed), never the exit code alone.
"""

import ast
from pathlib import Path
import subprocess
import sys
from .junit import junit_problems
from .process import candidate_tempdir, child_env, resolve_argv


SUITE = "tests/security"
APP_FILES = ("app/main.py", "main.py", "src/app/main.py")
# Pinned tooling `harden` writes to requirements-assurance.txt (Gate 00-protected) and installs.
TOOL_VERSIONS = {"ruff": "0.16.9", "pytest": "9.1.1", "httpx": "0.28.1", "pip-audit": "2.10.1"}
MIDDLEWARE = "SecurityHeadersMiddleware"


def detect_app(project: Path) -> str:
    """`module:attribute` of the FastAPI instance, e.g. app.main:app."""
    for name in APP_FILES:
        path = project / name
        if not path.is_file():
            continue
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if _fastapi_assignment(node):
                module = name[:-3].replace("/", ".").removeprefix("src.")
                return f"{module}:{node.targets[0].id}"
    raise ValueError(f"No `<name> = FastAPI(...)` found in {', '.join(APP_FILES)}")


def _fastapi_assignment(node) -> bool:
    return (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Call) and getattr(node.value.func, "id", "") == "FastAPI")


def package_dir(app_ref: str) -> str:
    """Directory that holds the security package: `app/` for app.main:app, `` for main:app."""
    module = app_ref.partition(":")[0]
    parent = module.rpartition(".")[0]
    return parent.replace(".", "/") + "/" if parent else ""


def required_tests(files: list[Path]) -> set[str]:
    return {node.name for path in files for node in ast.parse(path.read_text(encoding="utf-8")).body
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")}


def run_suite(project: Path, files: list[str], timeout: int) -> str:
    paths = [project / name for name in files]
    absent = [name for name, path in zip(files, paths, strict=True) if not path.is_file()]
    if absent:
        return "missing protected security tests: " + ", ".join(absent)
    required = required_tests(paths)
    if not required:
        return "the protected security tests define no test functions"
    env = {**child_env(), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    with candidate_tempdir() as tmp:
        report = Path(tmp) / "junit.xml"
        argv = ["{python}", "-m", "pytest", "-c", f"{SUITE}/pytest.ini", "--noconftest", "-q",
                f"--junitxml={report}", *files]
        try:
            completed = subprocess.run(resolve_argv(project, argv, env), cwd=project, env=env, encoding="utf-8",
                                       errors="replace", capture_output=True, timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"security suite did not run: {type(exc).__name__}"
        if not report.is_file():
            return f"pytest wrote no JUnit report: {(completed.stdout + completed.stderr).strip()[-400:]}"
        problems = junit_problems(report.read_text(encoding="utf-8"), required)
    if problems or completed.returncode:
        return problems or f"pytest exited {completed.returncode}: {(completed.stdout + completed.stderr).strip()[-400:]}"
    return ""


def evidence_access_control(project: Path, config) -> str:
    """A01 floor: every non-public route denies anonymous callers."""
    return run_suite(project, [f"{SUITE}/test_access_control.py"], config.command_timeout)


def evidence_headers(project: Path, config) -> str:
    """A02 floor: security headers on every response, cross-site subresource requests refused."""
    return run_suite(project, [f"{SUITE}/test_security_headers.py"], config.command_timeout)


EVIDENCE = {"api-access-control": evidence_access_control, "api-headers": evidence_headers}


def patch_app(project: Path, app_ref: str) -> str:
    """Register the protected middleware right after the FastAPI instance is created."""
    module, _, attribute = app_ref.partition(":")
    path = next((project / name for name in APP_FILES if name[:-3].replace("/", ".").removeprefix("src.") == module), None)
    if path is None or not path.is_file():
        return f"fastapi app: {module} not found; register {MIDDLEWARE} yourself"
    text = path.read_text(encoding="utf-8")
    if f"add_middleware({MIDDLEWARE})" in text:
        return "fastapi app: security middleware already registered"
    tree = ast.parse(text)
    creation = next((node for node in tree.body if _fastapi_assignment(node)), None)
    imports = [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]
    lines = text.splitlines(keepends=True)
    package = package_dir(app_ref).replace("/", ".")
    lines.insert(creation.end_lineno, f"{attribute}.add_middleware({MIDDLEWARE})\n")
    lines.insert(imports[-1].end_lineno if imports else 0, f"from {package}security.headers import {MIDDLEWARE}\n")
    path.write_text("".join(lines), encoding="utf-8")
    return f"fastapi app: {path.relative_to(project).as_posix()} registers {MIDDLEWARE}"


def install_tools(project: Path, timeout: int, run=subprocess.run, versions: dict[str, str] | None = None) -> str:
    """Pin the security tooling in requirements-assurance.txt and install it into this interpreter."""
    versions = versions or TOOL_VERSIONS
    pins = "".join(f"{name}=={version}\n" for name, version in versions.items())
    (project / "requirements-assurance.txt").write_text(
        "# agentic-assurance: pinned security tooling (Gate 00-protected). Install with -r in CI.\n" + pins, encoding="utf-8")
    completed = run([sys.executable, "-m", "pip", "install", "-q", "-r", "requirements-assurance.txt"], cwd=project,
                    env=child_env(), encoding="utf-8", errors="replace", capture_output=True, timeout=timeout, check=False)
    if completed.returncode:
        raise ValueError(f"pip install failed: {(completed.stdout + completed.stderr).strip()[-400:]}")
    return "security tooling: " + ", ".join(f"{n}=={v}" for n, v in versions.items()) + " (requirements-assurance.txt)"
