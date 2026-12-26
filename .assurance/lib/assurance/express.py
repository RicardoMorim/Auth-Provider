"""Express profile (Node JS/TS APIs): the protected node:test suite as evidence, and the mechanical setup.

The suite runs with Node's built-in runner and JUnit reporter; the verdict is this run's report
(every required test present and passed), never the exit code alone.
"""

import os
from pathlib import Path
import re
import subprocess

from .junit import junit_problems
from .process import candidate_tempdir, child_env, resolve_argv


SUITE = "tests/security"
APP_FILES = ("src/app.ts", "src/app.mts", "src/app.js", "src/app.mjs", "app.js", "app.mjs",
             "src/index.ts", "src/index.js", "src/server.ts", "src/server.js", "index.js", "server.js")
CREATE = re.compile(r"^(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*express\s*\(\s*\)", re.MULTILINE)
TOOL_VERSIONS = {"eslint": "9.39.5", "eslint-plugin-security": "4.1.0", "typescript-eslint": "8.70.1", "typescript": "5.9.3"}
TEST_NAME = re.compile(r"""\btest\(\s*(['"])(.+?)\1""")


def detect_app(project: Path) -> tuple[str, str, str]:
    """(file, variable, export) of the Express app: the module must export the app it creates."""
    for name in APP_FILES:
        path = project / name
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        match = CREATE.search(text)
        if not match:
            continue
        variable = match.group(1)
        if re.search(rf"^export\s+(?:const|let|var)\s+{variable}\b", text, re.MULTILINE) or \
                re.search(rf"\bexport\s*\{{[^}}]*\b{variable}\b", text):
            return name, variable, variable
        if re.search(rf"\bexport\s+default\s+{variable}\b|\bmodule\.exports\s*=\s*{variable}\b", text):
            return name, variable, "default"
        raise ValueError(f"{name} creates the Express app but does not export it; export it so the security tests can load it")
    raise ValueError(f"No `const <name> = express()` found in {', '.join(APP_FILES)}")


def app_module_from_tests(app_file: str) -> str:
    """Import specifier for the app module from tests/security/."""
    return "../../" + app_file


def _required(files: list[Path]) -> set[str]:
    return {match.group(2) for path in files for match in TEST_NAME.finditer(path.read_text(encoding="utf-8"))}


def run_suite(project: Path, files: list[str], timeout: int) -> str:
    paths = [project / name for name in files]
    absent = [name for name, path in zip(files, paths, strict=True) if not path.is_file()]
    if absent:
        return "missing protected security tests: " + ", ".join(absent)
    required = _required(paths)
    if not required:
        return "the protected security tests define no tests"
    env = child_env()
    with candidate_tempdir() as tmp:
        report = Path(tmp) / "junit.xml"
        argv = ["node", "--test", "--test-reporter=junit", f"--test-reporter-destination={report}", *files]
        try:
            completed = subprocess.run(resolve_argv(project, argv, env), cwd=project, env=env, encoding="utf-8",
                                       errors="replace", capture_output=True, timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"security suite did not run: {type(exc).__name__}"
        if not report.is_file() or not report.stat().st_size:
            return f"node --test wrote no JUnit report: {(completed.stdout + completed.stderr).strip()[-400:]}"
        problems = junit_problems(report.read_text(encoding="utf-8"), required)
    if problems or completed.returncode:
        return problems or f"node --test exited {completed.returncode}: {(completed.stdout + completed.stderr).strip()[-400:]}"
    return ""


def evidence_access_control(project: Path, config) -> str:
    """A01 floor: every non-public route (nested routers included) denies anonymous callers."""
    return run_suite(project, [f"{SUITE}/access-control.test.mjs"], config.command_timeout)


def evidence_headers(project: Path, config) -> str:
    """A02 floor: security headers on every response, cross-site subresource requests refused."""
    return run_suite(project, [f"{SUITE}/headers.test.mjs"], config.command_timeout)


EVIDENCE = {"express-access-control": evidence_access_control, "express-headers": evidence_headers}


def patch_app(project: Path) -> str:
    """Register the protected headers middleware right after the app is created."""
    name, variable, _ = detect_app(project)
    path = project / name
    text = path.read_text(encoding="utf-8")
    if "assuranceHeaders(" in text:
        return "express app: security middleware already registered"
    specifier = os.path.relpath(project / "src" / "security" / "assurance.mjs", path.parent).replace(os.sep, "/")
    specifier = specifier if specifier.startswith(".") else "./" + specifier
    commonjs = "require(" in text and "import " not in text
    importer = (f"const {{ assuranceHeaders }} = require('{specifier}');\n" if commonjs
                else f"import {{ assuranceHeaders }} from '{specifier}';\n")
    creation = CREATE.search(text)
    line_end = text.index("\n", creation.end()) + 1 if "\n" in text[creation.end():] else len(text)
    text = text[:line_end] + f"{variable}.use(assuranceHeaders());\n" + text[line_end:]
    imports = list(re.finditer(r"^(?:import .*|const .*=\s*require\(.*\).*)$", text, re.MULTILINE))
    at = imports[-1].end() + 1 if imports else 0
    text = text[:at] + importer + text[at:]
    path.write_text(text, encoding="utf-8")
    return f"express app: {name} registers assuranceHeaders()"


def install_tools(project: Path, timeout: int, run=subprocess.run, lockfile: str = "package-lock.json") -> str:
    env = child_env()
    use_pnpm = Path(lockfile).name == "pnpm-lock.yaml"
    tool, subcmd = ("pnpm", "add") if use_pnpm else ("npm", "install")
    argv = [tool, subcmd, "--save-dev", "--save-exact", *(f"{n}@{v}" for n, v in TOOL_VERSIONS.items())]
    completed = run(resolve_argv(project, argv, env), cwd=project, env=env, encoding="utf-8", errors="replace",
                    capture_output=True, timeout=timeout, check=False)
    if completed.returncode:
        raise ValueError(f"{tool} {subcmd} failed: {(completed.stdout + completed.stderr).strip()[-400:]}")
    return "security tooling: installed at exact versions (" + ", ".join(f"{n}@{v}" for n, v in TOOL_VERSIONS.items()) + ")"
