"""Executable Gate 02 contracts for evidence commands supplied by a project.

Audit commands keep the conventional exit-code verdict. Test commands must
produce a fresh JUnit report in a harness-created temporary directory, so a
previous report cannot satisfy the evidence gate.
"""

from pathlib import Path
import subprocess
import time

from .junit import junit_problems
from .process import candidate_tempdir, child_env, resolve_argv, sandbox_kwargs
from .secrets import redact


def _result(name: str, status: str, detail: str = "", *, exit_code=None, gate="02"):
    result = {"name": name, "gate": gate, "status": status, "detail": detail}
    if exit_code is not None:
        result["exit_code"] = exit_code
    return result


def _run(project: Path, name: str, argv: list[str], timeout: int, env: dict[str, str]):
    try:
        completed = subprocess.run(resolve_argv(project, argv, env), cwd=project, env=env, encoding="utf-8",
                                   errors="replace", capture_output=True, timeout=timeout, check=False,
                                   **sandbox_kwargs())
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, _result(name, "failed", type(exc).__name__)
    output = redact((completed.stdout + completed.stderr)[-2000:])
    return completed, output


def _junit_contract(contract: dict):
    required = contract.get("required_tests", [])
    prefixes = contract.get("required_prefixes", [])
    minimum = contract.get("min_cases", 1)
    if (not isinstance(required, list) or any(not isinstance(name, str) or not name for name in required) or
            not isinstance(prefixes, list) or any(not isinstance(prefix, str) or not prefix for prefix in prefixes) or
            isinstance(minimum, bool) or not isinstance(minimum, int) or minimum < 1):
        return None, "Invalid junit evidence contract"
    return (set(required), tuple(prefixes), minimum), ""


def run_evidence_command(project: Path, name: str, argv: list[str], contract: dict, timeout: int, *,
                         outputs=None, inspect=None):
    """Run one Gate 02 command and return a runner-compatible check dictionary.

    ``contract.kind == 'audit'`` uses the command exit status. For ``'junit'``
    a ``{junit}`` argument is replaced with a freshly-created report path. A
    Playwright command using ``--reporter=junit`` may use the same path through
    ``PLAYWRIGHT_JUNIT_OUTPUT_FILE`` instead.

    ``outputs`` maps further placeholders (``{coverage}``) to file names created in the same fresh
    directory. After the tests passed, ``inspect(paths, started)`` reads them before the directory is
    removed and returns an error string ("" when the extra evidence holds).
    """
    if not argv:
        return _result(name, "missing", "No command configured")
    if not isinstance(contract, dict):
        return _result(name, "failed", "Invalid evidence contract")
    kind = contract.get("kind")
    if kind == "audit":
        completed, output = _run(project, name, argv, timeout, child_env())
        if completed is None:
            return output
        return _result(name, "passed" if completed.returncode == 0 else "failed",
                       "" if completed.returncode == 0 else output, exit_code=completed.returncode)
    if kind != "junit":
        return _result(name, "failed", "Invalid evidence contract kind")
    parsed, error = _junit_contract(contract)
    if error:
        return _result(name, "failed", error)
    has_placeholder = any("{junit}" in arg for arg in argv)
    is_playwright_junit = "--reporter=junit" in argv
    if not has_placeholder and not is_playwright_junit:
        return _result(name, "failed", "JUnit evidence command must include {junit} or --reporter=junit")
    required, prefixes, minimum = parsed
    with candidate_tempdir() as tmp:  # writable by the sandbox account that runs the test command
        report = Path(tmp) / "junit.xml"
        paths = {key: Path(tmp) / file for key, file in (outputs or {}).items()}
        started = time.time()
        command = [arg.replace("{junit}", str(report)) for arg in argv]
        for key, path in paths.items():
            command = [arg.replace("{" + key + "}", str(path)) for arg in command]
        completed, output = _run(project, name, command, timeout,
                                 child_env({"PLAYWRIGHT_JUNIT_OUTPUT_FILE": str(report)}))
        if completed is None:
            return output
        if not report.is_file() or not report.stat().st_size:
            return _result(name, "failed", "command wrote no JUnit report", exit_code=completed.returncode)
        if report.stat().st_mtime < started - 1:
            return _result(name, "failed", "JUnit report is older than this evidence command", exit_code=completed.returncode)
        try:
            problems = junit_problems(report.read_text(encoding="utf-8"), required, min_cases=minimum,
                                      required_prefixes=prefixes)
        except OSError as exc:
            return _result(name, "failed", f"unreadable JUnit report: {type(exc).__name__}", exit_code=completed.returncode)
        if problems:
            return _result(name, "failed", problems, exit_code=completed.returncode)
        if completed.returncode:
            detail = f"test command exited {completed.returncode}"
            if output:
                detail += f": {output}"
            return _result(name, "failed", detail, exit_code=completed.returncode)
        error = inspect(paths, started) if inspect else ""
        if error:
            return _result(name, "failed", error, exit_code=completed.returncode)
        return _result(name, "passed", exit_code=completed.returncode)
