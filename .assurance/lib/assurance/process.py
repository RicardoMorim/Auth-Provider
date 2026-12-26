"""Run candidate-controlled commands with a scrubbed environment and, in protected CI, another user.

ASSURANCE_SANDBOX_USER (set by the protected workflow, never by the project) names an unprivileged
account with no sudo. The harness then runs as root and every candidate command drops to that
account, so candidate code can neither read the runner's memory nor signal, trace or rewrite the
harness process whose exit code becomes the verdict. ASSURANCE_PYTHON names the interpreter that
`{python}` resolves to (the candidate's venv), so the harness itself never runs on an interpreter
whose site-packages the candidate chose.
"""

from contextlib import contextmanager
from pathlib import Path
import os
import shutil
import signal
import subprocess
import sys
import tempfile


CHILD_ENV = {"PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
             "TMP", "TEMP", "TMPDIR", "JAVA_HOME", "CI", "LANG", "ASSURANCE_TOOLS_PYTHON",
             # Android toolchain locations; never credentials.
             "ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_USER_HOME", "GRADLE_USER_HOME"}
WINDOWS_WRAPPERS = {"./mvnw": "mvnw.cmd", "./gradlew": "gradlew.bat"}


SANDBOX_USER = "ASSURANCE_SANDBOX_USER"
CANDIDATE_PYTHON = "ASSURANCE_PYTHON"
TOOLS_PYTHON = "ASSURANCE_TOOLS_PYTHON"
ISOLATED_PY_MODULES = {"ruff", "pip_audit"}
ISOLATED_EVIDENCE_CHECKS = {"python-audit"}


def _sandbox_account():
    """The unprivileged account candidate code runs as, or None outside protected CI."""
    name = os.environ.get(SANDBOX_USER, "")
    if not name:
        return None
    if os.name == "nt":
        raise ValueError(f"{SANDBOX_USER} is only supported on POSIX runners")
    import pwd  # POSIX only
    try:
        account = pwd.getpwnam(name)
    except KeyError as exc:
        raise ValueError(f"{SANDBOX_USER}={name} does not exist") from exc
    if account.pw_uid == 0:
        raise ValueError(f"{SANDBOX_USER} must not be root")
    if os.geteuid() != 0:
        raise ValueError(f"{SANDBOX_USER} is set, so the harness must run as root to drop candidate commands to it")
    return account


def sandbox_kwargs() -> dict:
    """subprocess keyword arguments that run the child as the sandbox account (empty outside CI)."""
    account = _sandbox_account()
    if account is None:
        return {}
    return {"user": account.pw_uid, "group": account.pw_gid, "extra_groups": [], "umask": 0o022}


def child_env(extra=None):
    """Only allowlisted variables reach project code; model keys and tokens never do."""
    env = {key: value for key, value in os.environ.items() if key.upper() in CHILD_ENV}
    account = _sandbox_account()
    if account is not None:
        env["HOME"] = account.pw_dir
        # Append (never prepend) the sandbox user's ~/.local/bin for dropped-privilege children only
        # (e.g., corepack-enabled pnpm). Root's PATH stays clean and system tools always take precedence.
        local_bin = os.path.join(account.pw_dir, ".local", "bin")
        base_path = env.get("PATH", "")
        if local_bin not in base_path.split(os.pathsep):
            env["PATH"] = f"{base_path}{os.pathsep}{local_bin}" if base_path else local_bin
    env.update(extra or {})
    return env


@contextmanager
def candidate_tempdir():
    """A temporary directory candidate commands can write reports into, even when sandboxed."""
    with tempfile.TemporaryDirectory() as tmp:
        account = _sandbox_account()
        if account is not None:
            os.chown(tmp, account.pw_uid, account.pw_gid)
        yield tmp


def hand_to_candidate(path: Path):
    """Give a copied tree to the sandbox account (nothing outside protected CI), so candidate commands can write caches in it."""
    account = _sandbox_account()
    if account is None:
        return
    for root, dirs, files in os.walk(path):
        for name in (*dirs, *files):
            os.chown(Path(root) / name, account.pw_uid, account.pw_gid, follow_symlinks=False)
    os.chown(path, account.pw_uid, account.pw_gid)


def _is_isolated_tool_argv(argv: list[str]) -> bool:
    """True for isolated tool commands (ruff, pip_audit, python-audit) that must never run on the candidate venv.

    App-level built-in evidence checks (e.g. FastAPI api-access-control / api-headers) run pytest
    against the candidate app and MUST stay on ASSURANCE_PYTHON (the candidate venv).
    """
    if not argv or argv[0] != "{python}":
        return False
    if len(argv) >= 3 and argv[1] == "-m" and argv[2] in ISOLATED_PY_MODULES:
        return True
    if (
        len(argv) >= 4
        and argv[1] == ".assurance/verify.py"
        and argv[2] == "evidence"
        and argv[3] in ISOLATED_EVIDENCE_CHECKS
    ):
        return True
    return False


def resolve_argv(project: Path, argv: list[str], env: dict[str, str]) -> list[str]:
    executable = argv[0]
    if executable == "{python}":  # isolated base tool venv for ruff/pip_audit/built-in evidence, else candidate venv
        if _is_isolated_tool_argv(argv):
            # Prevent compiled modules in the candidate CWD (e.g. sysconfig.so) from shadowing stdlib or tools.
            env["PYTHONSAFEPATH"] = "1"
            tools_py = os.environ.get(TOOLS_PYTHON) or env.get(TOOLS_PYTHON)
            if tools_py:
                return [tools_py, *argv[1:]]
            if len(argv) >= 3 and argv[1] == ".assurance/verify.py":
                return [sys.executable, *argv[1:]]
        return [os.environ.get(CANDIDATE_PYTHON) or sys.executable, *argv[1:]]
    if os.name == "nt":
        if executable in WINDOWS_WRAPPERS:
            executable = str(project / WINDOWS_WRAPPERS[executable])
        else:
            executable = shutil.which(executable, path=env.get("PATH")) or executable
    return [executable, *argv[1:]]


def start_group(project: Path, argv: list[str], env: dict[str, str], log):
    """Start a server in its own process group so the whole tree can be stopped."""
    kwargs = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
    return subprocess.Popen(resolve_argv(project, argv, env), cwd=project, env=env, stdin=subprocess.DEVNULL,
                            stdout=log, stderr=subprocess.STDOUT, **kwargs, **sandbox_kwargs())


def stop_group(proc):
    if proc is None or proc.poll() is not None:
        return
    if os.name == "nt":
        # proc.kill() would leave npm/node grandchildren listening on the port.
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, check=False)
    else:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=10)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass
