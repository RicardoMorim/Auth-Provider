"""python-lib profile: Python libraries and CLIs (no web runtime), holding the same Ruff security floor as FastAPI.

What this profile adds over `http-api`/`fastapi`: no server to probe, so Gate 03 does not apply, and the categories
that need a network surface (A01, A02, A07) are waived by name in the reviewed policy instead of failing forever.
The pinned tooling is installed by `harden` into `requirements-assurance.txt`, like the FastAPI profile.
"""

from pathlib import Path
import re
import subprocess

from .fastapi import TOOL_VERSIONS as FASTAPI_TOOL_VERSIONS
from .process import child_env, resolve_argv
from .secrets import redact

TOOL_VERSIONS = {name: FASTAPI_TOOL_VERSIONS[name] for name in ("ruff", "pip-audit")}
# Requirements files audited by the ci-platform built-in A03 evidence check.
AUDIT_FILES = ("requirements-assurance.txt", "requirements.txt", "requirements-dev.lock")
# Top-level directories that are never the package under test.
NOT_PACKAGES = {"tests", "test", "docs", "doc", "examples", "scripts", "ci", "build", "dist", "benchmarks"}
PACKAGE_PATH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*")


def evidence_python_audit(project: Path, config) -> str:
    """A03 floor for ci-platform: run pip_audit over protected tool pins AND app/dev requirements files."""
    files = [name for name in AUDIT_FILES if (project / name).is_file()]
    if not files:
        return "no Python requirements file found to audit (" + ", ".join(AUDIT_FILES) + ")"
    env = child_env()
    for name in files:
        argv = resolve_argv(project, ["{python}", "-m", "pip_audit", "--strict", "-r", name], env)
        try:
            completed = subprocess.run(argv, cwd=project, env=env, encoding="utf-8", errors="replace",
                                       capture_output=True, timeout=config.command_timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"pip_audit failed on {name}: {type(exc).__name__}"
        if completed.returncode != 0:
            detail = redact((completed.stdout + completed.stderr).strip()[-1000:])
            return f"pip_audit failed on {name}: {detail or f'exit {completed.returncode}'}"
    return ""


EVIDENCE = {"python-audit": evidence_python_audit}


def _has_package(directory: Path) -> bool:
    return any(child.is_dir() and (child / "__init__.py").is_file() for child in directory.iterdir())


def _packages(project: Path) -> list[str]:
    """Directories that hold an importable package: `src/<pkg>`, else `<pkg>` at the top level."""
    src = project / "src"
    root = src if src.is_dir() and _has_package(src) else project
    return sorted(child.relative_to(project).as_posix() for child in root.iterdir()
                  if child.is_dir() and (child / "__init__.py").is_file() and child.name not in NOT_PACKAGES
                  and not child.name.startswith((".", "_")))


def package_dir(project: Path, explicit: str | None = None) -> str:
    """The package directory as a glob prefix, e.g. `src/mylib/`. `--package` overrides detection."""
    if explicit:
        relative = explicit.strip("/")
        if not PACKAGE_PATH.fullmatch(relative) or ".." in relative.split("/") or not (project / relative).is_dir():
            raise ValueError(f"--package must name a directory inside the project: {explicit}")
        return relative + "/"
    found = _packages(project)
    if len(found) != 1:
        raise ValueError("Could not pick the Python package to cover: " + (", ".join(found) if found else "none found")
                         + "; pass --package <directory>, e.g. src/mylib")
    return found[0] + "/"
