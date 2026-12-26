"""Code coverage as evidence: which source lines this run's tests executed (Cobertura, lcov or JaCoCo).

Not to be confused with `coverage.py`, the per-category map of which security controls are automated.
The verdict is computed by the harness from the report, never taken from the tool's own threshold:
- the report must come from this run (a fresh harness-created path, see `suites`);
- every source matched by `include` must appear in it, so an omit pattern cannot hide untested code;
- the changed lines (against the protected base, or the last commit locally) must be covered too. That
  is the enforceable part of TDD: code arrives with the tests that execute it. Test-first order itself
  cannot be proven from a diff.
"""

import difflib
from pathlib import Path
import re
import subprocess
from . import xml_safe

from .static import matches, read_source, source_files


FORMATS = ("cobertura", "lcov", "jacoco")
REPORT_NAMES = {"cobertura": "coverage.xml", "lcov": "lcov.info", "jacoco": "jacoco.xml"}
SHOWN = 15
# In-source exclusions: coverage.py pragmas, istanbul/c8/v8/node comments, and the annotations JaCoCo
# filters (any annotation whose simple name contains "Generated"). An excluded line leaves the report,
# so a changed line could not fail the changed-line check.
SUPPRESSION = re.compile(r"#\s*pragma:\s*no\s*cover|(?://|/\*)\s*(?:istanbul|c8|v8|node:coverage)\s+(?:ignore|disable)"
                         r"|@(?:[\w.]*\.)?\w*Generated\w*\b")
# Tool configuration that can drop files or lines from a report; protected while coverage is enforced.
PROTECT = [".coveragerc", "pyproject.toml#tool.coverage", "pyproject.toml#tool.pytest", "pytest.ini", "setup.cfg", "tox.ini",
           "vitest.config.*", "vitest.workspace.*", "jest.config.*", ".c8rc", ".c8rc.json", ".nycrc", ".nycrc.json",
           "package.json#jest", "package.json#c8", "package.json#nyc"]


def _relative(name: str, project: Path, roots=()) -> str:
    path = Path(name)
    for candidate in ([path] if path.is_absolute() else [Path(root) / path for root in roots] + [project / path]):
        try:
            return candidate.resolve().relative_to(project.resolve()).as_posix()
        except (ValueError, OSError):
            continue
    return path.as_posix()


def _cobertura(text: str, project: Path):
    root = xml_safe.fromstring(text)
    roots = [source.text.strip() for source in root.iter("source") if source.text and source.text.strip()]
    report = {}
    for cls in root.iter("class"):
        lines = report.setdefault(_relative(cls.get("filename", ""), project, roots), {})
        for line in cls.iter("line"):
            number = int(line.get("number", "0"))
            lines[number] = max(lines.get(number, 0), int(line.get("hits", "0")))
    return report


def _lcov(text: str, project: Path):
    report, current = {}, None
    for raw in text.splitlines():
        if raw.startswith("SF:"):
            current = report.setdefault(_relative(raw[3:].strip(), project), {})
        elif raw.startswith("DA:") and current is not None:
            number, hits = raw[3:].split(",")[:2]
            current[int(number)] = max(current.get(int(number), 0), int(hits))
        elif raw.strip() == "end_of_record":
            current = None
    return report


def _jacoco(text: str, _project: Path):
    root = xml_safe.fromstring(text)
    report = {}
    for package in root.iter("package"):
        for source in package.iter("sourcefile"):
            lines = report.setdefault(f"{package.get('name', '')}/{source.get('name', '')}".lstrip("/"), {})
            for line in source.iter("line"):
                lines[int(line.get("nr", "0"))] = int(line.get("ci", "0"))
    return report


def parse(text: str, fmt: str, project: Path) -> dict[str, dict[int, int]]:
    """{source path: {line: hits}}; JaCoCo paths are package-relative and matched by suffix."""
    try:
        return {"cobertura": _cobertura, "lcov": _lcov, "jacoco": _jacoco}[fmt](text, project)
    except (xml_safe.ParseError, ValueError) as exc:
        raise ValueError(f"unreadable {fmt} coverage report: {exc}") from exc


def lines_for(rel: str, report) -> dict[int, int] | None:
    if rel in report:
        return report[rel]
    return next((lines for name, lines in report.items() if rel.endswith("/" + name)), None)


def changed_lines(old: str | None, new: str) -> set[int]:
    """1-based line numbers in `new` that were inserted or replaced; everything when there is no base."""
    new_lines = new.splitlines()
    if old is None:
        return set(range(1, len(new_lines) + 1))
    matcher = difflib.SequenceMatcher(a=old.splitlines(), b=new_lines, autojunk=False)
    return {n + 1 for tag, _, _, j1, j2 in matcher.get_opcodes() if tag in ("replace", "insert") for n in range(j1, j2)}


def _git_head(project: Path, rel: str) -> str | None:
    if not (project / ".git").exists():
        return None
    try:
        # `git show` runs no hooks; core.fsmonitor is the one repository setting that could start a program here.
        shown = subprocess.run(["git", "-c", "core.fsmonitor=false", "show", f"HEAD:{rel}"], cwd=project,
                               capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return shown.stdout.decode("utf-8", "replace") if shown.returncode == 0 else None


def base_source(project: Path, rel: str, base: Path | None) -> str | None:
    """The file before this change: the protected base checkout in CI, the last commit locally."""
    if base is not None:
        path = base / rel
        return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else None
    return _git_head(project, rel)


def required_sources(project: Path, config, spec) -> list[str]:
    rels = (p.relative_to(project).as_posix() for p in source_files(project, config.exclude))
    return [rel for rel in rels if any(matches(rel, glob) for glob in spec["include"])
            and not any(matches(rel, glob) for glob in spec["exclude"])]


def _shown(items) -> str:
    return ", ".join(items[:SHOWN]) + (f", ... {len(items) - SHOWN} more" if len(items) > SHOWN else "")


def _changed(project: Path, measured, base):
    changed, uncovered = 0, []
    for rel, lines in measured.items():
        touched = changed_lines(base_source(project, rel, base), read_source(project / rel, project))
        for number in sorted(touched & set(lines)):
            changed += 1
            if lines[number] <= 0:
                uncovered.append(f"{rel}:{number}")
    return changed, uncovered


def evaluate(project: Path, config, spec, report, base: Path | None) -> tuple[str, str]:
    """(line coverage error, changed-line coverage error); "" means the evidence holds."""
    files = required_sources(project, config, spec)
    if not files:
        return ("no source matches tests.coverage.include; the gate would be vacuous",) * 2
    measured = {rel: lines_for(rel, report) for rel in files}
    missing = [rel for rel, lines in measured.items() if lines is None]
    if missing:
        error = f"{len(missing)} source(s) missing from the coverage report: {_shown(missing)}"
        return error, error
    suppressed = [f"{rel}:{n}" for rel in files
                  for n, line in enumerate(read_source(project / rel, project).splitlines(), 1) if SUPPRESSION.search(line)]
    if suppressed:
        error = (f"{len(suppressed)} in-source coverage exclusion(s); test the code or change the protected "
                 f"include/exclude: {_shown(suppressed)}")
        return error, error
    executable = sum(len(lines) for lines in measured.values())
    if not executable:
        return ("the coverage report has no executable lines for the included sources; the gate would be vacuous",) * 2
    covered = sum(1 for lines in measured.values() for hits in lines.values() if hits > 0)
    percent = 100.0 * covered / executable
    total_error = "" if percent >= spec["min_lines"] else \
        f"line coverage {percent:.1f}% of {executable} line(s), need {spec['min_lines']}%"
    changed, uncovered = _changed(project, measured, base)
    changed_percent = 100.0 * (changed - len(uncovered)) / changed if changed else 100.0
    changed_error = "" if changed_percent >= spec["min_changed_lines"] else (
        f"changed-line coverage {changed_percent:.1f}% of {changed} line(s), need {spec['min_changed_lines']}%; "
        f"write the test that executes: {_shown(uncovered)}")
    return total_error, changed_error
