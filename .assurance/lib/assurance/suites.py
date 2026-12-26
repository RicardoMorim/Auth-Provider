"""Test tiers (opt-in with `[tests]`): unit, integration and end-to-end suites as Gate 02 evidence.

Each listed tier needs a command that writes a fresh JUnit report to `{junit}`; the verdict is that
report (enough cases, required names, nothing failed or skipped), not the exit code alone. One tier
may also write a coverage report to `{coverage}` (or into `{coverage_dir}`), which `code_coverage`
judges: total line coverage over the protected `include` globs, and coverage of the changed lines.
"""

import json
from pathlib import Path, PureWindowsPath
import time

from . import code_coverage, mutation
from .evidence_contract import run_evidence_command


TIERS = ("unit", "integration", "e2e")
TIER_KEYS = {"command", "min_cases", "required_tests", "required_prefixes"}
COVERAGE_KEYS = {"tier", "format", "include", "exclude", "min_lines", "min_changed_lines"}
FAMILY = {"fastapi": "python", "python-lib": "python", "ci-platform": "python", "nextjs": "js", "vite-react": "js", "express": "js",
          "spring-boot": "jvm", "jvm": "jvm", "android": "jvm"}
EXAMPLES = {
    "python": {"unit": '["{python}", "-m", "pytest", "tests/unit", "--junitxml={junit}", "--cov", "--cov-report=xml:{coverage}"]',
               "integration": '["{python}", "-m", "pytest", "tests/integration", "--junitxml={junit}"]',
               "e2e": '["{python}", "-m", "pytest", "tests/e2e", "--junitxml={junit}"]'},
    "js": {"unit": '["npx", "--no-install", "vitest", "run", "--reporter=junit", "--outputFile={junit}", "--coverage.enabled", '
                   '"--coverage.reporter=lcov", "--coverage.reportsDirectory={coverage_dir}"]',
           "integration": '["npx", "--no-install", "vitest", "run", "tests/integration", "--reporter=junit", "--outputFile={junit}"]',
           "e2e": '["npx", "--no-install", "playwright", "test", "tests/e2e", "--reporter=junit"]'},
    "jvm": {"unit": '["./gradlew", "test", "jacocoTestReport", "-PjunitXml={junit}", "-PjacocoXml={coverage}"]',
            "integration": '["./gradlew", "integrationTest", "-PjunitXml={junit}"]',
            "e2e": '["./gradlew", "e2eTest", "-PjunitXml={junit}"]'},
}
COVERAGE_TEMPLATE = {"python": ("cobertura", "__PKG_DIR__**"), "js": ("lcov", "src/**"), "jvm": ("jacoco", "src/main/**")}
MUTATION_EXTERNAL_KEYS = {"tier", "report", "score_path", "min_score"}


def _strings(value, name) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(x, str) or not x for x in value):
        raise ValueError(f"{name} must be a list of non-empty strings")
    return value


def _percent(value, name) -> int:
    if type(value) is not int or not 0 <= value <= 100:
        raise ValueError(f"{name} must be a whole percentage 0..100")
    return value


def _tier(raw, name):
    if not isinstance(raw, dict) or set(raw) - TIER_KEYS:
        raise ValueError(f"tests.{name} must be a table with {', '.join(sorted(TIER_KEYS))}")
    command = _strings(raw.get("command", []), f"tests.{name}.command")
    if command and not any("{junit}" in arg for arg in command) and "--reporter=junit" not in command:
        raise ValueError(f"tests.{name}.command must write a JUnit report to {{junit}} (or use --reporter=junit)")
    minimum = raw.get("min_cases", 1)
    if type(minimum) is not int or minimum < 1:
        raise ValueError(f"tests.{name}.min_cases must be positive")
    return {"command": command, "min_cases": minimum,
            "required_tests": _strings(raw.get("required_tests", []), f"tests.{name}.required_tests"),
            "required_prefixes": _strings(raw.get("required_prefixes", []), f"tests.{name}.required_prefixes")}


def _coverage(raw, tiers):
    if not isinstance(raw, dict) or set(raw) - COVERAGE_KEYS:
        raise ValueError(f"tests.coverage accepts {', '.join(sorted(COVERAGE_KEYS))}")
    spec = {"tier": raw.get("tier", "unit"), "format": raw.get("format", ""),
            "include": _strings(raw.get("include", []), "tests.coverage.include"),
            "exclude": _strings(raw.get("exclude", []), "tests.coverage.exclude"),
            "min_lines": _percent(raw.get("min_lines", 80), "tests.coverage.min_lines"),
            "min_changed_lines": _percent(raw.get("min_changed_lines", 90), "tests.coverage.min_changed_lines")}
    if spec["tier"] not in tiers:
        raise ValueError("tests.coverage.tier must be one of the listed tiers")
    command = tiers[spec["tier"]]["command"]
    if command and not any("{coverage}" in arg or "{coverage_dir}" in arg for arg in command):
        raise ValueError(f"tests.{spec['tier']}.command must write the coverage report to {{coverage}} or {{coverage_dir}}")
    if spec["format"] not in code_coverage.FORMATS:
        raise ValueError(f"tests.coverage.format must be one of {', '.join(code_coverage.FORMATS)}")
    if not spec["include"]:
        raise ValueError("tests.coverage.include must name the sources whose coverage is required")
    return spec


def _mutation_external(raw, tiers):
    """`[tests.mutation_external]`: an external mutation tool's fresh JSON score (Stryker, PIT reports).

    The tier command runs the tool; this gate judges only the report it wrote this run — a score at
    `score_path` (dotted, list indices allowed) against the protected `min_score` floor. Exit codes
    alone prove nothing, exactly as with JUnit and coverage evidence.
    """
    if not isinstance(raw, dict) or set(raw) - MUTATION_EXTERNAL_KEYS:
        raise ValueError(f"tests.mutation_external accepts {', '.join(sorted(MUTATION_EXTERNAL_KEYS))}")
    tier = raw.get("tier", "unit")
    if not isinstance(tier, str) or tier not in tiers:
        raise ValueError("tests.mutation_external.tier must be one of the listed tiers")
    report = raw.get("report", "")
    if (not isinstance(report, str) or not report or report.startswith(("/", "\\")) or PureWindowsPath(report).drive
            or "\\" in report or ".." in Path(report).parts or any(c in report for c in "*?[")):
        raise ValueError("tests.mutation_external.report must be a plain project-relative file path")
    score_path = raw.get("score_path", "")
    parts = score_path.split(".") if isinstance(score_path, str) else []
    if not parts or any(not (part.isidentifier() or part.isdigit()) for part in parts):
        raise ValueError("tests.mutation_external.score_path must be a dotted JSON path")
    return {"tier": tier, "report": report, "score_path": score_path,
            "min_score": _percent(raw.get("min_score", 80), "tests.mutation_external.min_score")}


def _score_at(data, score_path: str):
    current = data
    for part in score_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
    if type(current) is bool or not isinstance(current, (int, float)):
        return None
    return current * 100 if 0 <= current <= 1 else current if 1 < current <= 100 else None


def _external_mutation_check(project: Path, spec: dict, tier_result, started: float) -> dict:
    name = "mutation:external"
    def failed(detail: str) -> dict:
        return {"name": name, "gate": "02", "status": "failed", "detail": detail}
    if tier_result is None or tier_result["status"] != "passed":
        return failed(f"tests:{spec['tier']} did not pass, so its mutation score proves nothing")
    path = project / spec["report"]
    if not path.is_file():
        return failed(f"no mutation report: the tier wrote no {spec['report']}")
    try:
        if path.stat().st_mtime < started - 1:
            return failed("mutation report predates this run's test command")
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return failed(f"mutation report could not be read as JSON: {type(exc).__name__}")
    score = _score_at(data, spec["score_path"])
    if score is None:
        return failed(f"mutation report has no numeric score at {spec['score_path']}")
    if score < spec["min_score"]:
        return failed(f"external mutation score {score:.1f}% is below the protected floor {spec['min_score']}%")
    return {"name": name, "gate": "02", "status": "passed",
            "detail": f"external mutation score {score:.1f}% >= {spec['min_score']}% ({spec['report']})"}


def parse(data: dict):
    """The validated `[tests]` table, or None when no tier is enforced."""
    raw = data.get("tests")
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) - {"tiers", "coverage", "mutation", "mutation_external", *TIERS}:
        raise ValueError(f"tests accepts tiers, coverage, mutation, mutation_external and the tier tables {', '.join(TIERS)}")
    names = _strings(raw.get("tiers", []), "tests.tiers")
    if not names or len(set(names)) != len(names) or set(names) - set(TIERS):
        raise ValueError(f"tests.tiers must list distinct tiers from {', '.join(TIERS)}")
    missing = [name for name in names if name not in raw]
    if missing:
        raise ValueError(f"Missing [tests.{missing[0]}] table for a listed tier")
    tiers = {name: _tier(raw[name], name) for name in names}
    coverage = _coverage(raw["coverage"], tiers) if "coverage" in raw else None
    changed_lines_mutated = mutation.parse(raw["mutation"], tiers, coverage) if "mutation" in raw else None
    external = _mutation_external(raw["mutation_external"], tiers) if "mutation_external" in raw else None
    return {"tiers": tiers, "coverage": coverage, "mutation": changed_lines_mutated, "mutation_external": external}


def template_lines(profile: str, enabled: bool) -> list[str]:
    """The `[tests]` block `default_text` writes: active with `init --tests`, else commented."""
    family = FAMILY.get(profile)
    head = ["", "# Test tiers (Gate 02): each command writes a fresh JUnit report to {junit}; an empty command fails.",
            "# Coverage is read from the report the coverage tier writes to {coverage} (or into {coverage_dir}):",
            "# every `include` source must be in it, and the lines this change touched must be covered (TDD evidence)."]
    if not family:
        return head + ["# Not available for this profile."]
    fmt, include = COVERAGE_TEMPLATE[family]
    lines = ["[tests]", f"tiers = {_list(TIERS)}"]
    for tier in TIERS:
        lines += ["", f"[tests.{tier}]", f"# e.g. {EXAMPLES[family][tier]}", "command = []", "min_cases = 1"]
    lines += ["", "[tests.coverage]", 'tier = "unit"', f'format = "{fmt}"', f'include = ["{include}"]', "exclude = []",
              "min_lines = 80", "min_changed_lines = 90"]
    block = ["", *mutation.template_lines()] if family == "python" else []
    return head + (lines if enabled else ["# " + line if line else "#" for line in lines]) + block


def _list(values) -> str:
    return "[" + ", ".join(f'"{value}"' for value in values) + "]"


def _coverage_inspector(project: Path, spec, box: dict):
    """Reads the coverage report before the fresh directory is removed; the verdict comes later."""
    def inspect(paths, started):
        path = paths["coverage"]
        if not path.is_file() or not path.stat().st_size:
            box["error"] = f"no coverage report: the coverage tier wrote no {path.name}"
        elif path.stat().st_mtime < started - 1:
            box["error"] = "no coverage report from this run: the report is older than the test command"
        else:
            try:
                box["report"] = code_coverage.parse(path.read_text(encoding="utf-8", errors="replace"), spec["format"], project)
            except ValueError as exc:
                box["error"] = str(exc)
        return ""
    return inspect


def _coverage_checks(project: Path, config, spec, box, base) -> list[dict]:
    if "report" in box:
        try:
            errors = code_coverage.evaluate(project, config, spec, box["report"], base)
        except (OSError, ValueError) as exc:
            errors = (str(exc),) * 2
    else:
        errors = (box.get("error") or f"no coverage report: tests:{spec['tier']} did not pass",) * 2
    return [{"name": name, "gate": "02", "status": "failed" if error else "passed", "detail": error}
            for name, error in zip(("coverage:lines", "coverage:changed-lines"), errors, strict=True)]


def run(project: Path, config, *, base: Path | None = None) -> list[dict]:
    """Gate 02 `tests:<tier>` checks, then `coverage:lines` and `coverage:changed-lines`."""
    spec = config.tests
    if spec is None:
        return []
    started = time.time()
    coverage, box, results = spec["coverage"], {}, []
    for name, tier in spec["tiers"].items():
        contract = {"kind": "junit", **{key: tier[key] for key in ("min_cases", "required_tests", "required_prefixes")}}
        kwargs = {}
        if coverage is not None and coverage["tier"] == name:
            kwargs = {"outputs": {"coverage": code_coverage.REPORT_NAMES[coverage["format"]], "coverage_dir": "."},
                      "inspect": _coverage_inspector(project, coverage, box)}
        results.append(run_evidence_command(project, f"tests:{name}", tier["command"], contract,
                                            config.command_timeout, **kwargs))
    if coverage is not None:
        results += _coverage_checks(project, config, coverage, box, base)
    if spec["mutation"] is not None:
        tier_result = next((item for item in results if item["name"] == f"tests:{spec['mutation']['tier']}"), None)
        results.append(mutation.check(project, config, spec, box, tier_result, base))
    external = spec.get("mutation_external")
    if external is not None:
        tier_result = next((item for item in results if item["name"] == f"tests:{external['tier']}"), None)
        results.append(_external_mutation_check(project, external, tier_result, started))
    return results


def protect(spec) -> list[str]:
    """Gate 00 entries enforced coverage relies on: the tool settings that could omit files or lines."""
    return list(code_coverage.PROTECT) if spec is not None and spec["coverage"] is not None else []


def issues(config) -> list[str]:
    """`doctor`: the listed tiers that have no command yet."""
    if config.tests is None:
        return []
    return [f"Missing {name} test command" for name, tier in config.tests["tiers"].items() if not tier["command"]]
