"""Gate 01 source rules: banned APIs are verdicts, signals are advisory.

The scan fails closed: an unreadable eligible file is an error, never a skip.
Only the protected trusted boundary may touch banned sinks.
"""

from dataclasses import asdict, dataclass, replace
from fnmatch import fnmatchcase
from hashlib import sha256
from pathlib import Path
import os
import re
import sys

from .catalog import (BANNED, MIGRATED_JVM_RULE_IDS, MIGRATED_PYTHON_RULE_IDS, REMEDIATION, RULES, SECRET_RULES,
                      TREE_RULES, category_for, rule_for_id, rules_for)
from .js_ast import (COMPONENT_SUFFIXES as JS_COMPONENT_SUFFIXES, SUFFIXES as JS_AST_SUFFIXES, JsParserError, analyse_project,
                     detect as detect_js, embedded_script)
from .jvm_ast import JvmParserError, detect as detect_jvm
from .python_ast import PythonSyntaxError, detect as detect_python
from .secrets import redact


# XML is only read for the Android files that carry security settings, never every resource file.
SOURCE_SUFFIXES = ({suffix for rule in RULES for suffix in rule.languages} | {".py"}) - {".xml"}
REVIEW_NAMES = {"Dockerfile", "package.json", "pom.xml", "build.gradle", "build.gradle.kts", "requirements.txt", "pyproject.toml",
                "AndroidManifest.xml", "network_security_config.xml"}
# Dependency, VCS and tool caches only; everything else is excluded by protected policy globs.
SKIP_DIRS = {".git", ".assurance", "node_modules", ".venv", "venv", "__pycache__", ".next", ".nuxt", ".svelte-kit", ".turbo", ".gradle"}
MAX_FILE_BYTES = 256_000
MAX_FILES = 5000
JS_ESCAPE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})")
JS_LIKE = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro"}


class ScanError(ValueError):
    pass


@dataclass(frozen=True)
class Finding:
    id: str
    category: str
    path: str
    line: int
    message: str
    kind: str = "signal"
    origin: str = "static"
    evidence: str = ""
    line_sha256: str = ""
    end_line: int | None = None
    remediation: dict | None = None
    probe: dict | None = None  # judge candidates only: one safe replayable request, see validate.py

    def as_dict(self):
        return asdict(self)


def matches(rel: str, pattern: str) -> bool:
    """Glob on a POSIX relative path; `**/` also matches at the top level."""
    return fnmatchcase(rel, pattern) or (pattern.startswith("**/") and fnmatchcase(rel, pattern[3:]))


def line_digest(line: str) -> str:
    return sha256(line.strip().encode("utf-8")).hexdigest()


def _finding(rule_id: str, rel: str, source: str, *, profile: str, line: int, end_line: int, start: int, end: int) -> Finding:
    rule = rule_for_id(rule_id)
    lines = source.splitlines()
    evidence = redact(source.encode("utf-8")[start:end].decode("utf-8").strip())[:180]
    digest_line = lines[line - 1] if line <= len(lines) else ""
    return Finding(rule.id, category_for(rule, profile), rel, line, rule.message, rule.kind, evidence=evidence,
                   line_sha256=line_digest(digest_line), end_line=end_line, remediation=REMEDIATION.get(rule_id))


def _eligible(path: Path, rel: str, source_xml: bool) -> bool:
    if path.suffix.lower() in SOURCE_SUFFIXES or path.name in REVIEW_NAMES:
        return True
    # Android resources and manifests (tools:ignore) live under src/; build-level XML such as
    # gradle/verification-metadata.xml is protected by Gate 00 instead.
    return source_xml and path.suffix.lower() == ".xml" and "/src/" in f"/{rel}"


def source_files(project: Path, exclude=(), *, source_xml=False):
    count = 0
    for root, dirs, files in os.walk(project, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(root) / d).is_symlink())
        for name in sorted(files):
            path = Path(root) / name
            rel = path.relative_to(project).as_posix()
            if path.is_symlink() or not _eligible(path, rel, source_xml):
                continue
            if any(matches(rel, pattern) for pattern in exclude):
                continue
            if path.stat().st_size > MAX_FILE_BYTES:
                raise ScanError(f"Eligible source file exceeds {MAX_FILE_BYTES} bytes: {rel}")
            count += 1
            if count > MAX_FILES:
                raise ScanError(f"Source limit exceeded ({MAX_FILES}); narrow the project")
            yield path


def read_source(path: Path, project: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ScanError(f"Eligible source is not valid UTF-8 and cannot be verified: {path.relative_to(project).as_posix()}") from exc


def _normalize(text: str, suffix: str) -> str:
    """Decode JS identifier escapes so `\\u0069nnerHTML` cannot hide a sink."""
    if suffix not in JS_LIKE:
        return text
    return JS_ESCAPE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), text)


def _project_js_imports(project: Path, exclude, aliases) -> dict:
    """Per JS/TS file, the string constants it imports from other project files (see js_ast.analyse_project)."""
    sources = {path.relative_to(project).as_posix(): read_source(path, project) for path in source_files(project, exclude)
               if path.suffix.lower() in JS_AST_SUFFIXES}
    try:
        return analyse_project(sources, aliases)
    except JsParserError as exc:
        raise ScanError(str(exc)) from exc


def _js_ast_findings(rel: str, source: str, suffix: str, profile: str, in_boundary: bool, present: set,
                     imports: dict | None = None) -> list[Finding]:
    """Detections the regex layer did not report for the same rule and line. The regex verdict is never replaced."""
    found = []
    component = suffix in JS_COMPONENT_SUFFIXES
    code, parse_as = (embedded_script(source, suffix), ".ts") if component else (source, suffix)
    for detection in detect_js(code, suffix=parse_as, imports=imports):
        rule = rule_for_id(detection.rule_id)
        applies = suffix in rule.languages and (not rule.profiles or profile in rule.profiles)
        if not applies or (rule.kind == BANNED and in_boundary) or (rule.id, detection.line) in present:
            continue
        present.add((rule.id, detection.line))
        finding = _finding(rule.id, rel, source, profile=profile, line=detection.line, end_line=detection.end_line,
                           start=detection.start, end=detection.end)
        found.append(replace(finding, message=f"{finding.message} ({detection.detail or 'found by the JS AST layer'})"))
    return found


def _js_layer(rel: str, source: str, suffix: str, profile: str, in_boundary: bool, regex_findings: list, imports) -> list[Finding]:
    """What the AST layer adds to a JS/TS (or .vue, .svelte, .astro) file; a parser problem fails the scan."""
    if suffix not in JS_AST_SUFFIXES and suffix not in JS_COMPONENT_SUFFIXES:
        return []
    try:
        return _js_ast_findings(rel, source, suffix, profile, in_boundary, {(f.id, f.line) for f in regex_findings}, imports)
    except JsParserError as exc:
        raise ScanError(str(exc)) from exc


def _ast_detections(rel: str, source: str, suffix: str, profile: str, in_boundary: bool):
    """Parser findings for migrated rules; (migrated ids, findings). Raises ScanError on unreadable code."""
    try:
        if suffix == ".py" and profile in PYTHON_PROFILES:
            return MIGRATED_PYTHON_RULE_IDS, [_ast_finding(found.rule_id, rel, source, profile, found, in_boundary)
                                              for found in detect_python(source, path=rel)]
        if suffix in {".java", ".kt"} and profile == "spring-boot":
            return MIGRATED_JVM_RULE_IDS, [_ast_finding(found.rule_id, rel, source, profile, found, in_boundary)
                                           for found in detect_jvm(source, suffix=suffix, path=rel)]
    except (PythonSyntaxError, JvmParserError) as exc:
        raise ScanError(str(exc)) from exc
    return set(), []


def _ast_finding(rule_id: str, rel: str, source: str, profile: str, found, in_boundary: bool):
    rule = rule_for_id(rule_id)
    if rule.kind == BANNED and in_boundary:
        return None
    return _finding(found.rule_id, rel, source, profile=profile, line=found.line, end_line=found.end_line,
                    start=found.start, end=found.end)


def _regex_findings(rel: str, source: str, suffix: str, profile: str, name: str, in_boundary: bool, migrated: set) -> list:
    """Line-regex findings for one file."""
    found = []
    for number, line in enumerate(_normalize(source, suffix).splitlines(), 1):
        for rule, pattern in rules_for(suffix, profile, name):
            if rule.id in migrated or (rule.kind == BANNED and in_boundary) or not pattern.search(line):
                continue
            found.append(Finding(rule.id, category_for(rule, profile), rel, number, rule.message, rule.kind,
                                 evidence=redact(line.strip())[:180], line_sha256=line_digest(line)))
    return found


def _scan_one(path: Path, rel: str, source: str, suffix: str, profile: str, in_boundary: bool,
              js_ast: bool, js_import) -> list:
    migrated, ast_found = _ast_detections(rel, source, suffix, profile, in_boundary)
    file_findings = [f for f in ast_found if f is not None]
    file_findings += _regex_findings(rel, source, suffix, profile, path.name, in_boundary, migrated)
    if js_ast:
        file_findings += _js_layer(rel, source, suffix, profile, in_boundary, file_findings, js_import)
    return file_findings


def scan(project: Path, *, exclude=(), trusted_boundary=(), profile="", js_ast=False, js_aliases=None):
    findings = []
    js_imports = _project_js_imports(project, exclude, js_aliases or {}) if js_ast else {}
    for path in source_files(project, exclude, source_xml=profile == "android"):
        rel = path.relative_to(project).as_posix()
        suffix = path.suffix.lower()
        in_boundary = any(matches(rel, pattern) for pattern in trusted_boundary)
        source = read_source(path, project)
        findings += _scan_one(path, rel, source, suffix, profile, in_boundary, js_ast, js_imports.get(rel))
    return findings


def scan_extra(project: Path, controls: dict[str, dict], *, exclude=()):
    patterns = {name: re.compile(spec["pattern"]) for name, spec in controls.items() if spec["pattern"]}
    findings = []
    if not patterns:
        return findings
    for path in source_files(project, exclude):
        rel = path.relative_to(project).as_posix()
        for number, line in enumerate(read_source(path, project).splitlines(), 1):
            for name, pattern in patterns.items():
                extensions = controls[name]["extensions"]
                if (not extensions or path.suffix.lower() in extensions) and pattern.search(line):
                    findings.append(Finding(name, name, rel, number, controls[name]["description"], BANNED,
                                            evidence=redact(line.strip())[:180], line_sha256=line_digest(line)))
    return findings


# --- File-tree integrity: what the line scan cannot read must not silently bypass it. ---------------

# Tool caches whose content is never imported by the reviewed code in protected CI.
TREE_SKIP = {".git", ".venv", "venv", ".gradle", ".next", ".nuxt", ".svelte-kit", ".turbo"}
# Harness tooling the protected Python suites import; stdlib `test` is a common project directory name.
PY_HARNESS_MODULES = {"fastapi", "starlette", "httpx", "httpcore", "anyio", "sniffio", "h11", "pytest", "_pytest", "pluggy",
                      "iniconfig", "pydantic", "pydantic_core", "uvicorn", "ruff", "pip_audit", "sitecustomize",
                      "usercustomize", "typing_extensions"}
PYTHON_PROFILES = ("fastapi", "python-lib", "ci-platform")  # Python parsed with `ast`, and checked for modules that shadow the harness
PY_SHADOW_NAMES = (set(sys.stdlib_module_names) | PY_HARNESS_MODULES) - {"test", "this", "antigravity"}
PYC_UNCHECKED = 0b01  # PEP 552 flags: bit 0 hash-based, bit 1 check_source
PYC_CHECK_SOURCE = 0b10
_TREE = {rule.id: rule for rule in TREE_RULES}
_SECRET = {rule.id: rule for rule in SECRET_RULES}


def _tree_finding(rule_id: str, rel: str, profile: str, subject: str, evidence: str = "", rules=_TREE):
    rule = rules[rule_id]
    return Finding(rule.id, category_for(rule, profile), rel, 1, rule.message, rule.kind,
                   evidence=redact(evidence)[:180], line_sha256=line_digest(subject))


def loads_without_source(path: Path) -> bool:
    """True for bytecode Python would execute without comparing it to a reviewed .py file."""
    if path.parent.name != "__pycache__":
        return True  # a sourceless .pyc next to the package is imported directly
    try:
        with path.open("rb") as handle:
            header = handle.read(16)
    except OSError:
        return True
    if len(header) < 16:
        return False  # truncated: the import system rejects it and compiles the source instead
    flags = int.from_bytes(header[4:8], "little")
    return bool(flags & PYC_UNCHECKED) and not flags & PYC_CHECK_SOURCE


def _shadowing(project: Path, profile: str):
    """Top-level (and tests/) modules that shadow what the protected suites import via sys.path[0]."""
    if profile not in PYTHON_PROFILES:
        return
    for directory in (project, project / "tests"):
        if not directory.is_dir():
            continue
        for entry in sorted(directory.iterdir()):
            name = entry.stem if entry.suffix == ".py" else entry.name
            is_module = (entry.is_file() and entry.suffix == ".py") or (entry.is_dir() and (entry / "__init__.py").is_file())
            if is_module and name in PY_SHADOW_NAMES:
                rel = entry.relative_to(project).as_posix()
                yield _tree_finding("PY.SHADOW_MODULE", rel, profile, rel, name)


def tree_findings(project: Path, *, exclude=(), profile="", fresh_checkout=False):
    """Symlinks, loadable bytecode and vendored node_modules: Gate 01 findings that need no file content.

    fresh_checkout (protected CI preflight, before any install) also rejects every committed
    node_modules directory and every .pyc, since none of them can come from anything but the PR.
    """
    findings = []
    for root, dirs, files in os.walk(project, followlinks=False):
        here = Path(root)
        keep = []
        for name in sorted(dirs):
            path = here / name
            rel = path.relative_to(project).as_posix()
            if name in TREE_SKIP:
                continue
            if path.is_symlink():
                if not any(matches(rel, pattern) for pattern in exclude):
                    findings.append(_tree_finding("INTEGRITY.SYMLINK", rel, profile, os.readlink(path), f"-> {os.readlink(path)}"))
                continue
            if name == "node_modules":
                nested = here != project
                if fresh_checkout or (nested and not (here / "package.json").is_file()):
                    findings.append(_tree_finding("INTEGRITY.VENDORED_DEPS", rel, profile, rel))
                continue
            keep.append(name)
        dirs[:] = keep
        for name in sorted(files):
            path = here / name
            rel = path.relative_to(project).as_posix()
            if path.is_symlink():
                if not any(matches(rel, pattern) for pattern in exclude):
                    findings.append(_tree_finding("INTEGRITY.SYMLINK", rel, profile, os.readlink(path), f"-> {os.readlink(path)}"))
            elif name.endswith(".pyc") and (fresh_checkout or loads_without_source(path)):
                findings.append(_tree_finding("INTEGRITY.OPAQUE_CODE", rel, profile, rel))
    findings += _shadowing(project, profile)
    return findings


# --- Secrets and leaks ------------------------------------------------------------------------------

SECRET_MAX_BYTES = 5_000_000
ENV_TEMPLATES = {"example", "sample", "template", "dist", "defaults", "schema"}
KEY_FILE_SUFFIXES = {".p12", ".pfx", ".jks", ".keystore", ".bks"}
KEY_FILE_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
SECRET_DEFAULT_EXCLUDE = ["dist/**", "build/**", "out/**", "target/**", "coverage/**", "**/build/**"]


def _is_env_file(name: str) -> bool:
    if name != ".env" and not name.startswith(".env."):
        return False
    return name.rpartition(".")[2].lower() not in ENV_TEMPLATES or name == ".env"


def scan_secrets(project: Path, *, exclude=(), profile="", fresh_checkout=False):
    """Every text file, including configs, lockfiles and tests: a leaked credential is a leak anywhere.

    Local .env files are ignored outside a fresh checkout (they are where local secrets belong); in
    protected CI preflight a committed one is a finding and is scanned like any other file.
    """
    patterns = [(rule, re.compile(rule.pattern)) for rule in SECRET_RULES if rule.pattern]
    findings = []
    for root, dirs, files in os.walk(project, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(root) / d).is_symlink())
        for name in sorted(files):
            path = Path(root) / name
            rel = path.relative_to(project).as_posix()
            if path.is_symlink() or any(matches(rel, pattern) for pattern in exclude):
                continue
            if _is_env_file(name):
                if not fresh_checkout:
                    continue
                findings.append(_tree_finding("SECRET.ENV_FILE", rel, profile, rel, rules=_SECRET))
            if path.suffix.lower() in KEY_FILE_SUFFIXES or name in KEY_FILE_NAMES:
                findings.append(_tree_finding("SECRET.PRIVATE_KEY", rel, profile, rel, rules=_SECRET))
                continue
            with path.open("rb") as handle:
                if b"\0" in handle.read(8192):
                    continue  # binary (images, archives); key stores are caught by name above
            if path.stat().st_size > SECRET_MAX_BYTES:
                raise ScanError(f"Text file exceeds {SECRET_MAX_BYTES} bytes and cannot be scanned for secrets: {rel}. "
                                "Exclude it in the protected [secrets] policy after review")
            data = path.read_bytes()
            for number, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
                for rule, pattern in patterns:
                    if pattern.search(line):
                        findings.append(Finding(rule.id, category_for(rule, profile), rel, number, rule.message, rule.kind,
                                                evidence=redact(line.strip())[:180], line_sha256=line_digest(line)))
    return findings
