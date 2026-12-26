"""Code quality gates (opt-in with `[quality] stacks`): likely bugs, dead code and complexity budgets.

Quality checks follow the same rules as the security gates. The tool and its configuration are pinned
and protected by Gate 00, and the verdict is the tool's own report, never an exit code alone:
- ESLint (js, ts, react, nextjs) must list every eligible source file in its JSON report, so an
  ignore pattern or a narrowed tsconfig cannot make it pass vacuously. Inline config is off.
- PMD (java) and detekt (kotlin) are standalone CLIs pinned by SHA-256 and run by the harness on
  the source files it selects, so a build script (PR-controlled) cannot skip or reconfigure them.
  This works the same with or without Spring Boot, with Gradle or Maven, and on Android.
  NOPMD comments are disabled, and a PMD/detekt @Suppress fails the gate.
- Ruff (python) runs in isolated mode with `# noqa` ignored.
A finding is fixed in the code, or the protected configuration is changed in a human-reviewed PR.
"""

from fnmatch import fnmatchcase
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
from urllib.request import urlopen
from . import xml_safe
import zipfile

from .process import candidate_tempdir, child_env, resolve_argv, sandbox_kwargs
from .static import ScanError, source_files


STACKS = {
    "js": "JavaScript: ESLint core rules for likely bugs and complexity",
    "ts": "TypeScript: typescript-eslint type-aware rules (floating promises, any, exhaustive switches)",
    "react": "React: rules of hooks and exhaustive effect dependencies",
    "nextjs": "Next.js: @next/eslint-plugin-next core web vitals",
    "java": "Java (PMD), with or without Spring Boot, Gradle or Maven, Android included",
    "kotlin": "Kotlin (detekt), with or without Spring Boot, Gradle or Maven, Android included",
    "python": "Python (Ruff: pyflakes, bugbear, complexity)",
}
PROFILE_STACKS = {
    "nextjs": ("js", "ts", "react", "nextjs"),
    "vite-react": ("js", "ts", "react"),
    "express": ("js", "ts"),
    "fastapi": ("python",),
    "python-lib": ("python",),
    "ci-platform": ("python",),
    "spring-boot": ("java", "kotlin"),
    "jvm": ("java", "kotlin"),
    "android": ("java", "kotlin"),
    "http-api": (),
}
KIND = {"js": "eslint", "ts": "eslint", "react": "eslint", "nextjs": "eslint", "java": "pmd", "kotlin": "detekt",
        "python": "ruff"}
JS_EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs")
TS_EXTENSIONS = (".ts", ".tsx", ".mts", ".cts")
ESLINT_CONFIG = "eslint.quality.config.mjs"
CONFIG_DIR = "config/quality"
PMD_RULESET = f"{CONFIG_DIR}/pmd.xml"
DETEKT_CONFIG = f"{CONFIG_DIR}/detekt.yml"
# Shipped next to the code (not under presets/) so `harden` from the vendored runner can write them.
CONFIG_SOURCES = Path(__file__).resolve().parent / "quality_config"
# Exact versions `harden` installs; the lockfile entries are protected by Gate 00.
NPM_VERSIONS = {
    "js": {"eslint": "9.39.5"},
    "ts": {"eslint": "9.39.5", "typescript-eslint": "8.70.1", "typescript": "5.9.3"},
    "react": {"eslint-plugin-react-hooks": "7.1.1"},
    "nextjs": {"@next/eslint-plugin-next": "16.3.6"},
}
# Standalone JVM tools, verified by SHA-256 before every use (computed from the official artifacts).
TOOLS = {
    "pmd": {"url": "https://github.com/pmd/pmd/releases/download/pmd_releases%2F7.28.0/pmd-dist-7.28.0-bin.zip",
            "sha256": "f974ba571f7bc01c73fffe11bade25fbc1f438698f9e9c00e416e8d65e9fbac2", "root": "pmd-bin-7.28.0"},
    "detekt": {"url": "https://repo.maven.apache.org/maven2/io/gitlab/arturbosch/detekt/detekt-cli/1.23.8/detekt-cli-1.23.8-all.jar",
               "sha256": "3afe89a11120303c73c9bdda3d8fe558dd9070a6937d27819ddc04b275381245"},
}
RUFF = ["{python}", "-m", "ruff", "check", "--isolated", "--no-cache", "--ignore-noqa", "--no-respect-gitignore",
        "--select", "F,B,C90", "--ignore", "B008", "--config", "lint.mccabe.max-complexity = 10",
        "--extend-exclude", "tests,test,.assurance", "--output-format", "json", "--exit-zero", "."]
PMD_SUPPRESS = re.compile(r"@SuppressWarnings\s*\([^)]*\"PMD")
# detekt rule ids are CamelCase ("LongMethod"); Kotlin compiler warnings are not ("UNCHECKED_CAST").
DETEKT_SUPPRESS = re.compile(r"@(?:file\s*:\s*)?Suppress(?:Warnings)?\s*\([^)]*\"(?:[A-Z][a-z]\w*|all|detekt:[^\"]*)\"")
SHOWN = 15


def kinds(stacks) -> list[str]:
    return sorted({KIND[stack] for stack in stacks})


def validate(stacks, profile: str) -> tuple[str, ...]:
    if not isinstance(stacks, list) or any(not isinstance(s, str) for s in stacks):
        raise ValueError("quality.stacks must be a list of strings")
    allowed = PROFILE_STACKS.get(profile, ())
    for stack in stacks:
        if stack not in STACKS:
            raise ValueError(f"Unknown quality stack: {stack} (known: {', '.join(STACKS)})")
        if stack not in allowed:
            raise ValueError(f"Quality stack {stack} does not apply to the {profile} profile (use: {', '.join(allowed) or 'none'})")
    if {"react", "nextjs"} & set(stacks) and not {"js", "ts"} & set(stacks):
        raise ValueError("react and nextjs quality stacks need js or ts too")
    return tuple(dict.fromkeys(stacks))


def npm_packages(stacks) -> dict[str, str]:
    packages = {}
    for stack in stacks:
        packages.update(NPM_VERSIONS.get(stack, {}))
    return packages


def _lockfile_entries(lockfile: str, name: str, workspace_rel: str = "") -> list[str]:
    if Path(lockfile).name == "pnpm-lock.yaml":
        return [f"{lockfile}#packages.{name}"]
    entries = [f"{lockfile}#packages.node_modules/{name}"]
    if workspace_rel:
        entries.append(f"{lockfile}#packages.{workspace_rel}/node_modules/{name}")
    return entries


def protect(stacks, lockfile: str = "package-lock.json", workspace_rel: str = "") -> list[str]:
    """Gate 00 entries each enabled stack relies on: its configuration and its pinned tools."""
    entries = []
    if "eslint" in kinds(stacks):
        entries.append(ESLINT_CONFIG)
        for name in npm_packages(stacks):
            entries += [f"package.json#devDependencies.{name}", *_lockfile_entries(lockfile, name, workspace_rel)]
    if {"pmd", "detekt"} & set(kinds(stacks)):
        entries.append(f"{CONFIG_DIR}/**")
    return entries


def detect(project: Path, profile: str) -> list[str]:
    """`init --quality auto`: the stacks of this profile that the project actually uses."""
    allowed = PROFILE_STACKS.get(profile, ())
    try:
        package = json.loads((project / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        package = {}
    deps = {**(package.get("dependencies") or {}), **(package.get("devDependencies") or {})}
    suffixes = set()
    try:
        suffixes = {path.suffix for path in source_files(project, ())}
    except ScanError:
        pass
    found = {
        "js": bool(suffixes & set(JS_EXTENSIONS)),
        "ts": (project / "tsconfig.json").is_file(),
        "react": "react" in deps,
        "nextjs": "next" in deps,
        "java": ".java" in suffixes,
        "kotlin": ".kt" in suffixes,
        "python": ".py" in suffixes,
    }
    stacks = [stack for stack in allowed if found[stack]]
    if {"react", "nextjs"} & set(stacks) and not {"js", "ts"} & set(stacks):
        stacks.insert(0, "js")
    return stacks


# --- Configuration files ------------------------------------------------------------------------

CORE_RULES = """const core = {
  'array-callback-return': 'error', 'complexity': ['error', 15], 'eqeqeq': ['error', 'smart'],
  'max-depth': ['error', 4], 'max-params': ['error', 7], 'no-constant-condition': 'error',
  'no-dupe-else-if': 'error', 'no-empty': 'error', 'no-fallthrough': 'error', 'no-promise-executor-return': 'error',
  'no-self-compare': 'error', 'no-template-curly-in-string': 'error', 'no-unmodified-loop-condition': 'error',
  'no-unreachable': 'error', 'no-unsafe-finally': 'error',
  'no-unused-vars': ['error', { argsIgnorePattern: '^_', ignoreRestSiblings: true }],
  'no-var': 'error', 'prefer-const': 'error',
};
"""
ESLINT_IGNORES = ("'node_modules/**', 'dist/**', 'build/**', 'out/**', '.next/**', 'coverage/**', '.assurance/**',\n"
                  "              'tests/**', 'test/**', 'e2e/**', '**/__tests__/**', '**/*.test.*', '**/*.spec.*', '*.config.*'")


def _globs(extensions) -> str:
    return "**/*.{" + ",".join(e.lstrip(".") for e in extensions) + "}"


def eslint_config(stacks) -> str:
    """The protected ESLint flat config for the enabled JS/TS stacks (errors only, no formatting rules)."""
    stacks = set(stacks)
    extensions = (JS_EXTENSIONS if "js" in stacks else ()) + (TS_EXTENSIONS if "ts" in stacks else ())
    lines = ["// Code quality gate (agentic-assurance, Gate 01). Generated for: " + ", ".join(sorted(stacks)) + ".",
             "// Protected by Gate 00; change it only in a human-reviewed PR. Inline eslint-disable comments are ignored,",
             "// and the harness requires every eligible source file in the report (no vacuous pass)."]
    if "ts" in stacks:
        lines.append("import tseslint from 'typescript-eslint';")
    if "react" in stacks:
        lines.append("import reactHooks from 'eslint-plugin-react-hooks';")
    if "nextjs" in stacks:
        lines.append("import nextPlugin from '@next/eslint-plugin-next';")
    lines += ["", CORE_RULES, "export default ["]
    lines.append(f"  {{ ignores: [{ESLINT_IGNORES}] }},")
    lines.append("  { linterOptions: { noInlineConfig: true, reportUnusedDisableDirectives: 'off' } },")
    if "js" in stacks:
        lines.append(f"  {{ files: ['{_globs(JS_EXTENSIONS)}'],\n"
                     "    languageOptions: { ecmaVersion: 'latest', sourceType: 'module', parserOptions: { ecmaFeatures: { jsx: true } } },\n"
                     "    rules: core },")
    if "ts" in stacks:
        lines.append(f"  {{ files: ['{_globs(TS_EXTENSIONS)}'],\n"
                     "    // Type-aware: a file outside every tsconfig is a parse error, never a silent skip.\n"
                     "    languageOptions: { parser: tseslint.parser, parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname } },\n"
                     "    plugins: { '@typescript-eslint': tseslint.plugin },\n"
                     "    rules: { ...core, 'no-unused-vars': 'off',\n"
                     "      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_', ignoreRestSiblings: true }],\n"
                     "      '@typescript-eslint/await-thenable': 'error', '@typescript-eslint/no-explicit-any': 'error',\n"
                     "      '@typescript-eslint/no-floating-promises': 'error', '@typescript-eslint/no-misused-promises': 'error',\n"
                     "      '@typescript-eslint/switch-exhaustiveness-check': 'error' } },")
    if "react" in stacks:
        lines.append(f"  {{ files: ['{_globs(extensions)}'],\n"
                     "    plugins: { 'react-hooks': reactHooks },\n"
                     "    rules: { 'react-hooks/rules-of-hooks': 'error', 'react-hooks/exhaustive-deps': 'error' } },")
    if "nextjs" in stacks:
        lines.append(f"  {{ files: ['{_globs(extensions)}'],\n"
                     "    plugins: { '@next/next': nextPlugin },\n"
                     "    // no-html-link-for-pages is for the Pages Router only.\n"
                     "    rules: Object.fromEntries(Object.keys(nextPlugin.configs['core-web-vitals'].rules)\n"
                     "      .filter((rule) => rule !== '@next/next/no-html-link-for-pages').map((rule) => [rule, 'error'])) },")
    lines.append("];")
    return "\n".join(lines) + "\n"


def _write_new(path: Path, text: str) -> bool:
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return True


def install_files(project: Path, stacks) -> list[str]:
    """Write the protected configuration of each enabled stack; existing files are never overwritten."""
    written = []
    if "eslint" in kinds(stacks) and _write_new(project / ESLINT_CONFIG, eslint_config(stacks)):
        written.append(ESLINT_CONFIG)
    for kind, name in (("pmd", PMD_RULESET), ("detekt", DETEKT_CONFIG)):
        if kind in kinds(stacks) and not (project / name).exists():
            _write_new(project / name, (CONFIG_SOURCES / Path(name).name).read_text(encoding="utf-8"))
            written.append(name)
    return written


def install_tools(project: Path, stacks, timeout: int, run=subprocess.run, fetch=None,
                  lockfile: str = "package-lock.json") -> list[str]:
    """`harden`: exact npm/pnpm pins for the ESLint stacks; download and verify the JVM tools once."""
    steps = []
    packages = npm_packages(stacks)
    if packages:
        env = child_env()
        use_pnpm = Path(lockfile).name == "pnpm-lock.yaml"
        tool = "pnpm" if use_pnpm else "npm"
        argv = ([tool, "add", "--save-dev", "--save-exact", *(f"{n}@{v}" for n, v in packages.items())]
                if use_pnpm else [tool, "install", "--save-dev", "--save-exact", *(f"{n}@{v}" for n, v in packages.items())])
        completed = run(resolve_argv(project, argv, env), cwd=project, env=env, encoding="utf-8", errors="replace",
                        capture_output=True, timeout=timeout, check=False)
        if completed.returncode:
            raise ValueError(f"{tool} install failed: {(completed.stdout + completed.stderr).strip()[-400:]}")
        steps.append("quality tooling: " + ", ".join(f"{n}@{v}" for n, v in packages.items()))
    for kind in ("pmd", "detekt"):
        if kind in kinds(stacks):
            tool_bytes(kind, fetch=fetch or _download)
            steps.append(f"quality tooling: {kind} verified (sha256 {TOOLS[kind]['sha256'][:12]}...)")
    return steps


def quality_issues(project: Path, stacks) -> list[str]:
    """`doctor`: what an enabled stack still needs before its gate can pass."""
    issues = []
    if "eslint" in kinds(stacks) and not (project / ESLINT_CONFIG).is_file():
        issues.append(f"Missing {ESLINT_CONFIG}: run `harden` to install the quality configuration")
    for kind, name in (("pmd", PMD_RULESET), ("detekt", DETEKT_CONFIG)):
        if kind in kinds(stacks) and not (project / name).is_file():
            issues.append(f"Missing {name}: run `harden` to install the quality configuration")
    if "eslint" in kinds(stacks):
        try:
            data = json.loads((project / "package.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        dev = data.get("devDependencies") or {}
        issues += [f"Missing devDependencies entry for {name}@{version} (quality)" for name, version in npm_packages(stacks).items()
                   if name not in dev]
    return issues


# --- Pinned standalone tools ----------------------------------------------------------------------

def _download(url: str) -> bytes:
    with urlopen(url, timeout=300) as response:
        return response.read()


def cache_dir() -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "agentic-assurance" / "tools"


def tool_bytes(name: str, fetch=_download) -> bytes:
    """The tool archive, verified against its pinned digest in memory (a cached file is re-verified)."""
    spec = TOOLS[name]
    cached = cache_dir() / f"{name}-{spec['sha256'][:16]}{Path(spec['url']).suffix}"
    data = cached.read_bytes() if cached.is_file() else None
    if data is None or sha256(data).hexdigest() != spec["sha256"]:
        data = fetch(spec["url"])
        if sha256(data).hexdigest() != spec["sha256"]:
            raise ValueError(f"{name} download does not match its pinned sha256; refusing to run it")
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(data)
    return data


def _readable_tree(root: Path):
    """Tools unpacked by the harness are readable, never writable, by the sandboxed candidate account."""
    for directory, _dirs, files in os.walk(root):
        os.chmod(directory, 0o755)
        for name in files:
            os.chmod(Path(directory) / name, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)


def unpack_tool(name: str, into: Path, fetch=_download) -> Path:
    """Write the verified tool into a fresh directory; returns the jar (detekt) or the lib directory (pmd)."""
    data = tool_bytes(name, fetch)
    if name == "detekt":
        jar = into / "detekt-cli.jar"
        jar.write_bytes(data)
        _readable_tree(into)
        return jar
    with zipfile.ZipFile(BytesIO(data)) as archive:
        for member in archive.namelist():
            target = (into / member).resolve()
            if not str(target).startswith(str(into.resolve())):
                raise ValueError("pmd archive contains an unsafe path")
        archive.extractall(into)
    _readable_tree(into)
    return into / TOOLS["pmd"]["root"] / "lib"


def _java(env) -> str:
    java = shutil.which("java", path=env.get("PATH"))
    if not java and env.get("JAVA_HOME"):
        candidate = Path(env["JAVA_HOME"]) / "bin" / ("java.exe" if os.name == "nt" else "java")
        java = str(candidate) if candidate.is_file() else None
    if not java:
        raise ValueError("java not found on PATH or JAVA_HOME: PMD and detekt need a JDK 17+")
    return java


# --- Evidence -------------------------------------------------------------------------------------

def _files(project: Path, config, extensions) -> list[str]:
    return [p.relative_to(project).as_posix() for p in source_files(project, config.exclude)
            if p.suffix.lower() in extensions]


def _run(project: Path, argv, timeout):
    env = child_env()
    return subprocess.run(resolve_argv(project, argv, env), cwd=project, env=env, encoding="utf-8", errors="replace",
                          capture_output=True, timeout=timeout, check=False, **sandbox_kwargs())


def _tail(completed) -> str:
    return (completed.stdout + completed.stderr).strip()[-600:]


def _summary(problems: list[str], what: str) -> str:
    shown = "; ".join(problems[:SHOWN]) + (f"; ... {len(problems) - SHOWN} more" if len(problems) > SHOWN else "")
    return f"{len(problems)} {what}: {shown}"


def _suppressions(project: Path, files, pattern, tool: str) -> str:
    found = [f"{rel}:{n}" for rel in files
             for n, line in enumerate((project / rel).read_text(encoding="utf-8", errors="replace").splitlines(), 1)
             if pattern.search(line)]
    return _summary(found, f"in-source {tool} suppression(s); fix the finding or change the protected config") if found else ""


def check_eslint(project: Path, config) -> str:
    stacks = set(config.quality)
    extensions = (JS_EXTENSIONS if "js" in stacks else ()) + (TS_EXTENSIONS if "ts" in stacks else ())
    required = [rel for rel in _files(project, config, extensions) if not ("/" not in rel and fnmatchcase(rel, "*.config.*"))]
    if not required:
        return f"no {'/'.join(sorted(stacks & {'js', 'ts'}))} sources to check; remove the stack or add the code"
    if not (project / ESLINT_CONFIG).is_file():
        return f"{ESLINT_CONFIG} missing: run `harden` after enabling the quality stacks"
    with candidate_tempdir() as tmp:
        report = Path(tmp) / "eslint.json"
        argv = ["npx", "--no-install", "eslint", "--no-inline-config", "-c", ESLINT_CONFIG, "-f", "json", "-o", str(report), "."]
        try:
            completed = _run(project, argv, config.command_timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"eslint did not run: {type(exc).__name__}"
        if completed.returncode not in (0, 1) or not report.is_file():
            return f"eslint failed (exit {completed.returncode}): {_tail(completed)}"
        try:
            results = json.loads(report.read_text(encoding="utf-8"))
        except ValueError:
            return "unreadable ESLint JSON report"
    linted, problems = set(), []
    for result in results:
        rel = Path(result.get("filePath", "")).resolve()
        rel = rel.relative_to(project.resolve()).as_posix() if rel.is_relative_to(project.resolve()) else str(rel)
        linted.add(rel)
        for message in result.get("messages", []):
            if message.get("severity") == 2 or message.get("fatal"):
                problems.append(f"{rel}:{message.get('line', 0)} {message.get('ruleId') or 'parse'} {message.get('message', '')[:120]}")
    missing = sorted(set(required) - linted)
    if missing:
        return _summary(missing, "source file(s) ESLint did not check (ignored or outside the config); the gate would be vacuous")
    return _summary(problems, "ESLint error(s)") if problems else ""


def check_pmd(project: Path, config, fetch=_download) -> str:
    files = _files(project, config, (".java",))
    if not files:
        return "no Java sources to check; remove the java quality stack or add the code"
    if not (project / PMD_RULESET).is_file():
        return f"{PMD_RULESET} missing: run `harden` after enabling the quality stacks"
    suppressed = _suppressions(project, files, PMD_SUPPRESS, "PMD")
    if suppressed:
        return suppressed
    tools = Path(tempfile.mkdtemp(prefix="assurance-pmd-"))
    try:
        os.chmod(tools, 0o755)
        lib = unpack_tool("pmd", tools, fetch)
        with candidate_tempdir() as tmp:
            listing, report = Path(tmp) / "files.txt", Path(tmp) / "pmd.xml"
            listing.write_text("\n".join(files) + "\n", encoding="utf-8")
            argv = [_java(child_env()), "-cp", str(lib / "*"), "net.sourceforge.pmd.cli.PmdCli", "check", "--no-cache",
                    "--no-progress", "--no-fail-on-violation", "-R", PMD_RULESET, "--file-list", str(listing), "-f", "xml",
                    "-r", str(report), "--suppress-marker", "NOPMD_DISABLED_" + secrets.token_hex(8)]
            try:
                completed = _run(project, argv, config.command_timeout)
            except (OSError, subprocess.TimeoutExpired) as exc:
                return f"PMD did not run: {type(exc).__name__}"
            if completed.returncode != 0 or not report.is_file():
                return f"PMD failed (exit {completed.returncode}): {_tail(completed)}"
            try:
                root = xml_safe.parse_root(report)
            except xml_safe.ParseError as exc:
                return f"unreadable PMD report: {exc}"
    finally:
        shutil.rmtree(tools, ignore_errors=True)
    problems = []
    for element in root:
        tag = element.tag.rpartition("}")[2]
        if tag == "file":
            for violation in element:
                problems.append(f"{element.get('name', '?')}:{violation.get('beginline')} {violation.get('rule')} "
                                f"{(violation.text or '').strip()[:120]}")
        elif tag in ("error", "configerror"):
            problems.append(f"{element.get('filename', 'config')}: {tag} {element.get('msg', '')[:160]}")
    return _summary(problems, "PMD violation(s) or processing error(s)") if problems else ""


def check_detekt(project: Path, config, fetch=_download) -> str:
    files = _files(project, config, (".kt",))
    if not files:
        return "no Kotlin sources to check; remove the kotlin quality stack or add the code"
    if not (project / DETEKT_CONFIG).is_file():
        return f"{DETEKT_CONFIG} missing: run `harden` after enabling the quality stacks"
    suppressed = _suppressions(project, files, DETEKT_SUPPRESS, "detekt")
    if suppressed:
        return suppressed
    tools = Path(tempfile.mkdtemp(prefix="assurance-detekt-"))
    try:
        os.chmod(tools, 0o755)
        jar = unpack_tool("detekt", tools, fetch)
        with candidate_tempdir() as tmp:
            report = Path(tmp) / "detekt.xml"
            argv = [_java(child_env()), "-jar", str(jar), "--input", ",".join(files), "--config", DETEKT_CONFIG,
                    "--build-upon-default-config", "--base-path", str(project), "--report", f"xml:{report}"]
            try:
                completed = _run(project, argv, config.command_timeout)
            except (OSError, subprocess.TimeoutExpired) as exc:
                return f"detekt did not run: {type(exc).__name__}"
            # 0: clean, 2: findings above maxIssues; anything else (1 crash, 3 invalid config) is a failure.
            if completed.returncode not in (0, 2) or not report.is_file():
                return f"detekt failed (exit {completed.returncode}): {_tail(completed)}"
            try:
                root = xml_safe.parse_root(report)
            except xml_safe.ParseError as exc:
                return f"unreadable detekt report: {exc}"
    finally:
        shutil.rmtree(tools, ignore_errors=True)
    problems = []
    for file in root.iter("file"):
        path = Path(file.get("name", "?"))
        rel = path.relative_to(project).as_posix() if path.is_absolute() and path.is_relative_to(project) else path.as_posix()
        for error in file.iter("error"):
            problems.append(f"{rel}:{error.get('line')} {error.get('source', '').removeprefix('detekt.')} "
                            f"{error.get('message', '')[:120]}")
    if completed.returncode == 2 and not problems:
        return f"detekt reported issues without a readable report: {_tail(completed)}"
    return _summary(problems, "detekt finding(s)") if problems else ""


def check_ruff(project: Path, config) -> str:
    if not _files(project, config, (".py",)):
        return "no Python sources to check; remove the python quality stack or add the code"
    try:
        completed = _run(project, RUFF, config.command_timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"ruff did not run: {type(exc).__name__}"
    if completed.returncode != 0:
        return f"ruff failed (exit {completed.returncode}): {_tail(completed)}"
    try:
        diagnostics = json.loads(completed.stdout)
    except ValueError:
        return f"unreadable ruff JSON output: {_tail(completed)}"
    problems = []
    for item in diagnostics:
        path = Path(item.get("filename", "?"))
        rel = path.relative_to(project).as_posix() if path.is_absolute() and path.is_relative_to(project) else path.as_posix()
        problems.append(f"{rel}:{(item.get('location') or {}).get('row')} {item.get('code')} {item.get('message', '')[:120]}")
    return _summary(problems, "Ruff finding(s)") if problems else ""


CHECKS = {"eslint": check_eslint, "pmd": check_pmd, "detekt": check_detekt, "ruff": check_ruff}


def run_quality(project: Path, config):
    """Gate 01 quality checks, one per tool the enabled stacks need."""
    results = []
    for kind in kinds(config.quality):
        try:
            error = CHECKS[kind](project, config)
        except (ValueError, OSError, ScanError) as exc:
            error = f"{kind}: {exc}"
        results.append({"name": f"quality:{kind}", "gate": "01", "status": "failed" if error else "passed", "detail": error})
    return results
