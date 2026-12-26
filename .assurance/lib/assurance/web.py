"""Web profiles: proof that the JS/TS checkers actually looked at the code.

A checker that exits 0 on an empty program is a vacuous pass (a Vite `tsconfig.json`
holds only project references, so `extends` inherits `files: []`). These checks turn
"the tool passed" into "the tool covered every source file the scan found".
"""

import os
from pathlib import Path
import re
import subprocess

from .process import child_env, resolve_argv
from .static import source_files


JS_SOURCE = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
# Root build configuration runs in Node at build time, never in the browser.
BUILD_CONFIG = re.compile(r"[^/]+\.config\.[cm]?[jt]s")
TS_PROGRAM = ["npx", "--no-install", "tsc", "-p", "tsconfig.assurance.json", "--listFilesOnly"]
# Exact versions `harden` installs (the lockfile entries are then Gate 00-protected). TypeScript stays on 5.x:
# tsec, typescript-eslint and safety-web do not support TypeScript 6/7 yet.
JS_TOOL_VERSIONS = {"typescript": "5.9.3", "eslint": "9.39.5", "typescript-eslint": "8.70.1", "tsec": "0.2.9",
                    "@safety-web/eslint-plugin": "0.4.1-alpha.15", "@playwright/test": "1.63.0"}
JS_RUNTIME_VERSIONS = {"safevalues": "1.2.0"}
LAYOUT_NAMES = [f"{root}app/layout.{ext}" for root in ("src/", "") for ext in ("tsx", "jsx", "js")]
ROOT_LAYOUT = re.compile(r"export\s+default\s+(async\s+)?function\s*(\w*)\s*\([^)]*\)[^{]*\{")


def _key(path: Path) -> str:
    return os.path.normcase(str(path.resolve()))


def required_sources(project: Path, exclude=()) -> dict[str, str]:
    """Browser-bound JS/TS sources the scan sees: normalized absolute path -> relative path."""
    found = {}
    for path in source_files(project, exclude):
        rel = path.relative_to(project).as_posix()
        if path.suffix.lower() in JS_SOURCE and not rel.endswith(".d.ts") and not BUILD_CONFIG.fullmatch(rel):
            found[_key(path)] = rel
    return found


def listed_files(output: str, project: Path) -> set[str]:
    listed = set()
    for line in output.splitlines():
        line = line.strip()
        if not line or "node_modules" in line:
            continue
        path = Path(line) if Path(line).is_absolute() else project / line
        listed.add(_key(path))
    return listed


def uncovered(required: dict[str, str], listed: set[str]) -> list[str]:
    return sorted(rel for key, rel in required.items() if key not in listed)


def check_ts_coverage(project: Path, config) -> str:
    """Gate 01 evidence: every browser-bound source is in the program tsec and safety-web analyse."""
    required = required_sources(project, config.exclude)
    if not required:
        return "no JS/TS sources found outside the excluded paths; nothing was verified"
    env = child_env()
    try:
        completed = subprocess.run(resolve_argv(project, TS_PROGRAM, env), cwd=project, env=env, encoding="utf-8",
                                   errors="replace", capture_output=True, timeout=config.command_timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"could not list the tsec program: {type(exc).__name__}"
    if completed.returncode:
        return f"tsc could not load tsconfig.assurance.json: {(completed.stdout + completed.stderr).strip()[-500:]}"
    missing = uncovered(required, listed_files(completed.stdout, project))
    if missing:
        shown = ", ".join(missing[:8]) + (" ..." if len(missing) > 8 else "")
        return (f"{len(missing)} source file(s) are outside the program tsec and safety-web check "
                f"(tsconfig.assurance.json include): {shown}")
    return ""


def install_tools(project: Path, timeout: int, run=subprocess.run, lockfile: str = "package-lock.json") -> str:
    """Pinned security tooling, exact versions (the README's manual step, automated)."""
    env = child_env()
    use_pnpm = Path(lockfile).name == "pnpm-lock.yaml"
    tool, subcmd = ("pnpm", "add") if use_pnpm else ("npm", "install")
    for flags, versions in (["--save-dev", "--save-exact"], JS_TOOL_VERSIONS), (["--save-exact"], JS_RUNTIME_VERSIONS):
        argv = [tool, subcmd, *flags, *(f"{name}@{version}" for name, version in versions.items())]
        completed = run(resolve_argv(project, argv, env), cwd=project, env=env, encoding="utf-8", errors="replace",
                        capture_output=True, timeout=timeout, check=False)
        if completed.returncode:
            raise ValueError(f"{tool} {subcmd} failed: {(completed.stdout + completed.stderr).strip()[-400:]}")
    return "security tooling: installed at exact versions (" + ", ".join(f"{n}@{v}" for n, v in JS_TOOL_VERSIONS.items()) + ")"


def patch_next_layout(project: Path) -> str:
    """Nonce-based CSP needs per-request rendering: a prerendered page's scripts cannot carry a
    fresh nonce, so the strict CSP would block them (Gate 03 scripts-match-csp)."""
    layout = next((project / name for name in LAYOUT_NAMES if (project / name).is_file()), None)
    if layout is None:
        return "next layout: no app/layout found; render dynamically (await connection()) before Gate 03 can pass"
    text = layout.read_text(encoding="utf-8")
    if "connection()" in text:
        return "next layout: already rendered per request"
    match = ROOT_LAYOUT.search(text)
    if not match:
        return f"next layout: could not patch {layout.relative_to(project).as_posix()}; add `await connection()` to the root layout"
    head = match.group(0) if match.group(1) else match.group(0).replace("function", "async function", 1)
    body = head + "\n  await connection(); // agentic-assurance: per-request rendering so Next applies the CSP nonce"
    text = text[:match.start()] + body + text[match.end():]
    text = 'import { connection } from "next/server";\n' + text
    layout.write_text(text, encoding="utf-8")
    return f"next layout: {layout.relative_to(project).as_posix()} renders per request (CSP nonce on every script)"


VITE_CONFIGS = ("vite.config.ts", "vite.config.mts", "vite.config.js", "vite.config.mjs")
VITE_IMPORT = "import { assuranceStrictCsp } from './src/security/vite-strict-csp.ts'"


def patch_vite_config(project: Path) -> str:
    """Register the protected strict-CSP plugin (Gate 03 probes `vite preview`; dist/_headers for hosts)."""
    config = next((project / name for name in VITE_CONFIGS if (project / name).is_file()), None)
    if config is None:
        return "vite config: none found; add assuranceStrictCsp() to your Vite plugins before Gate 03 can pass"
    text = config.read_text(encoding="utf-8")
    if "assuranceStrictCsp(" in text:
        return "vite config: strict-CSP plugin already registered"
    match = re.search(r"\bplugins\s*:\s*\[", text)
    imports = list(re.finditer(r"^import .*$", text, re.MULTILINE))
    if not match or not imports:
        return f"vite config: could not patch {config.name}; add assuranceStrictCsp() to plugins"
    text = text[:match.end()] + "assuranceStrictCsp(), " + text[match.end():]
    end = imports[-1].end()
    text = text[:end] + "\n" + VITE_IMPORT + text[end:]
    config.write_text(text, encoding="utf-8")
    return f"vite config: {config.name} registers the strict-CSP plugin"


EVIDENCE = {"ts-coverage": check_ts_coverage}
