"""OSV floor for resolved JVM dependencies.

Gradle uses committed lockfiles. Opt-in Maven resolution runs the pinned Dependency Plugin for a fresh JSON
resolution for each POM; the candidate build and resulting tree are untrusted evidence, not an
attestation. Runtime and compile dependencies and their transitive chains are included; test-only
nodes are omitted. Multi-module projects whose dependencies are unavailable to an individual module
fail closed. OSV reports published advisories, not proof of safety.
"""

from pathlib import Path
import json
import os
import re
import subprocess
import urllib.request

from . import xml_safe
from .process import candidate_tempdir, child_env, resolve_argv, sandbox_kwargs


OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_ECOSYSTEM = "Maven"
BATCH_SIZE = 100
MAX_BODY = 8_000_000
MAX_LISTED = 15
SKIP_DIRS = {".git", ".gradle", "build", "target", "out", "node_modules"}
_NAME = r"[A-Za-z0-9_.-]+"
# group:artifact:version[:classifier]=configuration,configuration
_LOCK_LINE = re.compile(rf"^({_NAME}):({_NAME}):([^:=\s]+)(?::{_NAME})?=(\S+)$")


class LockError(ValueError):
    """The project has no usable lock of its runtime coordinates."""


class OsvError(ValueError):
    """The advisory database did not answer for every coordinate."""


def _literal(version: str) -> bool:
    if not version or version.lower() in {"latest", "release", "latest.release"}:
        return False
    return not any(char in version for char in "$[](),+")


def _test_scoped(configurations: str) -> bool:
    names = [name.strip() for name in configurations.split(",") if name.strip()]
    return bool(names) and all(name.lower().startswith("test") for name in names)


def _walk(root: Path, filename: str):
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(name for name in dirs if name not in SKIP_DIRS)
        if filename in files:
            yield Path(directory) / filename


def gradle_build_scripts(project: Path) -> list[Path]:
    """Build scripts whose sibling ``gradle.lockfile`` is the lock of record. ``build/`` is skipped."""
    scripts = [path for name in ("build.gradle", "build.gradle.kts") for path in _walk(project, name)]
    return sorted(scripts)


def _gradle_coordinates(path: Path) -> list[tuple[str, str, str]]:
    if path.is_symlink():
        raise LockError(f"{path.name} is a symlink: the lockfile must be a regular file")
    if path.stat().st_size > MAX_BODY:
        raise LockError(f"{path.name} exceeds {MAX_BODY} bytes")
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise LockError(f"unreadable {path.name}") from exc
    found = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        match = _LOCK_LINE.fullmatch(line)
        if match is None:
            raise LockError(f"unreadable lock line in {path.name}")
        group, artifact, version, configurations = match.groups()
        if not _literal(version):
            raise LockError(f"unlocked coordinate {group}:{artifact}:{version}")
        if not _test_scoped(configurations):
            found.append((group, artifact, version))
    return found


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child_text(element, name: str) -> str:
    for child in element:
        if _local(child.tag) == name and child.text:
            return child.text.strip()
    return ""


def _maven_coordinates(path: Path) -> list[tuple[str, str, str]]:
    if path.is_symlink():
        raise LockError("pom.xml is a symlink")
    if path.stat().st_size > MAX_BODY:
        raise LockError("pom.xml exceeds the size cap")
    try:
        root = xml_safe.parse_root(path)
    except (OSError, xml_safe.ParseError) as exc:
        raise LockError(f"unreadable Maven POM: {exc}") from exc
    if _local(root.tag) != "project":
        raise LockError("Maven POM root is not project")
    found, unlocked = [], []
    for dependencies in (child for child in root if _local(child.tag) == "dependencies"):
        for dependency in (child for child in dependencies if _local(child.tag) == "dependency"):
            group, artifact = _child_text(dependency, "groupId"), _child_text(dependency, "artifactId")
            version, scope = _child_text(dependency, "version"), _child_text(dependency, "scope") or "compile"
            if scope == "test":
                continue
            label = f"{group or '?'}:{artifact or '?'}"
            if scope == "import" or not group or not artifact or not _literal(version):
                unlocked.append(label)
                continue
            found.append((group, artifact, version))
    if unlocked:
        shown = ", ".join(unlocked[:MAX_LISTED])
        raise LockError(f"unlocked Maven coordinate {shown}: pin a literal version or commit a Gradle lockfile")
    return found


def _maven_tree(project: Path, pom: Path, timeout: int) -> dict:
    """Resolve afresh; candidate code and its report remain inside the candidate trust boundary."""
    if pom.is_symlink():
        raise LockError("Maven dependency tree: pom.xml is a symlink")
    with candidate_tempdir() as tmp:
        output = Path(tmp) / "tree.json"
        env = child_env()
        wrapper = "mvnw.cmd" if os.name == "nt" else "mvnw"
        executable = "./mvnw" if (project / wrapper).is_file() else "mvn"
        argv = [executable, "-B", "-N", "-f", str(pom.resolve()),
                "org.apache.maven.plugins:maven-dependency-plugin:3.7.1:tree",
                "-DoutputType=json", f"-DoutputFile={output}"]
        try:
            completed = subprocess.run(resolve_argv(project, argv, env), cwd=project, env=env,
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       timeout=timeout, check=False, **sandbox_kwargs())
            if completed.returncode or output.is_symlink() or not output.is_file() or output.stat().st_size > MAX_BODY:
                raise LockError("Maven dependency tree missing or resolution failed")
            data = json.loads(output.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError, RecursionError, subprocess.TimeoutExpired) as exc:
            raise LockError(f"Maven dependency tree unavailable or invalid: {type(exc).__name__}") from exc
    if not isinstance(data, dict):
        raise LockError("Maven dependency tree invalid root")
    return data


def _maven_node(node, depth):
    if depth > 100 or not isinstance(node, dict):
        raise LockError("Maven dependency tree invalid node or depth")
    group, artifact, version = (node.get(key) for key in ("groupId", "artifactId", "version"))
    if any(not isinstance(value, str) for value in (group, artifact, version)) or not re.fullmatch(_NAME, group) or not re.fullmatch(_NAME, artifact) or not _literal(version):
        raise LockError("Maven dependency tree invalid coordinate")
    children = node.get("children", [])
    if not isinstance(children, list):
        raise LockError("Maven dependency tree missing children")
    return (group, artifact, version), children


def _maven_inventory(project: Path, poms: list[Path], timeout: int):
    chains = {}
    def walk(node, chain, root=False, depth=0):
        coord, children = _maven_node(node, depth)
        if not root:
            scope = node.get("scope")
            if not isinstance(scope, str) or scope not in {"compile", "runtime", "provided", "system", "test"}:
                raise LockError("Maven dependency tree invalid scope")
            if scope == "test":
                return
            chain = (*chain, coord)
            chains.setdefault(coord, chain)
        for child in children:
            walk(child, chain, depth=depth + 1)
    for pom in poms:
        walk(_maven_tree(project, pom, timeout), (), root=True)
    return chains


def _inventory(project: Path, timeout: int, resolved: bool = False):
    scripts = {path.parent for name in ("build.gradle", "build.gradle.kts") for path in _walk(project, name)}
    if scripts:
        missing = sorted(directory for directory in scripts if not (directory / "gradle.lockfile").is_file())
        if missing:
            shown = ", ".join(directory.relative_to(project).as_posix() for directory in missing[:8])
            raise LockError("no gradle.lockfile beside the build script (" + shown + "): "
                            "enable dependency locking and commit the lockfile")
        found = []
        for directory in sorted(scripts):
            found.extend(_gradle_coordinates(directory / "gradle.lockfile"))
        return found, {}
    poms = sorted(_walk(project, "pom.xml"))
    if not poms:
        raise LockError("no lockfile or Maven POM")
    if not resolved:
        return [coordinate for pom in poms for coordinate in _maven_coordinates(pom)], {}
    chains = _maven_inventory(project, poms, timeout)
    return list(chains), chains


def locked_runtime_coordinates(project: Path) -> list[tuple[str, str, str]]:
    """Obtain non-test coordinates from Gradle locks or literal Maven pins."""
    return _inventory(project, 1800)[0]


def _chunks(items, size):
    for start in range(0, len(items), size):
        yield items[start:start + size]


def _read_limited(response) -> bytes:
    chunks, total = [], 0
    while True:
        block = response.read(65536)
        if not block:
            return b"".join(chunks)
        total += len(block)
        if total > MAX_BODY:
            raise OsvError("OSV response exceeds the size cap")
        chunks.append(block)


def _ids(result) -> list[str]:
    if not isinstance(result, dict):
        raise OsvError("OSV response result is not an object")
    vulns = result.get("vulns") or []
    if not isinstance(vulns, list) or any(not isinstance(item, dict) for item in vulns):
        raise OsvError("OSV response vulns is not a list of objects")
    return sorted({str(item.get("id") or "?") for item in vulns})


def query_osv(coordinates: list[tuple[str, str, str]], *, opener=None) -> list[tuple[tuple[str, str, str], list[str]]]:
    """Ask the OSV batch API. Returns the coordinates that have at least one advisory id."""
    unique = list(dict.fromkeys(coordinates))
    open_url = opener or urllib.request.urlopen
    found = {}
    for chunk in _chunks(unique, BATCH_SIZE):
        body = {"queries": [{"version": version, "package": {"ecosystem": OSV_ECOSYSTEM, "name": f"{group}:{artifact}"}}
                            for group, artifact, version in chunk]}
        request = urllib.request.Request(OSV_BATCH_URL, data=json.dumps(body).encode("utf-8"),
                                          headers={"Content-Type": "application/json", "Accept": "application/json"})
        try:
            with open_url(request, timeout=30) as response:
                payload = json.loads(_read_limited(response).decode("utf-8"))
        except OsvError:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError, TimeoutError) as exc:
            raise OsvError(type(exc).__name__) from exc
        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, list) or len(results) != len(chunk):
            raise OsvError("OSV response did not cover every coordinate")
        for coordinate, result in zip(chunk, results, strict=True):
            ids = _ids(result)
            if ids:
                found[coordinate] = ids
    return [(coordinate, found[coordinate]) for coordinate in unique if coordinate in found]


def _format(found, chains=None) -> str:
    chains = chains or {}
    lines = []
    for coordinate, ids in found:
        line = f"{', '.join(ids)} {':'.join(coordinate)}"
        if coordinate in chains:
            line += " (introduced by " + " -> ".join(":".join(c) for c in chains[coordinate]) + ")"
        lines.append(line)
    extra = f" (+{len(lines) - MAX_LISTED} more)" if len(lines) > MAX_LISTED else ""
    shown = "; ".join(lines[:MAX_LISTED])
    return f"{len(lines)} known vulnerabilities in locked coordinates: {shown}{extra}"


def check_dependencies(project: Path, config=None, *, opener=None, resolved=False) -> str:
    """Empty string when every locked runtime coordinate has no published advisory."""
    try:
        coordinates, chains = _inventory(project, getattr(config, "command_timeout", 1800), resolved)
    except LockError as exc:
        return str(exc)
    if not coordinates:
        return "no runtime dependencies are locked"
    try:
        found = query_osv(coordinates, opener=opener)
    except OsvError as exc:
        return f"OSV query failed: {exc}"
    return _format(found, chains) if found else ""


def check_resolved_dependencies(project: Path, config=None, *, opener=None) -> str:
    """Opt-in resolved Maven inventory; Gradle continues to use its lockfile."""
    return check_dependencies(project, config, opener=opener, resolved=True)
