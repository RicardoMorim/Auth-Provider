"""Artifact provenance (opt-in with `[provenance]`): bind this run's evidence to this candidate tree.

Gate 02 already judges several artifacts by freshness, one tool at a time. This module generalizes
that into one manifest: a digest of the scanned source tree, the policy digest, and the size, digest
and mtime of every declared artifact, recorded in the report. A declared artifact that is missing,
unreadable, or older than the newest source it claims to describe fails the gate; the manifest is
binding, not authentication (the protected CI run stays the authority, as with the local seal).
"""

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path, PurePosixPath, PureWindowsPath

from .static import ScanError, source_files


KEYS = {"enabled", "artifacts", "require_fresh"}
CHUNK = 65536


def parse(data: dict) -> dict | None:
    """The validated `[provenance]` table, or None when provenance is not enforced."""
    raw = data.get("provenance")
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) - KEYS:
        raise ValueError(f"provenance accepts {', '.join(sorted(KEYS))}")
    enabled = raw.get("enabled", True)
    if type(enabled) is not bool:
        raise ValueError("provenance.enabled must be a boolean")
    artifacts = raw.get("artifacts", [])
    if not isinstance(artifacts, list) or any(not isinstance(x, str) or not x for x in artifacts):
        raise ValueError("provenance.artifacts must be a list of relative file paths")
    for artifact in artifacts:
        parts = PurePosixPath(artifact).parts
        if artifact.startswith(("/", "\\")) or PureWindowsPath(artifact).drive or "\\" in artifact \
                or ".." in parts or any(c in artifact for c in "*?["):
            raise ValueError("provenance.artifacts must name plain project-relative files (no globs, no ..)")
    if len(set(artifacts)) != len(artifacts):
        raise ValueError("provenance.artifacts must not repeat a file")
    require_fresh = raw.get("require_fresh", True)
    if type(require_fresh) is not bool:
        raise ValueError("provenance.require_fresh must be a boolean")
    if enabled and not artifacts:
        raise ValueError("provenance.enabled needs at least one declared artifact")
    return {"enabled": enabled, "artifacts": list(artifacts), "require_fresh": require_fresh}


def _digest(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def source_digest(project: Path, exclude) -> tuple[str, float]:
    """SHA-256 over the scanned source tree (relative path + content digest, sorted), and its newest mtime."""
    digest = sha256()
    newest = 0.0
    for path in source_files(project, exclude):
        relative = path.relative_to(project).as_posix()
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(_digest(path).encode("ascii"))
        newest = max(newest, path.stat().st_mtime)
    return digest.hexdigest(), newest


def evaluate(project: Path, config, spec: dict) -> tuple[list[dict], dict]:
    """Gate 02 `provenance` check plus its manifest. Errors name artifacts, never their contents."""
    manifest: dict = {"generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                      "profile": config.profile, "artifacts": {}}
    errors: list[str] = []
    try:
        tree_digest, newest_source = source_digest(project, config.exclude)
    except (OSError, ScanError) as exc:
        tree_digest, newest_source = "", 0.0
        errors.append(f"source tree could not be digested: {type(exc).__name__}")
    manifest["source_sha256"] = tree_digest
    manifest["newest_source_mtime"] = newest_source or None
    policy = project / "assurance.toml"
    manifest["policy_sha256"] = _digest(policy) if policy.is_file() else None
    if manifest["policy_sha256"] is None:
        errors.append("assurance.toml is missing, so the policy this evidence belongs to cannot be bound")
    for relative in spec["artifacts"]:
        path = project / relative
        if not path.is_file():
            errors.append(f"declared artifact is missing: {relative}")
            continue
        try:
            stat = path.stat()
            entry = {"sha256": _digest(path), "bytes": stat.st_size, "mtime": stat.st_mtime}
        except OSError as exc:
            errors.append(f"declared artifact is unreadable: {relative} ({type(exc).__name__})")
            continue
        manifest["artifacts"][relative] = entry
        if spec["require_fresh"] and newest_source and entry["mtime"] < newest_source - 1:
            errors.append(f"declared artifact predates the source it describes: {relative}")
    detail = "; ".join(errors[:5])
    check = {"name": "provenance", "gate": "02", "status": "failed" if errors else "passed", "detail": detail}
    return [check], manifest
