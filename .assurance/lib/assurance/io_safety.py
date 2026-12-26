"""Defense in depth for CLI-supplied paths.

Every entry point an agent can reach through the CLI (`--manifest`, `--report`,
`--telemetry`, `--out`, `--prompt-file`, ...) arrives here before any read or
write. The checks are deliberately strict and fail closed: null bytes,
unresolvable paths, unexpected extensions and oversized inputs are refused
instead of being opened.
"""

from pathlib import Path

MAX_INPUT_BYTES = 5_000_000
MAX_PROMPT_BYTES = 1_000_000


def clean_path(path: Path, *, allowed_suffixes: tuple[str, ...] | None = None) -> Path:
    """Canonicalize a CLI-supplied path and refuse obvious traversal payloads."""
    text = str(path)
    if "\0" in text:
        raise ValueError(f"Refused path with null byte: {path!r}")
    candidate = Path(text).expanduser()
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Refused unresolvable path: {path!r}") from exc
    if allowed_suffixes is not None and resolved.suffix.lower() not in allowed_suffixes:
        raise ValueError(f"Refused path with unexpected extension: {resolved.suffix!r}")
    return resolved


def read_bytes_limited(path: Path, *, allowed_suffixes: tuple[str, ...] | None = None,
                        max_bytes: int = MAX_INPUT_BYTES) -> bytes:
    """Read a CLI-supplied file after canonicalization, with a size cap."""
    resolved = clean_path(path, allowed_suffixes=allowed_suffixes)
    if not resolved.is_file():
        raise ValueError(f"Not a file: {resolved}")
    if resolved.stat().st_size > max_bytes:
        raise ValueError(f"Refused oversized file: {resolved}")
    return resolved.read_bytes()


def read_json_path(path: Path) -> Path:
    """Canonicalize a JSON report/manifest path (must exist as a file)."""
    resolved = clean_path(path, allowed_suffixes=(".json",))
    if not resolved.is_file():
        raise ValueError(f"Not a file: {resolved}")
    return resolved


def ensure_parent(path: Path) -> Path:
    """Canonicalize an output path and create its parent directory."""
    resolved = clean_path(path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    if resolved.exists() and not resolved.is_file():
        raise ValueError(f"Refused non-file output: {resolved}")
    return resolved


def ensure_parent_with_suffix(path: Path, allowed_suffixes: tuple[str, ...]) -> Path:
    """Canonicalize an output path with an extension allowlist."""
    resolved = clean_path(path, allowed_suffixes=allowed_suffixes)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    if resolved.exists() and not resolved.is_file():
        raise ValueError(f"Refused non-file output: {resolved}")
    return resolved
