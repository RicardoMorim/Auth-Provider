"""Ratchet for existing code: known banned findings are baselined, every new one blocks, stale entries fail.

Brownfield projects cannot fix every legacy sink before adopting the harness. A human records today's banned
findings once (`assurance baseline`); from then on only a finding that is not in the baseline blocks, and an
entry whose finding is gone must be removed, so the baseline only ever shrinks. Entries are keyed by rule,
path and the SHA-256 of the line, like exemptions, so editing a baselined line makes it new again. Each entry also
records how many times that exact line occurs in the file: a copy of a baselined line is a new sink, so only the
recorded number of occurrences is covered.

The file is protected by Gate 00 and read from the base checkout in protected CI: a PR cannot grow it.
"""

from collections import Counter
from datetime import date, datetime
import json
from pathlib import Path

VERSION = 1
KEYS = {"rule", "path", "line_sha256", "count"}


def _hex(value) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)


def parse_expiry(value) -> date | None:
    """`expires` in the [baseline] table: a TOML date or an ISO string. None means the baseline does not expire."""
    if value is None or isinstance(value, date) and not isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value)
        except ValueError:
            pass
    raise ValueError("baseline.expires must be a date such as 2026-12-31")


def expired(expires: date | None, today: date) -> bool:
    """The deadline is the last day the baseline still covers findings."""
    return expires is not None and today > expires


def key(finding) -> tuple[str, str, str]:
    return finding.id, finding.path, finding.line_sha256


def resolve(root: Path, relative: str) -> Path:
    """The baseline lives inside the project so Gate 00 can protect it."""
    if not isinstance(relative, str) or not relative or relative.startswith(("/", "\\")) or ".." in Path(relative).parts \
            or Path(relative).is_absolute():
        raise ValueError("baseline.path must be a relative path inside the project")
    return root / relative


def parse(text: str) -> dict[tuple[str, str, str], int]:
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ValueError("baseline file is not valid JSON") from exc
    if not isinstance(data, dict) or data.get("version") != VERSION or not isinstance(data.get("findings"), list):
        raise ValueError("baseline file needs version 1 and a findings list")
    entries = {}
    for item in data["findings"]:
        if not isinstance(item, dict) or set(item) != KEYS or not _hex(item["line_sha256"]) \
                or any(not isinstance(item[k], str) or not item[k].strip() for k in ("rule", "path")) \
                or type(item["count"]) is not int or item["count"] < 1:
            raise ValueError("each baseline entry needs exactly rule, path, a sha256 line_sha256 and a count of at least 1")
        entry = (item["rule"], item["path"], item["line_sha256"])
        if entry in entries:
            raise ValueError(f"baseline lists {item['rule']} {item['path']} twice; merge the counts")
        entries[entry] = item["count"]
    return entries


def load_file(root: Path, relative: str) -> dict[tuple[str, str, str], int]:
    path = resolve(root, relative)
    if not path.is_file():
        raise ValueError(f"baseline file missing: {relative}; a human must run `baseline`")
    return parse(path.read_text(encoding="utf-8"))


def serialize(entries) -> str:
    findings = [{"rule": rule, "path": path, "line_sha256": digest, "count": count}
                for (rule, path, digest), count in sorted(entries.items())]
    return json.dumps({"version": VERSION, "findings": findings}, indent=2) + "\n"


def write(root: Path, relative: str, entries) -> Path:
    path = resolve(root, relative)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(serialize(entries), encoding="utf-8")
    return path


def entries(findings) -> Counter:
    """Baselinable findings with how often each occurs. One without a line digest (an unreadable file, a symlink)
    can only be fixed."""
    return Counter(key(f) for f in findings if f.line_sha256)


def partition(findings, baseline):
    """(new, known, stale). Per key, the first `count` occurrences are known and any further one is new; `stale` lists
    (rule, path, line_sha256, missing) for entries with fewer occurrences now than recorded."""
    used, new, known = Counter(), [], []
    for finding in findings:
        entry = key(finding)
        if used[entry] < baseline.get(entry, 0):
            used[entry] += 1
            known.append(finding)
        else:
            new.append(finding)
    stale = [(*entry, count - used[entry]) for entry, count in sorted(baseline.items()) if used[entry] < count]
    return new, known, stale
