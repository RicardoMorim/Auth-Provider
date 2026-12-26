"""Validated seam patrol: replay a judge candidate's one safe request against a running instance.

The talk's seam patrol "validates on live instances" so a report is close to false-positive-free. The model judge
here reads source only, and it must stay that way: the `judge` job holds model keys and never runs PR code. So a
candidate may carry a *structured* reproduction (never code, never a shell command), and this module replays it
where the app is already running: a local loop, or a keyless job that received the candidates as an artifact.

The replay is deliberately small:

- GET, HEAD or OPTIONS only, to a path on a loopback origin, no redirects, no request headers or body;
- the candidate says what a vulnerable response looks like (a status and/or a marker in the body);
- the answer is `confirmed` (the response matched), `not-reproduced` (it did not: the candidate stays a hypothesis,
  this is not proof of safety) or `unvalidated` (no usable probe, or the app could not be reached).

A model can be steered by the source it reads, so its probe is untrusted input: every field is validated here and a
malformed probe is simply not run. Confirmed is not proven, and nothing here changes the gates.
"""

from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request

from .http_probe import assert_fetch_url, no_redirect_opener

SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
LOOPBACK = {"localhost", "127.0.0.1", "::1"}
MAX_PATH = 500
MAX_MARKER = 200
MAX_BODY = 1_000_000
CONFIRMED, NOT_REPRODUCED, UNVALIDATED = "confirmed", "not-reproduced", "unvalidated"


def _path_problem(path) -> str:
    bad = (not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or "#" in path
           or len(path) > MAX_PATH or any(ord(ch) <= 32 or ord(ch) == 127 for ch in path))
    return "probe path must be an absolute same-origin path without spaces or a fragment" if bad else ""


def _expectation_problem(expect) -> str:
    if not isinstance(expect, dict) or set(expect) != {"status", "body_contains"}:
        return "vulnerable_if needs exactly status and body_contains"
    status, marker = expect["status"], expect["body_contains"]
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        return "vulnerable_if.status must be an HTTP status or null"
    if marker is not None and (not isinstance(marker, str) or not marker or len(marker) > MAX_MARKER):
        return "vulnerable_if.body_contains must be a short non-empty string or null"
    return "vulnerable_if must state a status or a body marker" if status is None and marker is None else ""


def probe_problem(probe) -> str:
    """Why this probe must not run, or "" when it is well formed."""
    if not isinstance(probe, dict) or set(probe) != {"method", "path", "vulnerable_if"}:
        return "probe needs exactly method, path and vulnerable_if"
    if probe["method"] not in SAFE_METHODS:
        return "probe method must be GET, HEAD or OPTIONS"
    return _path_problem(probe["path"]) or _expectation_problem(probe["vulnerable_if"])


def loopback_origin(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or parsed.hostname not in LOOPBACK or parsed.path not in {"", "/"} \
            or parsed.query or parsed.fragment:
        raise ValueError("validation replays only against a loopback origin such as http://127.0.0.1:3100")
    return f"{parsed.scheme}://{parsed.netloc}"


def replay(origin: str, probe: dict, opener=None) -> tuple[int, str]:
    assert_fetch_url(origin)
    target = origin + probe["path"]
    # Defence in depth right before the request: whatever was validated earlier, never leave the loopback origin.
    if urlsplit(target).hostname not in LOOPBACK or urlsplit(target).netloc != urlsplit(origin).netloc:
        raise ValueError("validation replays only against a loopback origin")
    assert_fetch_url(target)
    request = Request(target, method=probe["method"], headers={"User-Agent": "agentic-assurance-validate"})
    try:
        response = (opener or no_redirect_opener()).open(request, timeout=10)
    except HTTPError as exc:
        response = exc
    with response:
        return response.status, response.read(MAX_BODY + 1)[:MAX_BODY].decode("utf-8", errors="replace")


def matched(expect: dict, status: int, body: str) -> bool:
    """Every stated condition must hold."""
    return (expect["status"] is None or status == expect["status"]) \
        and (expect["body_contains"] is None or expect["body_contains"] in body)


def validate(candidates: list[dict], url: str, opener=None) -> list[dict]:
    """Each candidate with a `validation` entry. Raises ValueError for a non-loopback origin."""
    origin = loopback_origin(url)
    results = []
    for candidate in candidates:
        probe = candidate.get("probe")
        problem = "no probe" if probe is None else probe_problem(probe)
        if problem:
            results.append({**candidate, "validation": {"status": UNVALIDATED, "reason": problem}})
            continue
        try:
            status, body = replay(origin, probe, opener)
        except OSError as exc:  # URLError is an OSError
            results.append({**candidate, "validation": {"status": UNVALIDATED, "reason": f"app unreachable: {type(exc).__name__}"}})
            continue
        outcome = CONFIRMED if matched(probe["vulnerable_if"], status, body) else NOT_REPRODUCED
        results.append({**candidate, "validation": {"status": outcome, "http_status": status}})
    return results


def summary(validated: list[dict]) -> dict[str, int]:
    counts = {CONFIRMED: 0, NOT_REPRODUCED: 0, UNVALIDATED: 0}
    for candidate in validated:
        counts[candidate["validation"]["status"]] += 1
    return counts
