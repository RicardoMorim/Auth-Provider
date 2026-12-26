"""Gate 03: invariants the browser enforces, checked on the running app.

Strict CSP and Trusted Types hold at execution even for what slips past the
compile and commit gates. This module verifies that every probed response
actually ships them, that nonces rotate, and that Fetch Metadata resource
isolation refuses cross-site subresource requests.
"""

from base64 import b64encode
from contextlib import contextmanager
from hashlib import sha256, sha384, sha512
from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPException, HTTPSConnection
import json
import math
import os
from pathlib import Path
from urllib.parse import quote, urlsplit
import re
import socket
import tempfile
import time

from .http_probe import no_redirect_opener, validate_base_url
from .process import child_env, start_group, stop_group
from .route_discovery import (Route, discover_routes, flow_writes, parse_contamination_probes,
                              parse_counterfactual_probes, parse_error_probes, parse_flow_probes,
                              parse_identities, parse_isolation_probes, parse_ownership_probes,
                              parse_reachability_probes, parse_semantic_probes, parse_xsrf_probes,
                              parse_authorization_matrix)


HASH_OR_NONCE = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")
ONE_YEAR = 31_536_000
CROSS_SITE_SUBRESOURCE = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script"}
SAME_ORIGIN_FETCH = {"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}
FOREIGN_ORIGIN = "https://assurance.invalid"  # an origin that is never the app's own
CROSS_SITE_FETCH = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Origin": FOREIGN_ORIGIN}
CROSS_SITE_NAVIGATION = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-User": "?1"}
# Another identity, or nobody, asking for someone else's resource: refused, or hidden as not found. Never a 2xx, 3xx or 5xx.
DENIED = frozenset({401, 403, 404})


def _source(token: str) -> str:
    """Keywords are case-insensitive; nonce/hash values are not, so only their prefix is lowered."""
    lowered = token.lower()
    for prefix in HASH_OR_NONCE:
        if lowered.startswith(prefix):
            return prefix + token[len(prefix):]
    return lowered


def parse_csp(values):
    """Enforced policies only; each header may carry several comma-separated policies."""
    policies = []
    for value in values:
        for policy in value.split(","):
            directives = {}
            for part in policy.split(";"):
                tokens = part.split()
                if tokens and tokens[0].lower() not in directives:
                    directives[tokens[0].lower()] = [_source(t) for t in tokens[1:]]
            if directives:
                policies.append(directives)
    return policies


def _strict_script(policy):
    sources = policy.get("script-src", policy.get("default-src"))
    if sources is None:
        return "no script-src or default-src"
    if not any(s.startswith(HASH_OR_NONCE) for s in sources):
        return "script-src has no nonce or hash"
    if "'unsafe-eval'" in sources:
        return "script-src allows 'unsafe-eval'"
    if "'strict-dynamic'" not in sources and any(not s.startswith("'") for s in sources):
        return "host/scheme allowlist without 'strict-dynamic' is bypassable"
    return ""


def _object_none(policy):
    sources = policy["object-src"] if "object-src" in policy else policy.get("default-src")
    return sources == ["'none'"]


def _token(value: str) -> str:
    return value.split(";")[0].strip().lower()


def evaluate_headers(headers, *, kind: str, https: bool):
    """headers: lowercase name -> list of values. Returns [(check, error or "")]."""
    first = lambda name: (headers.get(name) or [""])[0]
    policies = parse_csp(headers.get("content-security-policy", []))
    results = []
    if kind == "document":
        reasons = [_strict_script(p) for p in policies] or ["no enforced Content-Security-Policy (report-only does not count)"]
        results.append(("strict-csp", "" if "" in reasons else "; ".join(sorted(set(reasons)))))
        results.append(("csp-object-src", "" if any(_object_none(p) for p in policies) else "object-src 'none' missing"))
        results.append(("csp-base-uri", "" if any(p.get("base-uri") in (["'none'"], ["'self'"]) for p in policies) else "base-uri 'none' or 'self' missing"))
        results.append(("trusted-types", "" if any("'script'" in p.get("require-trusted-types-for", []) for p in policies) else "require-trusted-types-for 'script' missing"))
        coop = _token(first("cross-origin-opener-policy"))
        results.append(("coop", "" if coop in {"same-origin", "same-origin-allow-popups", "noopener-allow-popups"} else "Cross-Origin-Opener-Policy same-origin missing"))
    framing = any("frame-ancestors" in p and "*" not in p["frame-ancestors"] for p in policies) or _token(first("x-frame-options")) in {"deny", "sameorigin"}
    results.append(("framing", "" if framing else "frame-ancestors or X-Frame-Options missing"))
    results.append(("nosniff", "" if _token(first("x-content-type-options")) == "nosniff" else "X-Content-Type-Options: nosniff missing"))
    results.append(("corp", "" if _token(first("cross-origin-resource-policy")) in {"same-origin", "same-site"} else "Cross-Origin-Resource-Policy missing"))
    if https:
        match = re.search(r"max-age\s*=\s*(\d+)", first("strict-transport-security"), re.IGNORECASE)
        results.append(("hsts", "" if match and int(match.group(1)) >= ONE_YEAR else "Strict-Transport-Security max-age >= 1 year missing"))
    return results


def nonces(headers) -> set[str]:
    return {s for policy in parse_csp(headers.get("content-security-policy", [])) for values in policy.values()
            for s in values if s.startswith("'nonce-")}


# Non-JavaScript <script> types are data blocks: the browser never executes them, so CSP does not gate them.
EXECUTABLE_SCRIPT_TYPES = {"", "module", "text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript"}
HASHES = {"'sha256-": sha256, "'sha384-": sha384, "'sha512-": sha512}


class _Scripts(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.scripts, self._open = [], None

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self._open = {"attrs": {k.lower(): v or "" for k, v in attrs}, "text": ""}

    def handle_data(self, data):
        if self._open is not None:
            self._open["text"] += data

    def handle_endtag(self, tag):
        if tag == "script" and self._open is not None:
            self.scripts.append(self._open)
            self._open = None


def blocked_scripts(body: str, headers) -> list[str]:
    """Executable scripts the enforced CSP would refuse: a strict policy that breaks the page
    is not a deployed control (and invites weakening it). Each script needs the response nonce
    or, when inline, a hash listed in the policy."""
    policies = parse_csp(headers.get("content-security-policy", []))
    parser = _Scripts()
    parser.feed(body)
    blocked = []
    for script in parser.scripts:
        attrs = script["attrs"]
        if attrs.get("type", "").strip().lower() not in EXECUTABLE_SCRIPT_TYPES:
            continue
        label = attrs.get("src") or f"inline:{script['text'].strip()[:40]}"
        for policy in policies:
            sources = policy.get("script-src", policy.get("default-src", []))
            if f"'nonce-{attrs.get('nonce', '')}'" in sources and attrs.get("nonce"):
                continue
            if "src" not in attrs and any(
                    f"{prefix}{b64encode(digest(script['text'].encode()).digest()).decode()}'" in sources
                    for prefix, digest in HASHES.items()):
                continue
            blocked.append(label)
            break
    return blocked


def _runtime_address(parsed) -> str:
    if parsed.scheme not in {"http", "https"} or parsed.username is not None or parsed.password is not None:
        raise ValueError("runtime requires an HTTP(S) loopback URL without credentials")
    if parsed.hostname in {"localhost", "127.0.0.1"}:
        return "127.0.0.1"
    if parsed.hostname == "::1":
        return "::1"
    raise ValueError("runtime probes require a loopback target (localhost, 127.0.0.1 or ::1)")


def _runtime_origin(base: str) -> str:
    parsed = validate_base_url(base)
    address = _runtime_address(parsed)
    host = "[::1]" if address == "::1" else address
    return f"{parsed.scheme}://{host}" + (f":{parsed.port}" if parsed.port is not None else "")


def _fetch(url, extra=None, body=False, method="GET", data=None):
    parsed = urlsplit(url)
    address = _runtime_address(parsed)
    target = parsed.path or "/"
    if parsed.query:
        target += "?" + parsed.query
    if not target.startswith("/") or target.startswith("//"):
        raise ValueError("runtime requests require an origin-relative path")
    # A fixed socket destination and origin-form request prevent DNS, proxy and redirect escapes.
    connect = HTTPSConnection if parsed.scheme == "https" else HTTPConnection
    connection = connect(address, parsed.port, timeout=10)
    try:
        connection.request(method, target, body=data,
                           headers={"User-Agent": "agentic-assurance-runtime", **(extra or {})})
        with connection.getresponse() as response:
            content = response.read(1_000_001)
            names = {key.lower() for key in response.headers.keys()}
            headers = {name: response.headers.get_all(name) or [] for name in names}
            if body and body != "bytes":
                content = content.decode("utf-8", errors="replace")
            return response.status, headers, content if body else None
    finally:
        connection.close()


def _api_content_type_error(headers) -> str:
    value = (headers.get("content-type") or [""])[0]
    parts = [part.strip().lower() for part in value.split(";")]
    return "" if parts and parts[0] == "application/json" and "charset=utf-8" in parts[1:] else \
        f"expected Content-Type application/json; charset=utf-8, got {value or 'none'}"


def _cors_error(headers) -> str:
    origin = _token((headers.get("access-control-allow-origin") or [""])[0])
    credentials = _token((headers.get("access-control-allow-credentials") or [""])[0])
    return "Access-Control-Allow-Origin: * must not be combined with Access-Control-Allow-Credentials: true" \
        if origin == "*" and credentials == "true" else ""


LEAK_MARKERS = (
    (re.compile(r"traceback \(most recent call last\)|exceptiongroup", re.IGNORECASE), "Python traceback"),
    (re.compile(r"(?:fastapi|starlette|werkzeug|django|express|spring(?: boot)?)\s+v?(?:\d+\.)+\d+", re.IGNORECASE),
     "framework version"),
)


def _error_leak_error(status: int, headers, body: str) -> str:
    if not 400 <= status <= 599:
        return ""
    for pattern, label in LEAK_MARKERS:
        if pattern.search(body):
            return f"{label} leaked in an HTTP {status} response"
    server = _token((headers.get("server") or [""])[0])
    if re.search(r"(?:uvicorn|werkzeug|express|gunicorn|spring)", server, re.IGNORECASE) and re.search(r"\d", server):
        return f"framework server version leaked in an HTTP {status} response: {server}"
    return ""


def _runtime_routes(paths, routes) -> list[Route]:
    """Keep the long-standing path-only probe API while accepting discovery route records."""
    combined = {(path, "GET"): Route(path) for path in paths}
    for raw in routes or ():
        if isinstance(raw, Route):
            route = raw
        elif isinstance(raw, dict):
            route = Route(raw.get("path", ""), str(raw.get("method", "GET")).upper(), bool(raw.get("expects_json", False)))
        else:
            raise ValueError("runtime routes must be Route records or mappings")
        if not route.path.startswith("/") or route.path.startswith("//") or "#" in route.path or "?" in route.path:
            raise ValueError("runtime route path must be an absolute same-origin path")
        if route.method not in {"GET", "HEAD", "OPTIONS"}:
            raise ValueError("runtime automatic probes may use only GET, HEAD or OPTIONS")
        combined[(route.path, route.method)] = route
    return [combined[key] for key in sorted(combined)]


def _route_label(route: Route) -> str:
    return route.path if route.method == "GET" else f"{route.method} {route.path}"


def _identity_header(variable: str) -> tuple[dict, str]:
    """({Authorization: value}, "") or ({}, why the identity cannot be used). The value never appears in a check."""
    value = os.environ.get(variable, "").strip()
    if not value:
        return {}, f"{variable} is not set in the protected job, so this identity cannot authenticate"
    if "\r" in value or "\n" in value:
        return {}, f"{variable} must be one Authorization header value (no line breaks)"
    return {"Authorization": value}, ""


def _status_for(base: str, path: str, headers: dict) -> int:
    return _fetch(base.rstrip("/") + path, {**SAME_ORIGIN_FETCH, **headers})[0]


def _ownership_checks(base: str, probes, identities, add):
    """BOLA/IDOR: the owner reads the resource (else the probe proves nothing), and neither another user nor an
    anonymous caller may. A declared probe that cannot run is a failure, never a skip."""
    variables = parse_identities(identities)
    for item in parse_ownership_probes(probes, identities):
        label = f"ownership:{item.path}"
        owner, problem = _identity_header(variables[item.owner])
        other, other_problem = _identity_header(variables[item.other])
        if problem or other_problem:
            add(f"{label}:identities", problem or other_problem)
            continue
        status = _status_for(base, item.path, owner)
        add(f"{label}:owner-reads", "" if 200 <= status < 300 else
            f"{item.owner} got {status} for their own resource: the probe proves nothing (fix the seed data or the path)")
        if not 200 <= status < 300:
            continue  # a denied owner would make every denial below vacuous
        for name, headers, who in (("other-denied", other, item.other), ("anonymous-denied", {}, "an anonymous caller")):
            answer = _status_for(base, item.path, headers)
            add(f"{label}:{name}", "" if answer in DENIED else
                f"{who} got {answer} for {item.owner}'s resource, expected 401, 403 or 404 (broken object-level authorization)")


_WRITE_AUTHORITY = object()


JSON_TYPE = "application/json"


def _authorization_read(base, item, allowed, denied, label, add):
    status = _status_for(base, item["path"], allowed)
    add(label + ":positive", "" if 200 <= status < 300 else f"allowed identity returned {status}; denial would prove nothing")
    if 200 <= status < 300:
        status = _status_for(base, item["path"], denied)
        add(label + ":denied", "" if status in DENIED else f"denied identity returned {status}, expected 401, 403 or 404")


def _authorization_write(base, item, allowed, denied, label, add):
    method = item["method"]
    payload = item["body"].encode("utf-8")
    headers = {**SAME_ORIGIN_FETCH, **allowed, "Content-Type": JSON_TYPE}
    status = _fetch(base.rstrip("/") + item["control_path"], headers, method=method, data=payload)[0]
    add(label + ":positive", "" if 200 <= status < 300 else f"allowed control returned {status}; denial would prove nothing")
    if not 200 <= status < 300:
        return
    read_url = base.rstrip("/") + item["read_path"]
    before_status, _, before = _fetch(read_url, {**SAME_ORIGIN_FETCH, **allowed}, body="bytes")
    if not 200 <= before_status < 300 or len(before) > 1000000:
        add(label + ":state", "could not read complete state before denied write")
        return
    status = _fetch(base.rstrip("/") + item["path"], {**SAME_ORIGIN_FETCH, **denied, "Content-Type": JSON_TYPE}, method=method, data=payload)[0]
    add(label + ":denied", "" if status in DENIED else f"denied identity returned {status}, expected 401, 403 or 404")
    after_status, _, after = _fetch(read_url, {**SAME_ORIGIN_FETCH, **allowed}, body="bytes")
    add(label + ":state", "" if 200 <= after_status < 300 and len(after) <= 1000000 and before == after else "state changed or could not be read after denied write")


def _authorization_checks(base, probes, identities, add, authority):
    variables = parse_identities(identities)
    items = parse_authorization_matrix(probes, identities)
    if items and validate_base_url(base).hostname not in {"127.0.0.1", "::1"}:
        add("authorization:safety", "authorization matrix requires a literal loopback target")
        return
    for index, item in enumerate(items):
        label = f"authorization:{index}:{item['scenario']}"
        allowed, problem = _identity_header(variables[item["allowed"]])
        denied, other_problem = _identity_header(variables[item["denied"]])
        if problem or other_problem:
            add(label + ":identities", problem or other_problem)
        elif item["method"] == "GET":
            _authorization_read(base, item, allowed, denied, label, add)
        elif authority is _WRITE_AUTHORITY:
            _authorization_write(base, item, allowed, denied, label, add)
        else:
            add(label + ":safety", "writes require an explicitly disposable assurance-started loopback runtime")


_MISSING = object()


def _json_field(value, field: str):
    """Dotted JSON lookup (`a.b.0.c`); _MISSING when any hop is absent. Never evaluates code."""
    current = value
    for part in field.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return _MISSING
    return current


def _is_number(value) -> bool:
    return type(value) in (int, float) and (type(value) is int or math.isfinite(value))


def _same_json(left, right) -> bool:
    """JSON equality that does not conflate true with 1."""
    if type(left) is bool or type(right) is bool:
        return type(left) is type(right) and left == right
    if _is_number(left) and _is_number(right):
        return left == right
    return type(left) is type(right) and left == right


def _status_matches(status: int, expect) -> bool:
    if expect is None:
        return 200 <= status < 300
    if isinstance(expect, list):
        return status in expect
    return status == expect


def _status_detail(status: int, expect) -> str:
    wanted = "2xx" if expect is None else str(expect)
    return f"expected {wanted}, got {status}"


def _parse_json(body: str):
    try:
        return json.loads(body), ""
    except (json.JSONDecodeError, ValueError):
        return None, "response body is not valid JSON"


def _compare(left, op: str, right) -> bool:
    if op == "eq":
        return _same_json(left, right)
    if op == "ne":
        return not _same_json(left, right)
    if op in {"gt", "lt", "gte", "lte"}:
        if not (_is_number(left) and _is_number(right)) and not (isinstance(left, str) and isinstance(right, str)):
            return False
        return {"gt": left > right, "lt": left < right, "gte": left >= right, "lte": left <= right}[op]
    if op == "contains" and isinstance(left, (str, list)):
        return right in left
    if op == "not_contains" and isinstance(left, (str, list)):
        return right not in left
    return False


def _assertion_error(data, assertion: dict) -> str:
    actual = _json_field(data, assertion["field"])
    op = assertion["op"]
    if op == "exists":
        return "" if actual is not _MISSING else f"{assertion['field']} is missing"
    if op == "absent":
        return "" if actual is _MISSING else f"{assertion['field']} is present but must be absent"
    if actual is _MISSING:
        return f"{assertion['field']} is missing"
    if not _compare(actual, op, assertion["value"]):
        return f"{assertion['field']} does not satisfy {op} {assertion['value']!r}"
    return ""


def _fetch_text(base: str, path: str, headers: dict, *, method: str = "GET", data: bytes | None = None):
    extra = {**SAME_ORIGIN_FETCH, **headers}
    if data is not None:
        extra["Content-Type"] = JSON_TYPE
    status, _, body = _fetch(base.rstrip("/") + path, extra, body=True, method=method, data=data)
    return status, body if isinstance(body, str) else body.decode("utf-8", errors="replace")


def _resolve_identity(variables: dict, name, label: str, add) -> dict | None:
    """Identity headers for a probe, or None after recording why it cannot run (fail closed, no request)."""
    if name is None:
        return {}
    headers, problem = _identity_header(variables[name])
    if problem:
        add(label + ":identities", problem)
        return None
    return headers


def _marker_checks(body: str, item: dict, label: str, add):
    """contains / absent_contains / JSON assertions for one already-fetched response."""
    if "contains" in item:
        missing = [marker for marker in item["contains"] if marker not in body]
        add(label + ":contains", "" if not missing else f"response is missing declared marker(s): {missing!r}")
    if "absent_contains" in item:
        present = [marker for marker in item["absent_contains"] if marker in body]
        add(label + ":absent-contains", "" if not present else f"response contains forbidden marker(s): {present!r}")
    if "assertions" in item:
        data, problem = _parse_json(body)
        if problem:
            add(label + ":assertions", problem)
        else:
            errors = [error for assertion in item["assertions"] if (error := _assertion_error(data, assertion))]
            add(label + ":assertions", "; ".join(errors))


def _read_probe_checks(base, items, identities, add, *, label: str, default_status):
    variables = parse_identities(identities)
    for item in items:
        probe_label = f"{label}:{item['name']}"
        headers = _resolve_identity(variables, item.get("identity"), probe_label, add)
        if headers is None:
            continue
        status, body = _fetch_text(base, item["path"], headers)
        if label == "reachability":
            expected = item.get("expect_status")
            if item.get("expect") == "reachable" and expected is None:
                add(probe_label + ":status", "" if status != 404 and status < 500
                    else f"declared reachable path answered {status} in the production-mode runtime")
            else:
                add(probe_label + ":status", "" if _status_matches(status, expected) else _status_detail(status, expected))
            continue
        expect = item.get("expect_status", default_status)
        add(probe_label + ":status", "" if _status_matches(status, expect) else _status_detail(status, expect))
        _marker_checks(body, item, probe_label, add)


def _isolation_checks(base, items, identities, add):
    variables = parse_identities(identities)
    for item in items:
        probe_label = f"isolation:{item['name']}"
        resolved, problem = {}, ""
        for name in dict.fromkeys(item["sequence"]):
            headers, problem = _identity_header(variables[name])
            if problem:
                break
            resolved[name] = headers
        if problem:
            add(probe_label + ":identities", problem)
            continue
        for index, name in enumerate(item["sequence"], 1):
            status, body = _fetch_text(base, item["path"], resolved[name])
            errors = []
            if not 200 <= status < 300:
                errors.append(f"{name} got {status}, expected 2xx")
            if item["markers"][name] not in body:
                errors.append(f"{name} response is missing its own marker")
            leaked = [other for other, marker in item["markers"].items() if other != name and marker in body]
            if leaked:
                errors.append(f"{name} response leaked marker(s) of {', '.join(sorted(leaked))}")
            add(f"{probe_label}:step{index}:{name}", "; ".join(errors))


def _counterfactual_checks(base, items, identities, add):
    variables = parse_identities(identities)
    for item in items:
        probe_label = f"counterfactual:{item['name']}"
        headers = _resolve_identity(variables, item.get("identity"), probe_label, add)
        if headers is None:
            continue
        status, body = _fetch_text(base, item["baseline_path"], headers)
        if not 200 <= status < 300:
            add(probe_label + ":baseline", f"baseline got {status}; sensitivity would prove nothing")
            continue
        baseline_data, problem = _parse_json(body)
        baseline = _MISSING if problem else _json_field(baseline_data, item["field"])
        if baseline is _MISSING:
            add(probe_label + ":baseline", problem or f"baseline field {item['field']} is missing")
            continue
        add(probe_label + ":baseline", "")
        status, body = _fetch_text(base, item["variant_path"], headers)
        if not 200 <= status < 300:
            add(probe_label + ":variant", f"variant got {status}, expected 2xx")
            continue
        variant_data, problem = _parse_json(body)
        variant = _MISSING if problem else _json_field(variant_data, item["field"])
        if variant is _MISSING:
            add(probe_label + ":variant", problem or f"variant field {item['field']} is missing")
            continue
        op, error = item["op"], ""
        if op == "changed":
            error = "" if not _same_json(baseline, variant) else f"{item['field']} did not change"
        elif op == "unchanged":
            error = "" if _same_json(baseline, variant) else f"{item['field']} changed but must be unchanged"
        elif not _compare(variant, op, baseline):
            error = f"variant {item['field']} does not satisfy {op} baseline"
        add(probe_label + ":sensitivity", error)


def _substitute(text: str, captures: dict, label: str, add, *, mode: str = "raw") -> str | None:
    """Replace {capture} placeholders. A captured value comes from the app under test, so it is never
    spliced in raw: path captures are URL-quoted as one segment, body captures are JSON-string-escaped,
    and marker searches use the raw value (a plain substring test changes no request)."""
    refs = sorted(set(re.findall(r"\{([a-z][a-z0-9_]*)\}", text)))
    unknown = [name for name in refs if name not in captures]
    if unknown:
        add(label, f"capture(s) unavailable: {', '.join(unknown)}")
        return None
    for name in refs:
        value = captures[name]
        if mode == "path":
            value = quote(value, safe="")
        elif mode == "body":
            value = json.dumps(value, ensure_ascii=False)[1:-1]
        text = text.replace("{" + name + "}", value)
    return text


def _capture_text(value) -> str | None:
    if isinstance(value, str):
        return value
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) in (int, float):
        return str(value)
    return None


def _flow_checks(base, items, identities, add, authority):
    parsed = parse_flow_probes(items, identities)
    if not parsed:
        return
    variables = parse_identities(identities)
    literal = validate_base_url(base).hostname in {"127.0.0.1", "::1"}
    for item in parsed:
        probe_label = f"flow:{item['name']}"
        writes = any(step["method"] not in {"GET", "HEAD", "OPTIONS"} for step in item["steps"])
        if writes and not literal:
            add(probe_label + ":safety", "flow writes require a literal loopback target")
            continue
        if writes and authority is not _WRITE_AUTHORITY:
            add(probe_label + ":safety", "flow writes require an explicitly disposable assurance-started loopback runtime")
            continue
        resolved, problem = {}, ""
        for name in dict.fromkeys(step.get("identity") for step in item["steps"] if step.get("identity")):
            headers, problem = _identity_header(variables[name])
            if problem:
                break
            resolved[name] = headers
        if problem:
            add(probe_label + ":identities", problem)
            continue
        captures: dict[str, str] = {}
        for index, step in enumerate(item["steps"], 1):
            step_label = f"{probe_label}:step{index}"
            path = _substitute(step["path"], captures, step_label + ":capture", add, mode="path")
            body_text = _substitute(step.get("body", ""), captures, step_label + ":capture", add, mode="body") if step.get("body") else step.get("body", "")
            if path is None or body_text is None:
                break
            headers = resolved.get(step.get("identity"), {}) if step.get("identity") else {}
            data = body_text.encode("utf-8") if step["method"] not in {"GET", "HEAD", "OPTIONS"} else None
            status, body = _fetch_text(base, path, headers, method=step["method"], data=data)
            expect = step.get("expect_status")
            status_error = "" if _status_matches(status, expect) else _status_detail(status, expect)
            add(step_label + ":status", status_error)
            if status_error:
                break
            if step.get("capture"):
                data_json, problem = _parse_json(body)
                captured_value = _MISSING if problem else _json_field(data_json, step["capture_field"])
                text = None if captured_value is _MISSING else _capture_text(captured_value)
                if text is None:
                    add(step_label + ":capture", problem or f"capture field {step['capture_field']} is missing or not a scalar")
                    break
                captures[step["capture"]] = text
            substituted = dict(step)
            for key in ("contains", "absent_contains"):
                if key in substituted:
                    values = []
                    for value in substituted[key]:
                        replaced = _substitute(value, captures, step_label + ":capture", add)
                        if replaced is None:
                            values = None
                            break
                        values.append(replaced)
                    if values is None:
                        substituted[key] = []
                    else:
                        substituted[key] = values
            _marker_checks(body, substituted, step_label, add)


def _extension_checks(base, *, identities, add, authority, semantic_probes=None, reachability_probes=None,
                      contamination_probes=None, isolation_probes=None, counterfactual_probes=None, flow_probes=None):
    """Gate 03 extension probes: one engine behind the reviewed semantic, reachability, contamination,
    isolation, counterfactual and cross-module declarations. Declaration errors fail closed as a check."""
    try:
        _read_probe_checks(base, parse_semantic_probes(semantic_probes, identities), identities, add,
                           label="semantic", default_status=200)
        _read_probe_checks(base, parse_reachability_probes(reachability_probes, identities), identities, add,
                           label="reachability", default_status=None)
        _read_probe_checks(base, parse_contamination_probes(contamination_probes, identities), identities, add,
                           label="contamination", default_status=None)
        _isolation_checks(base, parse_isolation_probes(isolation_probes, identities), identities, add)
        _counterfactual_checks(base, parse_counterfactual_probes(counterfactual_probes, identities), identities, add)
        _flow_checks(base, flow_probes, identities, add, authority)
    except (OSError, HTTPException) as exc:
        add("extensions:transport", f"extension probe could not complete: {type(exc).__name__}")


def _probe_route(base: str, route, *, kind: str, https: bool, add):
    label = _route_label(route)
    url = base.rstrip("/") + route.path
    headers = CROSS_SITE_NAVIGATION if kind == "document" else {**SAME_ORIGIN_FETCH, "Origin": FOREIGN_ORIGIN}
    status, first, body = _fetch(url, headers, body=True, method=route.method)
    expected = 200 <= status < (300 if kind == "document" else 500)
    if not expected:
        add(f"{label}:status", f"expected {'2xx' if kind == 'document' else 'a non-5xx answer'} for {label}, got {status}")
        return None if kind == "document" else (status, first, body, label)
    for name, error in evaluate_headers(first, kind=kind, https=https):
        add(f"{label}:{name}", error)
    if kind == "api":
        _probe_api_route(route, status, first, body, label, add)
    else:
        _probe_document_route(url, route, first, body, label, add)
    return status, first, body, label


def _probe_api_route(route, status: int, headers, body: str, label: str, add):
    if route.expects_json:
        add(f"{label}:content-type", _api_content_type_error(headers))
    add(f"{label}:cors", _cors_error(headers))
    add(f"{label}:error-leak", _error_leak_error(status, headers, body))


def _probe_document_route(url: str, route, first, body: str, label: str, add):
    blocked = blocked_scripts(body, first)
    add(f"{label}:scripts-match-csp", f"{len(blocked)} executable script(s) lack the response nonce or a listed hash, "
        f"so the CSP breaks the page: {', '.join(blocked[:3])}" if blocked else "")
    _, second, _ = _fetch(url, CROSS_SITE_NAVIGATION, method=route.method)
    reused = nonces(first) & nonces(second)
    add(f"{label}:nonce-rotation", f"CSP nonce reused across responses: {sorted(reused)[0]}" if reused else "")


def _probe_preflight(base: str, discovered, error_probes, *, kind: str, https: bool, add):
    for path in sorted({route.path for route in discovered}):
        status, headers, _ = _fetch(base.rstrip("/") + path,
                                 {"Origin": FOREIGN_ORIGIN, "Access-Control-Request-Method": "GET"}, method="OPTIONS")
        error = _cors_error(headers)
        if status >= 500:
            error = error or f"preflight request returned {status}, expected a non-5xx answer"
        add(f"{path}:cors-preflight", error)
    for route, expected in parse_error_probes(error_probes):
        label = _route_label(route)
        status, headers, body = _fetch(base.rstrip("/") + route.path,
                                       {**SAME_ORIGIN_FETCH, "Origin": FOREIGN_ORIGIN}, body=True,
                                       method=route.method)
        add(f"{label}:status", "" if status == expected else f"expected status {expected} for {label}, got {status}")
        for name, error in evaluate_headers(headers, kind=kind, https=https):
            add(f"{label}:{name}", error)
        add(f"{label}:cors", _cors_error(headers))
        add(f"{label}:error-leak", _error_leak_error(status, headers, body))


def _probe_xsrf_isolation(base: str, xsrf_probes, isolated_paths, add):
    for route in parse_xsrf_probes(xsrf_probes):
        # A form post from another site is a navigation; a script from another site is a cors fetch. Both must be refused.
        for name, headers in (("xsrf-navigation", CROSS_SITE_NAVIGATION), ("xsrf-cross-origin", CROSS_SITE_FETCH)):
            status, _, _ = _fetch(base.rstrip("/") + route.path, headers, method=route.method)
            add(f"{_route_label(route)}:{name}",
                "" if status == 403 else f"cross-site {route.method} answered {status}, expected 403 (state-changing request not isolated)")
    for path in isolated_paths:
        url = base.rstrip("/") + path
        cross, _, _ = _fetch(url, CROSS_SITE_SUBRESOURCE)
        same, _, _ = _fetch(url, SAME_ORIGIN_FETCH)
        legacy, _, _ = _fetch(url)
        add(f"{path}:fetch-metadata", "" if cross == 403 else f"cross-site no-cors request answered {cross}, expected 403")
        add(f"{path}:fetch-metadata-allows-same-origin",
            "" if same != 403 and legacy != 403 else "same-origin or legacy request was refused; the policy must not block everything")


def probe(base: str, *, kind: str, paths, isolated_paths, routes=None, error_probes=None, xsrf_probes=None,
          ownership_probes=None, identities=None, authorization_matrix=None, semantic_probes=None,
          reachability_probes=None, contamination_probes=None, isolation_probes=None,
          counterfactual_probes=None, flow_probes=None, _write_authority=None):
    try:
        origin = _runtime_origin(base)
    except ValueError as exc:
        return [{"name": "runtime:target", "status": "failed", "detail": str(exc)}]
    checks = []

    def add(name, error):
        checks.append({"name": f"runtime:{name}", "status": "failed" if error else "passed", "detail": error})

    discovered = _runtime_routes(paths, routes)
    for route in discovered:
        _probe_route(base, route, kind=kind, https=origin.startswith("https://"), add=add)
    if kind == "api":
        # Browser preflight has no state-changing body. A server may intentionally decline CORS; only an
        # observed permissive wildcard-with-credentials response is unsafe.
        _probe_preflight(base, discovered, error_probes, kind=kind, https=origin.startswith("https://"), add=add)
    _ownership_checks(base, ownership_probes, identities, add)
    try:
        _authorization_checks(base, authorization_matrix, identities, add, _write_authority)
    except (OSError, HTTPException) as exc:
        add("authorization:transport", f"authorization probe could not complete: {type(exc).__name__}")
    try:
        _extension_checks(base, identities=identities, add=add, authority=_write_authority,
                          semantic_probes=semantic_probes, reachability_probes=reachability_probes,
                          contamination_probes=contamination_probes, isolation_probes=isolation_probes,
                          counterfactual_probes=counterfactual_probes, flow_probes=flow_probes)
    except ValueError as exc:
        add("extensions:declaration", str(exc))
    _probe_xsrf_isolation(base, xsrf_probes, isolated_paths, add)
    return checks


def _wait_ready(base: str, proc, timeout: int):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            return f"server exited with code {proc.returncode} before becoming ready"
        try:
            _fetch(base.rstrip("/") + "/")
            return ""
        except (OSError, HTTPException):
            time.sleep(0.5)
    return f"server not ready within {timeout}s"


def _identity_env(spec: dict) -> dict[str, str]:
    """The declared test identities reach the app under test, so its seed step can create matching users. They are
    sent to it as Authorization headers anyway; no other variable of the protected job is passed along."""
    names = parse_identities(spec.get("identities")).values()
    return {name: os.environ[name] for name in names if os.environ.get(name)}


@contextmanager
def running_app(project: Path, spec: dict):
    """Start the policy's `runtime.start` on loopback, wait until it answers, yield its origin and always stop it.
    Raises ValueError when the profile has nothing to start or the app does not come up (the caller reports it)."""
    if spec.get("kind") not in {"document", "api"} or not spec.get("start") or not spec.get("url"):
        raise ValueError("the policy has no runtime.start and runtime.url to start the application with")
    origin = _runtime_origin(spec["url"])
    proc = None
    with tempfile.TemporaryFile() as log:
        try:
            proc = start_group(project, spec["start"], child_env({**_identity_env(spec), **spec["env"]}), log)
            error = _wait_ready(spec["url"], proc, spec["ready_timeout"])
            if error:
                log.seek(0)
                tail = log.read()[-1500:].decode("utf-8", errors="replace")
                raise ValueError(f"{error}\n{tail}".strip())
            yield origin
        finally:
            stop_group(proc)


def _write_safety_error(spec):
    parsed = validate_base_url(spec["url"])
    if not spec.get("disposable") or not spec.get("start") or parsed.hostname not in {"127.0.0.1", "::1"}:
        return "writes require disposable=true, runtime.start and a literal loopback address"
    try:
        with socket.create_connection((parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)), timeout=1):
            return "runtime port is already in use"
    except OSError:
        return ""


def _run_ready_runtime(project, spec, proc, writes):
    check_name = "runtime:discovery"
    try:
        routes = discover_routes(project, _runtime_origin(spec["url"]), spec, no_redirect_opener(direct=True))
    except ValueError as exc:
        return [{"name": check_name, "status": "failed", "detail": str(exc)}]
    if spec.get("discovery", "none") != "none" and not routes and not spec.get("paths", []):
        return [{"name": check_name, "status": "failed", "detail": "no safe discovered route or configured path to probe"}]
    try:
        return probe(spec["url"], kind=spec["kind"], paths=spec.get("paths", []),
                     isolated_paths=spec.get("isolated_paths", []), routes=routes,
                     error_probes=spec.get("error_probes"), xsrf_probes=spec.get("xsrf_probes"),
                     ownership_probes=spec.get("ownership_probes"), identities=spec.get("identities"),
                     authorization_matrix=spec.get("authorization_matrix"),
                     semantic_probes=spec.get("semantic_probes"), reachability_probes=spec.get("reachability_probes"),
                     contamination_probes=spec.get("contamination_probes"), isolation_probes=spec.get("isolation_probes"),
                     counterfactual_probes=spec.get("counterfactual_probes"), flow_probes=spec.get("flow_probes"),
                     _write_authority=_WRITE_AUTHORITY if writes and proc is not None and proc.poll() is None else None)
    except ValueError as exc:
        return [{"name": check_name, "status": "failed", "detail": str(exc)}]


def run_runtime(project: Path, spec: dict):
    if not spec["url"]:
        return [{"name": "runtime", "status": "missing", "detail": "No runtime url configured; Gate 03 cannot run"}]
    try:
        _runtime_origin(spec["url"])
    except ValueError as exc:
        return [{"name": "runtime:target", "status": "failed", "detail": str(exc)}]
    writes = any(item["method"] != "GET" for item in parse_authorization_matrix(spec.get("authorization_matrix"), spec.get("identities"))) \
        or flow_writes(spec.get("flow_probes"), spec.get("identities"))
    error = _write_safety_error(spec) if writes else ""
    if error:
        return [{"name": "runtime:authorization:safety", "status": "failed", "detail": error}]
    proc = None
    with tempfile.TemporaryFile() as log:
        try:
            if spec["start"]:
                proc = start_group(project, spec["start"], child_env({**_identity_env(spec), **spec["env"]}), log)
            error = _wait_ready(spec["url"], proc, spec["ready_timeout"])
            if error:
                log.seek(0)
                tail = log.read()[-1500:].decode("utf-8", errors="replace")
                return [{"name": "runtime:start", "status": "failed", "detail": f"{error}\n{tail}".strip()}]
            return _run_ready_runtime(project, spec, proc, writes)
        finally:
            stop_group(proc)
