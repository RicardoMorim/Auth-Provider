"""Small HTTP contract runner for disposable staging fixtures."""

import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .taxonomy import ALL_CATEGORIES as CATEGORIES


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def validate_base_url(base: str):
    parsed = urlsplit(base)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("Invalid base_url")
    if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("HTTP probes are only allowed on loopback")
    return parsed


def assert_fetch_url(url: str):
    """Refuse non-http(s) targets, credentials in the URL, and plain HTTP off loopback, right before opening."""
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Refused non-http(s) or credentialed URL")
    if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("HTTP probes are only allowed on loopback")
    return parsed


def no_redirect_opener(*, direct=False):
    if direct:
        return build_opener(_NoRedirect(), ProxyHandler({}))
    return build_opener(_NoRedirect())


def run_contract(path: Path):
    from .io_safety import read_json_path
    contract = json.loads(read_json_path(path).read_text(encoding="utf-8"))
    base = contract.get("base_url", "")
    parsed = validate_base_url(base)
    cases = contract.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("Contract requires non-empty cases")
    opener = no_redirect_opener()
    results = []
    for case in cases:
        name = case.get("id")
        category = case.get("category")
        route = case.get("path")
        method = case.get("method", "GET")
        statuses = case.get("expected_status")
        if not isinstance(name, str) or not name or category not in CATEGORIES or not isinstance(route, str) or not route.startswith("/") or route.startswith("//") or "#" in route or method not in {"GET", "POST", "PUT", "PATCH", "DELETE"} or not isinstance(statuses, list) or not statuses or any(type(x) is not int or not 100 <= x <= 599 for x in statuses):
            raise ValueError(f"Invalid HTTP case: {name}")
        headers = case.get("headers", {})
        body = case.get("body")
        absent = case.get("body_absent", [])
        required_headers = case.get("response_headers", {})
        if not isinstance(headers, dict) or not isinstance(required_headers, dict) or not isinstance(absent, list) or any(not isinstance(x, str) for x in absent):
            raise ValueError(f"Invalid assertions in case: {name}")
        if any(not isinstance(k, str) or not isinstance(v, str) for k, v in {**headers, **required_headers}.items()) or body is not None and not isinstance(body, str):
            raise ValueError(f"Invalid header/body in case: {name}")
        url = base.rstrip("/") + route
        target = urlsplit(url)
        if target.scheme != parsed.scheme or target.netloc != parsed.netloc:
            raise ValueError(f"Case leaves configured origin: {name}")
        assert_fetch_url(url)
        request = Request(url, data=body.encode() if body is not None else None, method=method, headers=headers)
        try:
            response = opener.open(request, timeout=10)
        except HTTPError as exc:
            response = exc
        with response:
            code = response.status
            raw = response.read(1_000_001)
            actual_headers = response.headers
        errors = []
        if len(raw) > 1_000_000:
            errors.append("Response exceeds 1 MB")
        if code not in statuses:
            errors.append(f"Expected status {statuses}, got {code}")
        text = raw.decode("utf-8", errors="replace")
        for marker in absent:
            if marker in text:
                errors.append("Forbidden marker present")
        for key, expected in required_headers.items():
            if actual_headers.get(key, "") != expected:
                errors.append(f"Header {key} differs from contract")
        results.append({"id": name, "category": category, "status": "failed" if errors else "passed", "errors": errors})
    return results
