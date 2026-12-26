"""Fail-closed route inventories for Gate 03.

Discovery deliberately produces only requests that cannot change application state.
Dynamic route templates are inventory data, never probe targets: a reviewed concrete
example is required before Gate 03 can request one.
"""

from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
import subprocess
from urllib.error import HTTPError, URLError
from urllib.request import Request

from .process import child_env, resolve_argv, sandbox_kwargs


SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
APP_REF = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*:[A-Za-z_]\w*\Z")


class DiscoveryError(ValueError):
    """The runtime surface could not be determined with enough confidence to probe it."""


@dataclass(frozen=True)
class Route:
    path: str
    method: str = "GET"
    expects_json: bool = False
    source: str = "configured"


_FASTAPI_ROUTE_SCRIPT = r'''
import importlib
import json
import sys
from fastapi.routing import APIRoute

module, _, attribute = sys.argv[1].partition(":")
app = getattr(importlib.import_module(module), attribute)
routes = []
for route in getattr(app, "routes", []):
    path = getattr(route, "path", None)
    methods = getattr(route, "methods", None)
    # APIRoute excludes framework docs, StaticFiles mounts and raw Starlette routes.
    if not isinstance(route, APIRoute) or not isinstance(path, str) or not methods:
        continue
    routes.append({"path": path, "methods": sorted(str(method).upper() for method in methods),
                   "include_in_schema": bool(getattr(route, "include_in_schema", False))})
print(json.dumps(routes, sort_keys=True))
'''


def _valid_path(path: object, label: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or "#" in path or "?" in path:
        raise DiscoveryError(f"{label} must be an absolute same-origin path")
    return path


def parse_error_probes(error_probes: object) -> list[tuple[Route, int]]:
    """The one validator for runtime.error_probes, shared by policy load and the Gate 03 probe."""
    if error_probes is None:
        return []
    if not isinstance(error_probes, list):
        raise DiscoveryError("runtime.error_probes must be a list")
    parsed = []
    for item in error_probes:
        if not isinstance(item, dict) or set(item) != {"path", "method", "expected_status"}:
            raise DiscoveryError("runtime.error_probes entries need path, method and expected_status")
        path = _valid_path(item["path"], "runtime.error_probes.path")
        method, status = str(item["method"]).upper(), item["expected_status"]
        if method not in SAFE_METHODS or type(status) is not int or not 400 <= status <= 599:
            raise DiscoveryError("runtime.error_probes must use safe methods and expected 4xx/5xx statuses")
        parsed.append((Route(path, method), status))
    return parsed


def parse_xsrf_probes(xsrf_probes: object) -> list[Route]:
    """Reviewed state-changing endpoints that must refuse a cross-site request (runtime.xsrf_probes).

    Never automatic: an unsafe method is sent only to a path a reviewer named in the base-branch policy.
    """
    if xsrf_probes is None:
        return []
    if not isinstance(xsrf_probes, list):
        raise DiscoveryError("runtime.xsrf_probes must be a list")
    parsed = []
    for item in xsrf_probes:
        if not isinstance(item, dict) or set(item) != {"path", "method"}:
            raise DiscoveryError("runtime.xsrf_probes entries need exactly path and method")
        method = str(item["method"]).upper()
        if method not in HTTP_METHODS - SAFE_METHODS:
            raise DiscoveryError("runtime.xsrf_probes methods must be POST, PUT, PATCH or DELETE")
        parsed.append(Route(_valid_path(item["path"], "runtime.xsrf_probes.path"), method))
    return parsed


IDENTITY_NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
# The only variables the policy may name: a reviewed policy cannot make the harness send any other secret to the app.
IDENTITY_ENV = re.compile(r"ASSURANCE_IDENTITY_[A-Z0-9_]{1,40}\Z")


@dataclass(frozen=True)
class OwnershipProbe:
    path: str
    owner: str
    other: str


def parse_identities(identities: object) -> dict[str, str]:
    """runtime.identities: test identity name -> the environment variable that holds its Authorization header value.

    The policy never holds a credential, only where the protected job finds one. Use throwaway users of the
    ephemeral instance the gate starts, never a real account: the value is sent to the application under test.
    """
    if identities is None:
        return {}
    if not isinstance(identities, dict):
        raise DiscoveryError("runtime.identities must be a table of identity names and environment variable names")
    for name, variable in identities.items():
        if not isinstance(name, str) or not IDENTITY_NAME.match(name):
            raise DiscoveryError(f"runtime.identities name must be lowercase letters, digits, _ or -: {name!r}")
        if not isinstance(variable, str) or not IDENTITY_ENV.match(variable):
            raise DiscoveryError(f"runtime.identities.{name} must name an ASSURANCE_IDENTITY_* environment variable")
    if len(set(identities.values())) != len(identities):
        raise DiscoveryError("runtime.identities must give every identity its own environment variable")
    return dict(identities)


def parse_ownership_probes(probes: object, identities: object) -> list[OwnershipProbe]:
    """Reviewed object-level authorization probes (runtime.ownership_probes): `path` is a concrete resource that
    `owner` can read and `other` must not. GET only, so nothing the probe sends changes state."""
    if probes is None:
        return []
    if not isinstance(probes, list):
        raise DiscoveryError("runtime.ownership_probes must be a list")
    known = parse_identities(identities)
    parsed = []
    for item in probes:
        if not isinstance(item, dict) or set(item) != {"path", "owner", "other"}:
            raise DiscoveryError("runtime.ownership_probes entries need exactly path, owner and other")
        path = _valid_path(item["path"], "runtime.ownership_probes.path")
        if _is_dynamic(path):
            raise DiscoveryError("runtime.ownership_probes.path must be a concrete resource, not a route template")
        if item["owner"] not in known or item["other"] not in known:
            raise DiscoveryError("runtime.ownership_probes owner and other must be declared in runtime.identities")
        if item["owner"] == item["other"]:
            raise DiscoveryError("runtime.ownership_probes owner and other must be different identities")
        parsed.append(OwnershipProbe(path, item["owner"], item["other"]))
    return parsed


def _matrix_entry(item: object, known: dict) -> dict:
    if not isinstance(item, dict):
        raise DiscoveryError("authorization matrix entries must be tables")
    common = {"scenario", "path", "method", "allowed", "denied"}
    method = item.get("method")
    write = isinstance(method, str) and method in {"POST", "PUT", "PATCH", "DELETE"}
    if set(item) != common | ({"control_path", "read_path", "body"} if write else set()):
        raise DiscoveryError("authorization matrix entry has missing or unexpected fields")
    if not isinstance(item["scenario"], str) or item["scenario"] not in {"same-tenant", "cross-tenant", "role"} or not isinstance(method, str) or method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
        raise DiscoveryError("authorization matrix scenario or method is invalid")
    _matrix_identities(item, known)
    for key in ("path", "control_path", "read_path") if write else ("path",):
        path = _valid_path(item[key], "runtime.authorization_matrix." + key)
        if _is_dynamic(path) or "\\" in path or any(ord(c) < 32 for c in path):
            raise DiscoveryError("authorization matrix paths must be concrete same-origin paths")
    if write and (item["control_path"] == item["path"] or not isinstance(item["body"], str) or len(item["body"].encode()) > 65536):
        raise DiscoveryError("write probes require a distinct control path and a body of at most 64 KiB")
    return dict(item)


def _matrix_identities(item: dict, known: dict) -> None:
    names = (item["allowed"], item["denied"])
    if any(not isinstance(name, str) or name not in known for name in names) or names[0] == names[1]:
        raise DiscoveryError("authorization matrix identities must be distinct declared identities")


def parse_authorization_matrix(probes: object, identities: object) -> list[dict]:
    """Validate reviewed same-tenant, cross-tenant and role authorization cases."""
    if probes is None:
        return []
    if not isinstance(probes, list):
        raise DiscoveryError("runtime.authorization_matrix must be a list")
    known = parse_identities(identities)
    return [_matrix_entry(item, known) for item in probes]


# --- Generic extension probes (semantic, reachability, contamination, isolation,
# --- counterfactual and cross-module flows). One validator family, shared by
# --- policy load and Gate 03, so a declaration that loads is a declaration that runs.
PROBE_NAME = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
FIELD_PATH = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_-]*|[0-9]+)(?:\.(?:[A-Za-z_][A-Za-z0-9_-]*|[0-9]+))*\Z")
CAPTURE_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
CAPTURE_REF = re.compile(r"\{([a-z][a-z0-9_]*)\}")
ASSERTION_OPS = frozenset({"eq", "ne", "gt", "lt", "gte", "lte", "exists", "absent", "contains", "not_contains"})
COMPARE_OPS = frozenset({"gt", "lt", "gte", "lte", "eq", "ne", "changed", "unchanged"})


def _valid_probe_path(path: object, label: str, *, templates: bool = False) -> str:
    if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or "#" in path or "\\" in path
            or any(ord(c) < 33 or ord(c) == 127 for c in path)):
        raise DiscoveryError(f"{label} must be an absolute same-origin path without whitespace or controls")
    if templates:
        refs = CAPTURE_REF.findall(path)
        if _is_dynamic(path) and len(refs) != len(re.findall(r"\{[^{}]*\}", path)):
            raise DiscoveryError(f"{label} may use only simple {{capture}} placeholders")
        if "[" in path or "]" in path:
            raise DiscoveryError(f"{label} may use only simple {{capture}} placeholders")
        return path
    if _is_dynamic(path):
        raise DiscoveryError(f"{label} must be a concrete path, not a route template")
    return path


def _probe_name(item: dict, label: str) -> str:
    name = item.get("name")
    if not isinstance(name, str) or not PROBE_NAME.match(name):
        raise DiscoveryError(f"{label}.name must be lowercase letters, digits, _ or -")
    return name


def _known_identity(item: dict, known: dict, label: str) -> str | None:
    name = item.get("identity")
    if name is None:
        return None
    if not isinstance(name, str) or name not in known:
        raise DiscoveryError(f"{label}.identity must be declared in runtime.identities")
    return name


def _string_list(value: object, label: str, *, minimum: int = 0) -> list[str]:
    if not isinstance(value, list) or len(value) < minimum or any(not isinstance(x, str) or not x or len(x) > 4096 for x in value):
        raise DiscoveryError(f"{label} must be a list of non-empty strings")
    return list(value)


def _status_spec(value: object, label: str):
    if type(value) is int and 100 <= value <= 599:
        return value
    # Element types first: set() on an unhashable element (a nested list from TOML) would raise TypeError.
    if (isinstance(value, list) and value
            and all(type(x) is int and 100 <= x <= 599 for x in value)
            and len(set(value)) == len(value)):
        return list(value)
    raise DiscoveryError(f"{label} must be an HTTP status or list of HTTP statuses")


def _scalar(value: object, label: str):
    if type(value) in (str, int, bool):
        return value
    if type(value) is float and math.isfinite(value):
        return value
    raise DiscoveryError(f"{label} must be a string, number or boolean")


def _parse_assertions(value: object, label: str) -> list[dict]:
    if not isinstance(value, list):
        raise DiscoveryError(f"{label} must be a list of assertion tables")
    parsed = []
    for item in value:
        if not isinstance(item, dict) or not {"field", "op"} <= set(item) or set(item) - {"field", "op", "value"}:
            raise DiscoveryError(f"{label} entries need field and op, plus value except for exists/absent")
        if not isinstance(item["field"], str) or not FIELD_PATH.match(item["field"]) \
                or not isinstance(item["op"], str) or item["op"] not in ASSERTION_OPS:
            raise DiscoveryError(f"{label} has an invalid field or op")
        needs_value = item["op"] not in {"exists", "absent"}
        if needs_value != ("value" in item):
            raise DiscoveryError(f"{label} op {item['op']} {'needs' if needs_value else 'forbids'} a value")
        entry = {"field": item["field"], "op": item["op"]}
        if needs_value:
            entry["value"] = _scalar(item["value"], f"{label}.value")
            if item["op"] in {"gt", "lt", "gte", "lte"} and type(entry["value"]) is bool:
                raise DiscoveryError(f"{label} ordering ops compare numbers or strings, not booleans")
        parsed.append(entry)
    return parsed


def _parse_read_probes(probes: object, identities: object, label: str, *, require_absent: bool = False) -> list[dict]:
    if probes is None:
        return []
    if not isinstance(probes, list):
        raise DiscoveryError(f"runtime.{label} must be a list")
    known = parse_identities(identities)
    allowed = {"name", "path", "identity", "expect_status", "assertions", "contains", "absent_contains"}
    parsed, names = [], set()
    for item in probes:
        if not isinstance(item, dict) or not {"name", "path"} <= set(item) or set(item) - allowed:
            raise DiscoveryError(f"runtime.{label} entries need name and path, with only reviewed optional fields")
        name = _probe_name(item, f"runtime.{label}")
        if name in names:
            raise DiscoveryError(f"runtime.{label} names must be unique")
        names.add(name)
        entry = {"name": name, "path": _valid_probe_path(item["path"], f"runtime.{label}.path"),
                 "identity": _known_identity(item, known, f"runtime.{label}")}
        if "expect_status" in item:
            entry["expect_status"] = _status_spec(item["expect_status"], f"runtime.{label}.expect_status")
        if "assertions" in item:
            entry["assertions"] = _parse_assertions(item["assertions"], f"runtime.{label}.assertions")
        if "contains" in item:
            entry["contains"] = _string_list(item["contains"], f"runtime.{label}.contains")
        if "absent_contains" in item:
            entry["absent_contains"] = _string_list(item["absent_contains"], f"runtime.{label}.absent_contains")
        if require_absent and not entry.get("absent_contains"):
            raise DiscoveryError(f"runtime.{label} entries must name absent_contains markers")
        if not require_absent and not any(k in entry for k in ("expect_status", "assertions", "contains", "absent_contains")):
            raise DiscoveryError(f"runtime.{label} entries must declare an expectation")
        parsed.append(entry)
    return parsed


def parse_semantic_probes(probes: object, identities: object) -> list[dict]:
    """Reviewed outcome probes (runtime.semantic_probes): status, JSON assertions and body markers on a GET."""
    return _parse_read_probes(probes, identities, "semantic_probes")


def parse_contamination_probes(probes: object, identities: object) -> list[dict]:
    """Reviewed demo-contamination probes (runtime.contamination_probes): named markers must be absent."""
    return _parse_read_probes(probes, identities, "contamination_probes", require_absent=True)


def parse_reachability_probes(probes: object, identities: object) -> list[dict]:
    """Reviewed production-reachability probes (runtime.reachability_probes).

    Exactly one expectation: `expect_status`, or `expect = "reachable"` (present in the
    production-mode runtime: not 404 and not 5xx) / `"disabled"` (must answer 404)."""
    if probes is None:
        return []
    if not isinstance(probes, list):
        raise DiscoveryError("runtime.reachability_probes must be a list")
    known = parse_identities(identities)
    parsed, names = [], set()
    for item in probes:
        if not isinstance(item, dict) or not {"name", "path"} <= set(item) or set(item) - {"name", "path", "identity", "expect_status", "expect"}:
            raise DiscoveryError("runtime.reachability_probes entries need name and path, with only reviewed optional fields")
        if ("expect_status" in item) == ("expect" in item):
            raise DiscoveryError("runtime.reachability_probes entries need exactly one of expect_status or expect")
        name = _probe_name(item, "runtime.reachability_probes")
        if name in names:
            raise DiscoveryError("runtime.reachability_probes names must be unique")
        names.add(name)
        entry = {"name": name, "path": _valid_probe_path(item["path"], "runtime.reachability_probes.path"),
                 "identity": _known_identity(item, known, "runtime.reachability_probes")}
        if "expect_status" in item:
            entry["expect_status"] = _status_spec(item["expect_status"], "runtime.reachability_probes.expect_status")
            entry["expect"] = None
        elif isinstance(item["expect"], str) and item["expect"] in {"reachable", "disabled"}:
            entry["expect"] = item["expect"]
            entry["expect_status"] = 404 if item["expect"] == "disabled" else None
        else:
            raise DiscoveryError('runtime.reachability_probes.expect must be "reachable" or "disabled"')
        parsed.append(entry)
    return parsed


def parse_isolation_probes(probes: object, identities: object) -> list[dict]:
    """Reviewed interleaving probes (runtime.isolation_probes): each step runs as its identity and
    must see only its own marker. `sequence` names the order; `markers` maps identity -> its marker."""
    if probes is None:
        return []
    if not isinstance(probes, list):
        raise DiscoveryError("runtime.isolation_probes must be a list")
    known = parse_identities(identities)
    parsed, names = [], set()
    for item in probes:
        if not isinstance(item, dict) or set(item) != {"name", "path", "sequence", "markers"}:
            raise DiscoveryError("runtime.isolation_probes entries need exactly name, path, sequence and markers")
        name = _probe_name(item, "runtime.isolation_probes")
        if name in names:
            raise DiscoveryError("runtime.isolation_probes names must be unique")
        names.add(name)
        sequence = item["sequence"]
        if (not isinstance(sequence, list) or not 2 <= len(sequence) <= 8
                or any(not isinstance(x, str) or x not in known for x in sequence)):
            raise DiscoveryError("runtime.isolation_probes.sequence must list 2..8 declared identities")
        markers = item["markers"]
        if (not isinstance(markers, dict) or any(k not in known for k in markers)
                or any(not isinstance(v, str) or not v or len(v) > 512 for v in markers.values())
                or len(set(markers.values())) != len(markers) or not set(sequence) <= set(markers)):
            raise DiscoveryError("runtime.isolation_probes.markers must map each sequenced identity to a distinct marker")
        parsed.append({"name": name, "path": _valid_probe_path(item["path"], "runtime.isolation_probes.path"),
                       "sequence": list(sequence), "markers": dict(markers)})
    return parsed


def parse_counterfactual_probes(probes: object, identities: object) -> list[dict]:
    """Reviewed sensitivity probes (runtime.counterfactual_probes): a baseline GET and a materially
    varied GET; `field` in the variant must relate to the baseline by `op` (gt/lt/gte/lte/eq/ne/changed/unchanged)."""
    if probes is None:
        return []
    if not isinstance(probes, list):
        raise DiscoveryError("runtime.counterfactual_probes must be a list")
    known = parse_identities(identities)
    parsed, names = [], set()
    for item in probes:
        if not isinstance(item, dict) or set(item) - {"name", "baseline_path", "variant_path", "field", "op", "identity"} \
                or not {"name", "baseline_path", "variant_path", "field", "op"} <= set(item):
            raise DiscoveryError("runtime.counterfactual_probes entries need name, baseline_path, variant_path, field and op")
        name = _probe_name(item, "runtime.counterfactual_probes")
        if name in names:
            raise DiscoveryError("runtime.counterfactual_probes names must be unique")
        names.add(name)
        if not isinstance(item["field"], str) or not FIELD_PATH.match(item["field"]) \
                or not isinstance(item["op"], str) or item["op"] not in COMPARE_OPS:
            raise DiscoveryError("runtime.counterfactual_probes has an invalid field or op")
        parsed.append({"name": name, "field": item["field"], "op": item["op"],
                       "baseline_path": _valid_probe_path(item["baseline_path"], "runtime.counterfactual_probes.baseline_path"),
                       "variant_path": _valid_probe_path(item["variant_path"], "runtime.counterfactual_probes.variant_path"),
                       "identity": _known_identity(item, known, "runtime.counterfactual_probes")})
    return parsed


def _flow_step(item: object, known: dict, captured: set[str], label: str) -> dict:
    if not isinstance(item, dict):
        raise DiscoveryError(f"{label} steps must be tables")
    allowed = {"method", "path", "identity", "body", "capture", "capture_field", "expect_status", "contains", "absent_contains"}
    if not {"method", "path"} <= set(item) or set(item) - allowed:
        raise DiscoveryError(f"{label} steps need method and path, with only reviewed optional fields")
    method = item["method"]
    if not isinstance(method, str) or method not in HTTP_METHODS:
        raise DiscoveryError(f"{label} steps method must be an HTTP method")
    if method in SAFE_METHODS and "body" in item:
        raise DiscoveryError(f"{label} safe steps must not carry a body")
    body = item.get("body", "")
    if not isinstance(body, str) or len(body.encode("utf-8")) > 65536:
        raise DiscoveryError(f"{label} body must be a string of at most 64 KiB")
    path = _valid_probe_path(item["path"], f"{label}.path", templates=True)
    unknown = set(CAPTURE_REF.findall(path)) - captured
    if unknown:
        raise DiscoveryError(f"{label}.path names capture(s) not yet captured: {', '.join(sorted(unknown))}")
    unknown = set(CAPTURE_REF.findall(body)) - captured
    if unknown:
        raise DiscoveryError(f"{label}.body names capture(s) not yet captured: {', '.join(sorted(unknown))}")
    entry = {"method": method, "path": path, "identity": _known_identity(item, known, label), "body": body}
    capture = item.get("capture")
    if capture is not None:
        if not isinstance(capture, str) or not CAPTURE_NAME.match(capture) or capture in captured:
            raise DiscoveryError(f"{label}.capture must be a new simple capture name")
        if not isinstance(item.get("capture_field"), str) or not FIELD_PATH.match(item["capture_field"]):
            raise DiscoveryError(f"{label}.capture_field must be a dotted JSON field")
        entry["capture"], entry["capture_field"] = capture, item["capture_field"]
        captured.add(capture)
    elif "capture_field" in item:
        raise DiscoveryError(f"{label}.capture_field needs a capture")
    if "expect_status" in item:
        entry["expect_status"] = _status_spec(item["expect_status"], f"{label}.expect_status")
    for key in ("contains", "absent_contains"):
        if key in item:
            values = _string_list(item[key], f"{label}.{key}")
            unknown = set().union(*(set(CAPTURE_REF.findall(v)) for v in values)) - captured if values else set()
            if unknown:
                raise DiscoveryError(f"{label}.{key} names capture(s) not yet captured: {', '.join(sorted(unknown))}")
            entry[key] = values
    return entry


def parse_flow_probes(probes: object, identities: object) -> list[dict]:
    """Reviewed cross-module flows (runtime.flow_probes): ordered steps where a value captured from one
    response (for example a created id) must propagate to a later surface. Writes are never sent by a
    direct probe; they require the disposable-runtime authority in Gate 03."""
    if probes is None:
        return []
    if not isinstance(probes, list):
        raise DiscoveryError("runtime.flow_probes must be a list")
    known = parse_identities(identities)
    parsed, names = [], set()
    for item in probes:
        if not isinstance(item, dict) or set(item) != {"name", "steps"}:
            raise DiscoveryError("runtime.flow_probes entries need exactly name and steps")
        name = _probe_name(item, "runtime.flow_probes")
        if name in names:
            raise DiscoveryError("runtime.flow_probes names must be unique")
        names.add(name)
        if not isinstance(item["steps"], list) or len(item["steps"]) < 2:
            raise DiscoveryError("runtime.flow_probes.steps must list at least two steps")
        captured: set[str] = set()
        steps = [_flow_step(step, known, captured, f"runtime.flow_probes.{name}") for step in item["steps"]]
        parsed.append({"name": name, "steps": steps})
    return parsed


def flow_writes(probes: object, identities: object) -> bool:
    """True when any parsed flow step changes state (so Gate 03 must apply its disposable-write safety)."""
    return any(step["method"] not in SAFE_METHODS for item in parse_flow_probes(probes, identities) for step in item["steps"])


def _is_dynamic(template: str) -> bool:
    return bool(re.search(r"\{[^{}]+\}|\[[^\[\]]+\]", template))


def _matches_template(template: str, example: str) -> bool:
    """Validate examples structurally without interpreting framework-specific converters."""
    left, right = template.strip("/").split("/") if template != "/" else [], example.strip("/").split("/") if example != "/" else []
    index = 0
    for position, segment in enumerate(left):
        catch_all = re.fullmatch(r"\[\.\.\.[^\[\]]+\]", segment)
        parameter = re.fullmatch(r"\{[^{}]+\}|\[[^\[\]]+\]", segment)
        if catch_all:
            return position == len(left) - 1 and len(right) > index and all(right[index:])
        if index >= len(right) or not right[index]:
            return False
        if not parameter and segment != right[index]:
            return False
        index += 1
    return index == len(right)


def resolve_route_examples(routes: list[tuple[str, set[str]]], examples: object) -> list[tuple[str, set[str]]]:
    """Replace dynamic templates by configured concrete paths and reject stale examples."""
    if not isinstance(examples, dict) or any(not isinstance(key, str) for key in examples):
        raise DiscoveryError("runtime.route_examples must map route templates to concrete paths")
    dynamic = {template for template, _ in routes if _is_dynamic(template)}
    unknown = set(examples) - dynamic
    if unknown:
        raise DiscoveryError("runtime.route_examples names routes not discovered: " + ", ".join(sorted(unknown)))
    missing = dynamic - set(examples)
    if missing:
        raise DiscoveryError("runtime.route_examples is required for dynamic route(s): " + ", ".join(sorted(missing)))
    resolved = []
    for template, methods in routes:
        path = _valid_path(examples[template], f"runtime.route_examples[{template!r}]") if template in dynamic else template
        if template in dynamic and not _matches_template(template, path):
            raise DiscoveryError(f"runtime.route_examples[{template!r}] does not match its route template")
        resolved.append((path, methods))
    return sorted(resolved, key=lambda row: row[0])


def discover_nextjs_routes(project: Path, examples: object) -> list[Route]:
    """Read the Next build manifest. Only app pages become automatic document probes."""
    manifest = project / ".next" / "server" / "app-paths-manifest.json"
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DiscoveryError(f"Next.js app-paths manifest is unavailable or invalid: {manifest}") from exc
    if not isinstance(data, dict):
        raise DiscoveryError("Next.js app-paths manifest must be an object")
    templates = []
    for entry in data:
        if not isinstance(entry, str) or not entry.startswith("/"):
            raise DiscoveryError("Next.js app-paths manifest contains an invalid route")
        if entry == "/page":
            path = "/"
        elif entry.endswith("/page"):
            path = entry[:-5] or "/"
        else:
            # route handlers and Next internal entries are not browser pages.
            continue
        path = _next_page_path(path)
        if path.startswith("/_"):
            continue
        templates.append((path, {"GET"}))
    if not templates:
        raise DiscoveryError("Next.js app-paths manifest contains no page routes")
    if len({path for path, _ in templates}) != len(templates):
        raise DiscoveryError("Next.js app-paths manifest resolves multiple pages to the same URL")
    return [Route(path, "GET", source="nextjs-manifest") for path, _ in resolve_route_examples(templates, examples)]


def _next_page_path(path: str) -> str:
    """Convert a Next app-router manifest page key to its browser URL.

    Route groups are URL-invisible. Parallel and intercepting segments need request context,
    so treating their manifest key as a URL would silently leave an uncertain surface unprobed.
    """
    segments = []
    for segment in path.strip("/").split("/") if path != "/" else []:
        if segment.startswith("@"):
            raise DiscoveryError(f"Next.js parallel route segment {segment!r} cannot be probed automatically; configure an explicit path")
        if re.match(r"^\(\.{1,3}\)", segment):
            raise DiscoveryError(f"Next.js intercepting route segment {segment!r} cannot be probed automatically; configure an explicit path")
        if re.fullmatch(r"\([^()]+\)", segment):
            continue
        if "(" in segment or ")" in segment:
            raise DiscoveryError(f"Next.js route segment {segment!r} is unsupported for automatic discovery")
        segments.append(segment)
    return "/" + "/".join(segments) if segments else "/"


def _fastapi_route_table(project: Path, app_ref: object, env: dict[str, str], timeout: int) -> list[tuple[str, set[str], bool]]:
    if not isinstance(app_ref, str) or not APP_REF.fullmatch(app_ref):
        raise DiscoveryError("runtime.app_ref must be a Python module:FastAPI_attribute reference")
    try:
        # Importing the app runs candidate code: the candidate interpreter, as the sandbox account in protected CI.
        child = child_env(env)
        completed = subprocess.run(resolve_argv(project, ["{python}", "-c", _FASTAPI_ROUTE_SCRIPT, app_ref], child),
                                   cwd=project, env=child, capture_output=True, encoding="utf-8", errors="replace",
                                   timeout=min(timeout, 60), check=False, **sandbox_kwargs())
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DiscoveryError(f"FastAPI route table could not be loaded: {type(exc).__name__}") from exc
    if completed.returncode:
        detail = (completed.stdout + completed.stderr).strip()[-400:]
        raise DiscoveryError(f"FastAPI route table could not be loaded (exit {completed.returncode}): {detail}")
    try:
        data = json.loads(completed.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        raise DiscoveryError("FastAPI route table produced no valid JSON inventory") from exc
    if not isinstance(data, list):
        raise DiscoveryError("FastAPI route table inventory must be a list")
    routes = []
    for entry in data:
        if not isinstance(entry, dict):
            raise DiscoveryError("FastAPI route table inventory contains an invalid route")
        path = _valid_path(entry.get("path"), "FastAPI route path")
        methods = entry.get("methods")
        included = entry.get("include_in_schema")
        if (not isinstance(methods, list) or not methods or any(method not in HTTP_METHODS for method in methods)
                or type(included) is not bool):
            raise DiscoveryError(f"FastAPI route {path} has invalid HTTP methods")
        routes.append((path, set(methods), included))
    if not routes:
        raise DiscoveryError("FastAPI route table contains no API routes")
    return routes


def _openapi_operations(base: str, opener) -> dict[tuple[str, str], bool]:
    request = Request(base.rstrip("/") + "/openapi.json", method="GET", headers={"User-Agent": "agentic-assurance-runtime"})
    try:
        response = opener.open(request, timeout=10)
    except HTTPError as exc:
        response = exc
    except (URLError, OSError) as exc:
        raise DiscoveryError(f"FastAPI OpenAPI endpoint could not be reached: {type(exc).__name__}") from exc
    with response:
        status = response.status
        raw = response.read(1_000_001)
    if status != 200 or len(raw) > 1_000_000:
        raise DiscoveryError(f"FastAPI OpenAPI endpoint returned {status}, expected 200")
    try:
        document = json.loads(raw.decode("utf-8"))
        paths = document["paths"]
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise DiscoveryError("FastAPI OpenAPI endpoint returned an invalid document") from exc
    if not isinstance(paths, dict):
        raise DiscoveryError("FastAPI OpenAPI paths must be an object")
    operations = {}
    for path, item in paths.items():
        path = _valid_path(path, "FastAPI OpenAPI path")
        if not isinstance(item, dict):
            raise DiscoveryError(f"FastAPI OpenAPI path {path} must be an object")
        for method, operation in item.items():
            method = str(method).upper()
            if method not in HTTP_METHODS:
                continue
            if not isinstance(operation, dict):
                raise DiscoveryError(f"FastAPI OpenAPI operation {method} {path} must be an object")
            responses = operation.get("responses", {})
            if not isinstance(responses, dict):
                raise DiscoveryError(f"FastAPI OpenAPI responses for {method} {path} must be an object")
            expects_json = any(isinstance(code, str) and code.startswith("2") and isinstance(response, dict)
                               and isinstance(response.get("content"), dict)
                               and "application/json" in response["content"]
                               for code, response in responses.items())
            operations[(path, method)] = expects_json
    if not operations:
        raise DiscoveryError("FastAPI OpenAPI document contains no operations")
    return operations


def discover_fastapi_routes(project: Path, base: str, spec: dict, opener) -> list[Route]:
    """Reconcile the in-process route table with the running server's OpenAPI surface."""
    table = _fastapi_route_table(project, spec.get("app_ref"), spec.get("env", {}), spec.get("ready_timeout", 90))
    operations = _openapi_operations(base, opener)
    table_pairs = {(path, method) for path, methods, included in table if included for method in methods}
    openapi_pairs = set(operations)
    if table_pairs != openapi_pairs:
        parts = []
        missing = table_pairs - openapi_pairs
        extra = openapi_pairs - table_pairs
        if missing:
            parts.append("absent from OpenAPI: " + ", ".join(f"{method} {path}" for path, method in sorted(missing)))
        if extra:
            parts.append("absent from route table: " + ", ".join(f"{method} {path}" for path, method in sorted(extra)))
        raise DiscoveryError("FastAPI route table and OpenAPI disagree (" + "; ".join(parts) + ")")
    route_metadata = {path: (methods, included) for path, methods, included in table}
    resolved = resolve_route_examples([(path, methods) for path, methods, _ in table], spec.get("route_examples", {}))
    routes = []
    for path, methods in resolved:
        template = next(template for template, candidate, _ in table if candidate == methods and
                        (template == path or _is_dynamic(template) and _matches_template(template, path)))
        for method in sorted(methods & SAFE_METHODS):
            # HEAD/OPTIONS are not OpenAPI operations, so their media type is intentionally unknown.
            routes.append(Route(path, method, operations.get((template, method), False) if route_metadata[template][1] else False,
                                "fastapi"))
    return routes


def discover_routes(project: Path, base: str, spec: dict, opener) -> list[Route]:
    """Dispatch discovery configured by the protected runtime contract."""
    discovery = spec.get("discovery", "none")
    if discovery == "none":
        return []
    if discovery == "nextjs":
        return discover_nextjs_routes(project, spec.get("route_examples", {}))
    if discovery == "fastapi":
        return discover_fastapi_routes(project, base, spec, opener)
    raise DiscoveryError("runtime.discovery must be fastapi, nextjs or none")
