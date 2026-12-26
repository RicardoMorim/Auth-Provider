"""What each profile checks automatically, per risk category, and what stays with a human.

The matrix is data, not prose: tests check every reference against the catalog and the profile's
policy (rule ids exist and apply to the profile, gates and evidence commands exist), so the
document `assurance coverage` prints cannot drift from what the gates actually run.

Control kinds:
  rule:<ID>      banned API in Gate 01 (static, before any project code runs)
  gate:<name>    Gate 01 tool (lint, type checker, SpotBugs, ...) from the profile's policy
  evidence       the profile's Gate 02 command for this category (a floor, never app-specific proof)
  runtime:<what> Gate 03 on the running app or the built artifact

Every profile also gets the committed-secret rules (SECRETS) and the unreviewable-file rules
(INTEGRITY) of Gate 01; they are listed under the category they defend.
"""

from .catalog import ALL_RULES, category_for
from .config import _preset
from .taxonomy import for_profile

SECURITY_LINT = "gate:security_lint"
WEB_DOCUMENT = {
    "A01": ["human: a browser app enforces no access control; the API behind it must (use an API profile)"],
    "A02": ["runtime:strict CSP, Trusted Types, COOP/CORP, nosniff, framing, Fetch Metadata, scripts match the CSP"],
    "A03": ["evidence", "rule:SUPPLY.UNPINNED", "gate:build"],
    "A04": ["human: key handling and transport are server/host concerns"],
    "A05": ["rule:XSS.HTML_SINK", "rule:XSS.TEMPLATE_RAW", "rule:XSS.JS_URL", "rule:XSS.INLINE_HANDLER",
            "rule:INJECT.DYNAMIC_EXEC", "gate:lint", "gate:safe_types", "gate:ts_coverage",
            "runtime:Trusted Types blocks string sinks at execution", "evidence",
            "human: adapt submit() in tests/security/xss.spec.ts to the app's UI once; it fails closed until then"],
    "A06": ["human: abuse cases and business invariants are app-specific"],
    "A07": ["human: login, session and token flows are app-specific"],
    "A08": ["rule:JS.PROTOTYPE_POLLUTION", "human: update and state integrity are app-specific"],
    "A09": ["human: audit logging and alerting are app-specific"],
    "A10": ["human: error handling and fail-closed behaviour are app-specific"],
}
API_COMMON = {
    "A01": ["evidence", "runtime:object-level authorization (BOLA/IDOR) for each reviewed runtime.ownership_probes entry"],
    "A02": ["evidence", "runtime:nosniff, CORP, framing, Fetch Metadata on every answer"],
    "A06": ["human: abuse cases, rate limits and business invariants are app-specific"],
    "A07": ["human: login, session and token flows are app-specific (A01 proves only that anonymous callers are refused)"],
    "A09": ["human: audit logging and alerting are app-specific"],
    "A10": ["human: error handling and fail-closed behaviour are app-specific"],
}
MATRIX = {
    "nextjs": WEB_DOCUMENT,
    "vite-react": WEB_DOCUMENT,
    "express": {**API_COMMON,
                "A03": ["evidence", "rule:SUPPLY.UNPINNED"],
                "A04": ["rule:NODE.TLS_OFF", SECURITY_LINT],
                "A05": ["rule:NODE.SHELL", "rule:NODE.VM", "rule:NODE.SQL_TEMPLATE", "rule:NODE.HTML_TEMPLATE",
                        "rule:INJECT.DYNAMIC_EXEC", SECURITY_LINT],
                "A08": ["rule:JS.PROTOTYPE_POLLUTION", SECURITY_LINT, "human: untrusted deserialization beyond the lint rules"]},
    "fastapi": {**API_COMMON,
                "A03": ["evidence", "rule:SUPPLY.UNPINNED"],
                "A04": ["rule:PY.TLS_VERIFY_OFF", SECURITY_LINT],
                "A05": ["rule:PY.DYNAMIC_EXEC", "rule:PY.SHELL", "rule:PY.SQL_FORMAT", "rule:PY.TEMPLATE_AUTOESCAPE_OFF",
                        SECURITY_LINT],
                "A08": ["rule:PY.UNSAFE_DESERIALIZE", SECURITY_LINT]},
    # Python libraries and CLIs: the FastAPI floor without a server. A01, A02 and A07 are waived in the policy.
    "python-lib": {
        "A01": ["human: waived by default, a library has no resources to authorize; a service gets the fastapi profile"],
        "A02": ["human: waived by default, there is no running server to probe"],
        "A03": ["evidence", "rule:SUPPLY.UNPINNED"],
        "A04": ["rule:PY.TLS_VERIFY_OFF", SECURITY_LINT],
        "A05": ["rule:PY.DYNAMIC_EXEC", "rule:PY.SHELL", "rule:PY.SQL_FORMAT", "rule:PY.TEMPLATE_AUTOESCAPE_OFF", SECURITY_LINT],
        "A06": ["human: abuse cases and business invariants are app-specific"],
        "A07": ["human: waived by default, a library has no login or session flow"],
        "A08": ["rule:PY.UNSAFE_DESERIALIZE", SECURITY_LINT],
        "A09": ["human: audit logging is app-specific"],
        "A10": ["human: error handling and fail-closed behaviour are app-specific"],
    },
    # CI/automation platforms (workflows, actions, runner tooling): Python security floor without a web runtime.
    "ci-platform": {
        "A01": ["human: waived by default, a CI platform has no user-facing routes or tenants to authorize"],
        "A02": ["human: waived by default, there is no running HTTP server to probe"],
        "A03": ["evidence", "rule:SUPPLY.UNPINNED",
                "human: uv.lock#package.<name> Gate 00 pinning is supported; shipped Python presets install requirements-assurance.txt"],
        "A04": ["rule:PY.TLS_VERIFY_OFF", SECURITY_LINT],
        "A05": ["rule:PY.DYNAMIC_EXEC", "rule:PY.SHELL", "rule:PY.SQL_FORMAT", "rule:PY.TEMPLATE_AUTOESCAPE_OFF", SECURITY_LINT],
        "A06": ["human: abuse cases and workflow policy invariants are platform-specific"],
        "A07": ["human: waived by default, a CI platform has no login or user session flow"],
        "A08": ["rule:PY.UNSAFE_DESERIALIZE", SECURITY_LINT],
        "A09": ["human: audit logging and secret redaction tests are platform-specific"],
        "A10": ["human: fail-closed gate and error-handling tests are platform-specific"],
    },
    "spring-boot": {**API_COMMON,
                    "A01": ["evidence", "rule:SPRING.SECURITY_CONFIG",
                            "runtime:object-level authorization (BOLA/IDOR) for each reviewed runtime.ownership_probes entry"],
                    "A03": ["evidence", "rule:SUPPLY.UNPINNED",
                            "human: published OSV advisories for locked runtime coordinates only; a coordinate with no advisory passes. "
                            "Gradle lockfiles include transitives; a Maven POM covers direct literal pins. "
                            "Test configurations are omitted"],
                    "A04": ["rule:SPRING.TRUST_ALL", "gate:spotbugs_report"],
                    "A05": ["rule:SPRING.SQL_CONCAT", "rule:SPRING.SHELL", "rule:SPRING.SUPPRESS", "rule:SPRING.BUILD_BYPASS",
                            "gate:spotbugs", "gate:spotbugs_report"],
                    "A08": ["rule:SPRING.UNSAFE_DESERIALIZE", "gate:spotbugs_report"]},
    # Java/Kotlin without Spring Boot: no web runtime, so the web-facing categories are app-specific.
    "jvm": {
        "A01": ["human: access control is app-specific (a Spring Boot service gets the spring-boot floor)"],
        "A02": ["human: no web runtime to probe; configuration tests are app-specific"],
        "A03": ["evidence", "rule:SUPPLY.UNPINNED",
                "human: published OSV advisories for locked runtime coordinates only; a coordinate with no advisory passes. "
                "Gradle lockfiles include transitives; a Maven POM covers direct literal pins. "
                "Test configurations are omitted"],
        "A04": ["rule:SPRING.TRUST_ALL", "gate:spotbugs_report"],
        "A05": ["rule:SPRING.SQL_CONCAT", "rule:SPRING.SHELL", "rule:SPRING.SUPPRESS", "rule:SPRING.BUILD_BYPASS",
                "gate:spotbugs", "gate:spotbugs_report"],
        "A06": ["human: abuse cases and business invariants are app-specific"],
        "A07": ["human: authentication is app-specific"],
        "A08": ["rule:SPRING.UNSAFE_DESERIALIZE", "gate:spotbugs_report"],
        "A09": ["human: audit logging and alerting are app-specific"],
        "A10": ["human: error handling and fail-closed behaviour are app-specific"],
    },
    # A generic header/Fetch Metadata probe for an API the harness cannot build; prefer a framework profile.
    "http-api": {**{c: ["human: use the express, fastapi or spring-boot profile for gates 01-02"] for c in WEB_DOCUMENT},
                 "A02": ["runtime:nosniff, CORP, framing, Fetch Metadata on every answer"]},
    "android": {
        "M1": ["evidence"],
        "M2": ["evidence", "rule:ANDROID.DYNAMIC_CODE", "runtime:dependency verification metadata"],
        "M3": ["human: authentication and authorization are app- and server-specific"],
        "M4": ["evidence", "rule:ANDROID.WEBVIEW_JS_BRIDGE", "rule:ANDROID.WEBVIEW_JS", "rule:ANDROID.MUTABLE_PENDING_INTENT",
               "gate:lint", "runtime:instrumented SafeWebView XSS suite"],
        "M5": ["evidence", "rule:ANDROID.TRUST_ALL", "runtime:merged manifest cleartext and network security config"],
        "M6": ["evidence"],
        "M7": ["evidence"],
        "M8": ["evidence", "rule:ANDROID.MANIFEST_UNSAFE", "rule:ANDROID.LINT_BYPASS", "rule:ANDROID.LINT_SUPPRESS",
               "runtime:merged manifest invariants"],
        "M9": ["evidence", "rule:ANDROID.WORLD_ACCESS"],
        "M10": ["evidence", "rule:ANDROID.WEAK_CIPHER"],
    },
}
SECRETS = ["rule:SECRET.PROVIDER_TOKEN", "rule:SECRET.PRIVATE_KEY", "rule:SECRET.ENV_FILE"]
INTEGRITY = ["rule:INTEGRITY.OPAQUE_CODE", "rule:INTEGRITY.SYMLINK", "rule:INTEGRITY.VENDORED_DEPS", "rule:INTEGRITY.TEST_IMPORT"]


def _with_file_rules(row: dict, secrets: str, integrity: str) -> dict:
    """Prepend the profile-independent Gate 01 rules to the categories they defend."""
    row = dict(row)
    row[secrets] = SECRETS + row[secrets]
    # INTEGRITY.TEST_IMPORT reads Python and JS/TS imports; JVM test sources are not on the main classpath.
    jvm = integrity == "M2" or "rule:SPRING.BUILD_BYPASS" in row.get("A05", [])
    row[integrity] = [c for c in INTEGRITY if not (jvm and c.endswith("TEST_IMPORT"))] + row[integrity]
    return row


MATRIX = {profile: _with_file_rules(row, *(("M1", "M2") if profile == "android" else ("A04", "A08")))
          for profile, row in MATRIX.items()}
for python_profile in ("fastapi", "python-lib", "ci-platform"):
    MATRIX[python_profile]["A08"] = MATRIX[python_profile]["A08"] + ["rule:PY.SHADOW_MODULE"]
RULES_BY_ID = {rule.id: rule for rule in ALL_RULES}
# A rule may be listed under a neighbouring category it defends (e.g. a build-bypass ban under A05).
CROSS_CATEGORY = {"SUPPLY.UNPINNED", "SPRING.BUILD_BYPASS", "SPRING.SUPPRESS", "ANDROID.LINT_BYPASS",
                  "ANDROID.LINT_SUPPRESS", "ANDROID.DYNAMIC_CODE"}


def problems(profile: str, variant: str | None = None) -> list[str]:
    """Every reference in the profile's row must be real; empty when the matrix is honest."""
    preset = _preset(profile, variant)
    categories = for_profile(profile).categories
    row = MATRIX.get(profile, {})
    found = [f"{profile}: no row for {c}" for c in categories if c not in row]
    for category, controls in row.items():
        automated = [c for c in controls if not c.startswith("human:")]
        if category not in categories:
            found.append(f"{profile}: {category} is not in the {for_profile(profile).name} taxonomy")
        for control in automated:
            kind, _, name = control.partition(":")
            if kind == "rule":
                rule = RULES_BY_ID.get(name)
                if rule is None or (rule.profiles and profile not in rule.profiles):
                    found.append(f"{profile} {category}: {control} does not apply to this profile")
                elif category_for(rule, profile) != category and rule.id not in CROSS_CATEGORY:
                    found.append(f"{profile} {category}: {control} reports as {category_for(rule, profile)}")
            elif kind == "gate" and name not in preset["gates"]:
                found.append(f"{profile} {category}: gate {name} is not in the policy")
            elif kind == "evidence" and not preset["evidence"].get(category):
                found.append(f"{profile} {category}: no evidence command for this category")
        if preset["evidence"].get(category) and "evidence" not in controls:
            found.append(f"{profile} {category}: the evidence command is not listed")
    return found


def markdown() -> str:
    lines = ["# Coverage by target", "",
             "Generated by `assurance coverage` from `src/assurance/coverage.py`; tests keep it in sync with the gates.",
             "Every automated control is a floor: app-specific tests still carry the categories marked human.", ""]
    for profile, row in MATRIX.items():
        titles = for_profile(profile).categories
        lines += [f"## {profile}", "", "| Category | Automated controls | Human |", "| --- | --- | --- |"]
        for category, controls in row.items():
            automated = ", ".join(f"`{c}`" for c in controls if not c.startswith("human:")) or "none"
            human = "; ".join(c.removeprefix("human: ") for c in controls if c.startswith("human:"))
            lines.append(f"| {category} {titles[category][0]} | {automated} | {human} |")
        lines.append("")
    return "\n".join(lines)
