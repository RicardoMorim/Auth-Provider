"""Risk taxonomies per profile: the evidence categories and the seam-review domains.

Web profiles use OWASP Top 10:2025; the android profile uses OWASP Mobile Top 10 (2024).
"""

from dataclasses import dataclass

from .catalog import CATEGORIES as WEB_CATEGORIES


@dataclass(frozen=True)
class Taxonomy:
    name: str
    categories: dict[str, tuple[str, str]]
    domains: dict[str, tuple[str, str]]


WEB_DOMAINS = {
    "A01": ("A01", "Check object, role, tenant and function authorization. Trace protected routes to deny-by-default enforcement; do not infer authorization from UI hiding."),
    "A02": ("A02", "Check production security configuration, unsafe CORS, exposed debug features, missing headers and permissive defaults."),
    "A03": ("A03", "Check dependency and build provenance, mutable actions/images, insecure installation scripts and update trust."),
    "A04": ("A04", "Check cryptographic choices, key and secret handling, randomness and transport protection."),
    "A05_XSS": ("A05", "Check XSS ONLY. Trace untrusted sources to HTML, URL, script and event-handler sinks; account for framework escaping, sanitizer configuration, encoding context, CSP and Trusted Types. Report precise source-to-sink hypotheses."),
    "A05_OTHER": ("A05", "Check non-XSS injection ONLY: SQL, shell, template, LDAP and other interpreters. Trace input to interpreter and parameterization boundary."),
    "A06": ("A06", "Check design invariants and abuse cases: rate limits, business workflow state, race conditions and unsafe defaults."),
    "A07": ("A07", "Check login, credential recovery, session lifecycle, token handling and authentication enforcement."),
    "A08": ("A08", "Check untrusted deserialization, update/package integrity and tamperable security-critical data or state."),
    "A09": ("A09", "Check security event logging, sensitive-data redaction and whether failures can be detected; do not infer alert delivery from logger calls."),
    "A10": ("A10", "Check exceptional conditions, partial failures, rollback, timeouts and fail-open behavior."),
}

MOBILE_CATEGORIES = {
    "M1": ("Improper Credential Usage", "No hard-coded credentials or API keys; secrets only via Keystore-backed storage and short-lived tokens"),
    "M2": ("Inadequate Supply Chain Security", "Gradle dependency verification, wrapper validation, pinned SDKs and reviewed third-party libraries"),
    "M3": ("Insecure Authentication/Authorization", "Server-side authorization, session expiry, biometric/credential flows and exported-component permissions"),
    "M4": ("Insufficient Input/Output Validation", "WebView payloads through SafeWebView, deep links and intent extras, SQL through parameterized Room queries"),
    "M5": ("Insecure Communication", "Cleartext refused by Network Security Config, platform TLS validation, no trust-all managers"),
    "M6": ("Inadequate Privacy Controls", "Minimal permissions, no PII in logs, clipboard or screenshots of sensitive screens"),
    "M7": ("Insufficient Binary Protections", "Release build minified and non-debuggable; resilience controls are a documented limit"),
    "M8": ("Security Misconfiguration", "Merged manifest: no debuggable/testOnly, backup rules, exported components allowlisted, targetSdk floor"),
    "M9": ("Insecure Data Storage", "Secrets encrypted with Android Keystore; nothing sensitive in SharedPreferences, external storage or logs"),
    "M10": ("Insufficient Cryptography", "AES-GCM / platform primitives only; no ECB, static IVs, weak hashes or custom crypto"),
}

MOBILE_DOMAINS = {
    "M1": ("M1", "Check ONLY credential handling: hard-coded secrets, API keys in code or resources, tokens stored or logged insecurely."),
    "M2": ("M2", "Check ONLY supply chain: dependency sources, dynamic code loading, unverified downloads and plugin/SDK trust."),
    "M3": ("M3", "Check ONLY authentication and authorization: client-side-only checks, exported components without permissions, session handling."),
    "M4_WEBVIEW": ("M4", "Check WebView and HTML ONLY: JavaScript enablement, JS bridges, file access, loadUrl/loadData with untrusted input, Html.fromHtml. Trace source to sink."),
    "M4_INTENTS": ("M4", "Check ONLY intents, deep links, content providers and SQL: untrusted extras, intent redirection, mutable PendingIntents, rawQuery concatenation."),
    "M5": ("M5", "Check ONLY network security: cleartext, custom TrustManager/HostnameVerifier, certificate handling, Network Security Config."),
    "M6": ("M6", "Check ONLY privacy: excessive permissions, PII in logs, analytics, clipboard and screenshots of sensitive screens."),
    "M7": ("M7", "Check ONLY binary protection: debuggable builds, disabled minification, secrets recoverable from the APK."),
    "M8": ("M8", "Check ONLY configuration: manifest flags, exported components, backup rules, file providers and permission levels."),
    "M9": ("M9", "Check ONLY data storage: SharedPreferences, files, databases, external storage and caches holding sensitive data."),
    "M10": ("M10", "Check ONLY cryptography: cipher modes, IVs, key generation and storage, hashing and randomness."),
}

WEB = Taxonomy("owasp-top10-2025", WEB_CATEGORIES, WEB_DOMAINS)
MOBILE = Taxonomy("owasp-mobile-top10-2024", MOBILE_CATEGORIES, MOBILE_DOMAINS)
ALL_CATEGORIES = {**WEB_CATEGORIES, **MOBILE_CATEGORIES}


def for_profile(profile: str) -> Taxonomy:
    return MOBILE if profile == "android" else WEB
