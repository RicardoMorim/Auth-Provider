"""Machine-readable safe-API catalog and OWASP Top 10:2025 mapping.

`banned` rules are verdicts: the API is not allowed outside the protected trusted
boundary, and each message names the safe replacement the agent should use.
`signal` rules are advisory heuristics; they never block on their own.
"""

from dataclasses import dataclass
import re


CATEGORIES = {
    "A01": ("Broken Access Control", "Object/role authorization, tenant isolation and deny-by-default tests"),
    "A02": ("Security Misconfiguration", "Production headers, CORS, debug and deployment configuration tests"),
    "A03": ("Software Supply Chain Failures", "Locked dependencies, artifact provenance and workflow review"),
    "A04": ("Cryptographic Failures", "Approved primitives, key management and transport tests"),
    "A05": ("Injection", "Context-aware XSS, SQL/command injection and browser payload tests"),
    "A06": ("Insecure Design", "Abuse cases, rate limits and invariant tests"),
    "A07": ("Authentication Failures", "Login, session lifecycle, MFA and token tests"),
    "A08": ("Software or Data Integrity Failures", "Deserialization, signed update and state integrity tests"),
    "A09": ("Security Logging & Alerting Failures", "Audit event, redaction and alert delivery tests"),
    "A10": ("Mishandling of Exceptional Conditions", "Error handling, transaction rollback and fail-closed tests"),
}

BANNED = "banned"
SIGNAL = "signal"

JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
COMPONENTS = (".vue", ".svelte", ".astro")
TEMPLATES = (".html", ".htm", ".ejs", ".hbs", ".handlebars", ".mustache", ".njk", ".jinja", ".jinja2", ".j2", ".jsp", ".ftl")
JVM = (".java", ".kt")
CONFIG = (".properties", ".yml", ".yaml")
ANDROID = ("android",)
PY = (".py",)
PYTHON_API = ("fastapi", "python-lib", "ci-platform")
SPRING = ("spring-boot",)
# Generic JVM bans: Spring Boot services and plain Java/Kotlin (the jvm profile).
JVM_SERVER = ("spring-boot", "jvm")
NODE_API = ("express",)


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    kind: str
    pattern: str
    message: str
    languages: tuple[str, ...]
    flags: int = 0
    profiles: tuple[str, ...] = ()  # empty: every profile
    files: tuple[str, ...] = ()  # empty: every file with a listed suffix


RULES = (
    # Banned: raw DOM sinks. The identifier itself is banned, so `+=`, bracket
    # access, Object.assign and multi-line assignments are all caught.
    Rule("XSS.HTML_SINK", "A05", BANNED,
         r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|srcdoc|setHTMLUnsafe|parseHTMLUnsafe|createContextualFragment|dangerouslySetInnerHTML)\b"
         r"|\bdocument\s*\.\s*write(?:ln)?\b",
         "Raw HTML sink. Use textContent on a concrete element type (e.g. HTMLParagraphElement), framework escaping, "
         "or renderSanitizedHtml from the trusted boundary (safevalues)",
         JS + COMPONENTS + TEMPLATES),
    Rule("XSS.TEMPLATE_RAW", "A05", BANNED,
         r"\bv-html\s*=|\bth:utext\s*=|\{@html\b|\bset:html\s*=|<%-|\{\{\{|\|\s*safe\b|\|\s*raw\b|\bautoescape\s+(?:false|off)\b",
         "Template output without contextual auto-escaping. Render escaped text, or pass sanitized typed HTML through the trusted boundary",
         COMPONENTS + TEMPLATES),
    # String or attribute context only, so `{ javascript: ['.js'] }` object keys are not flagged.
    Rule("XSS.JS_URL", "A05", BANNED, r"(?:['\"`]|=)\s*javascript\s*:",
         "javascript: URIs are incompatible with strict CSP. Use a button/anchor with addEventListener", JS + COMPONENTS + TEMPLATES, re.IGNORECASE),
    Rule("XSS.INLINE_HANDLER", "A05", BANNED,
         r"<[a-zA-Z][^>]*\son[a-z]+\s*=\s*['\"]|\.\s*setAttribute\s*\(\s*['\"]on[a-z]+['\"]",
         "Inline event handlers are incompatible with strict CSP. Use addEventListener or framework event bindings", JS + COMPONENTS + TEMPLATES),
    Rule("INJECT.DYNAMIC_EXEC", "A05", BANNED,
         r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*['\"`]",
         "String-to-code execution is banned (and blocked by Trusted Types). Use data, not code", JS + COMPONENTS),
    # Prototype pollution has no browser mitigation, so the writes that reach it are banned in the JS profiles.
    # Reads such as `obj.constructor.name`, `Object.create(null)` and `Foo.prototype.bar = ...` stay legal.
    Rule("JS.PROTOTYPE_POLLUTION", "A08", BANNED,
         r"\b__proto__\b|\bObject\s*\.\s*setPrototypeOf\s*\(|\bconstructor\s*\.\s*prototype\b"
         r"|\bObject\s*\.\s*prototype\s*(?:\.\s*[A-Za-z_$][\w$]*|\[[^\]]*\])\s*=(?!=)",
         "Prototype writes pollute every object. Use a Map or Object.create(null) for untrusted keys and structuredClone to copy, "
         "and never assign through __proto__ or constructor.prototype", JS, profiles=("nextjs", "vite-react", "express")),
    # A warning, not a verdict: a version tag such as `@v4` is an accepted trade-off that keeps routine bumps working.
    Rule("SUPPLY.UNPINNED", "A03", SIGNAL,
         r"\buses\s*:\s*['\"]?(?!\./|docker://)[^\s@'\"]+@(?![0-9a-f]{40}\b)[^\s#'\"]+|\bimage\s*:\s*['\"]?\S+:latest\b",
         "Prefer pinning workflow actions to a full commit SHA and images to a digest or fixed tag (a version tag such as @v4 only warns)", (".yml", ".yaml")),
    # Python API services: each banned call names the safe replacement. `.exec(` (SQLModel sessions) is allowed.
    Rule("PY.DYNAMIC_EXEC", "A05", BANNED, r"(?<![\w.])(?:eval|exec)\s*\(",
         "String-to-code execution is banned. Use data structures or an explicit dispatch table", PY, profiles=PYTHON_API),
    Rule("PY.UNSAFE_DESERIALIZE", "A08", BANNED,
         r"\b(?:pickle|cPickle|dill|marshal)\.loads?\s*\(|\bshelve\.open\s*\(|\byaml\.unsafe_load\s*\("
         r"|\byaml\.(?:load|load_all)\s*\((?![^)\n]*\bSafeLoader\b)",
         "Deserializing untrusted bytes runs code. Use JSON with Pydantic models, or yaml.safe_load", PY, profiles=PYTHON_API),
    Rule("PY.SHELL", "A05", BANNED, r"\bshell\s*=\s*True\b|\bos\.(?:system|popen)\s*\(",
         "Shell strings are injectable. Use subprocess.run([...]) with an argument list and shell=False", PY, profiles=PYTHON_API),
    Rule("PY.TLS_VERIFY_OFF", "A04", BANNED,
         r"\bverify\s*=\s*False\b|\bssl\._create_unverified_context\b|\bCERT_NONE\b|\bcheck_hostname\s*=\s*False\b",
         "Disabling certificate verification enables interception. Use the default verification (or a pinned CA bundle)",
         PY, profiles=PYTHON_API),
    Rule("PY.SQL_FORMAT", "A05", BANNED,
         r"\.(?:execute|executemany|exec_driver_sql|raw)\s*\(\s*f[\"']|\btext\s*\(\s*f[\"']"
         r"|\.(?:execute|executemany)\s*\(\s*[\"'][^\"'\n]*[\"']\s*(?:%|\+|\.format\b)",
         "SQL built from strings is injectable. Use bound parameters (execute(sql, params) or text(...).bindparams)",
         PY, profiles=PYTHON_API),
    Rule("PY.TEMPLATE_AUTOESCAPE_OFF", "A05", BANNED, r"\bautoescape\s*=\s*False\b|\bMarkup\s*\(\s*f[\"']",
         "Templates must autoescape. Use Jinja2Templates / select_autoescape() and pass data, never pre-built HTML",
         PY, profiles=PYTHON_API),    # Express / Node APIs. `regex.exec(...)` and other `.exec(` method calls are not child_process.
    Rule("NODE.SHELL", "A05", BANNED,
         r"\bexecSync\s*\(|(?<![\w.])exec\s*\(|\bchild_process\s*\.\s*exec\s*\(|\bshell\s*:\s*true\b",
         "Shell strings are injectable. Use execFile or spawn with an argument array (shell: false)", JS, profiles=NODE_API),
    Rule("NODE.VM", "A05", BANNED, r"\bvm\s*\.\s*(?:runIn\w*Context|compileFunction)\s*\(|\bnew\s+vm\s*\.\s*Script\s*\(",
         "vm is not a sandbox. Use data and an explicit dispatch table", JS, profiles=NODE_API),
    Rule("NODE.SQL_TEMPLATE", "A05", BANNED,
         r"\.(?:query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*`[^`]*\$\{"
         r"|\.(?:query|execute|raw)\s*\(\s*['\"][^'\"\n]*['\"]\s*\+",
         "SQL built from strings is injectable. Use placeholders ($1, ?) or tagged/parameterized queries", JS, profiles=NODE_API),
    Rule("NODE.TLS_OFF", "A04", BANNED, r"\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\b",
         "Disabling certificate verification enables interception. Use the default verification or a pinned CA", JS,
         profiles=NODE_API),
    Rule("NODE.HTML_TEMPLATE", "A05", BANNED, r"\.(?:send|end|write)\s*\(\s*`[^`]*<[a-zA-Z][^`]*\$\{",
         "HTML assembled from template literals is XSS. Use a template engine with auto-escaping, or res.json", JS,
         profiles=NODE_API),
    # Spring Boot: security configuration lives only in the protected `security` package (the boundary).
    Rule("SPRING.SECURITY_CONFIG", "A01", BANNED,
         r"\bpermitAll\s*\(|@PermitAll\b|\.csrf\s*\(|\bweb\.ignoring\s*\(|@EnableWebSecurity\b|\bSecurityFilterChain\b"
         r"|\bWebSecurityCustomizer\b|@EnableMethodSecurity\b",
         "Access-control configuration outside the protected security package. Use SecurityConfig "
         "(PUBLIC_ENDPOINTS is changed only in a human-reviewed PR)", JVM, profiles=SPRING),
    Rule("SPRING.SQL_CONCAT", "A05", BANNED,
         r"\b(?:createQuery|createNativeQuery|prepareStatement|executeQuery|executeUpdate|queryForObject|queryForList"
         r"|queryForMap|queryForRowSet|query|update|execute|batchUpdate)\s*\(\s*(?:\"[^\"\n]*\"\s*(?:\+|\.formatted\s*\()"
         r"|String\.format\s*\()",
         "SQL built from strings is injectable. Use bound parameters (? or :name) or a Spring Data query method",
         JVM, profiles=JVM_SERVER),
    Rule("SPRING.UNSAFE_DESERIALIZE", "A08", BANNED,
         r"\bnew\s+ObjectInputStream\s*\(|\bXMLDecoder\b|\b(?:enableDefaultTyping|activateDefaultTyping)\s*\("
         r"|JsonTypeInfo\.Id\.(?:CLASS|MINIMAL_CLASS)\b",
         "Native or polymorphic deserialization of untrusted data runs code. Use JSON into concrete DTO types",
         JVM, profiles=JVM_SERVER),
    Rule("SPRING.TRUST_ALL", "A04", BANNED,
         r"\bX509TrustManager\b|\bNoopHostnameVerifier\b|\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bTrust(?:All|SelfSigned)Strategy\b"
         r"|\bInsecureTrustManagerFactory\b|[hH]ostnameVerifier[^\n]*->\s*true\b",
         "Trust-all TLS enables interception. Use the JVM defaults or a pinned trust store in the security package",
         JVM, profiles=JVM_SERVER),
    Rule("SPRING.SHELL", "A05", BANNED,
         r"Runtime\.getRuntime\(\)\.exec\s*\(|\"(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?)\"\s*,\s*\"(?:-c|/c|-Command)\"",
         "Shell invocation is injectable. Use ProcessBuilder with a fixed program and separate arguments",
         JVM, profiles=JVM_SERVER),
    Rule("SPRING.SUPPRESS", "A05", BANNED, r"@SuppressFBWarnings\b",
         "Suppressions silence FindSecBugs. Fix the finding; otherwise use a reviewed exemption in the protected policy",
         JVM, profiles=JVM_SERVER),
    # Build scripts are PR-controlled code: the idioms that skip SpotBugs or the security tests are banned,
    # and the SpotBugs report and JUnit results are checked as evidence regardless.
    Rule("SPRING.BUILD_BYPASS", "A05", BANNED,
         r"\bspotbugs\.skip\b|<skip>\s*true\s*</skip>|\bskipTests\b|\bmaven\.test\.skip\b|\btestFailureIgnore\b"
         r"|<failOnError>\s*false|\bexcludeFilter\b|\bignoreFailures\s*(?:=|\.set\s*\()\s*true\b|\bexcludeTestsMatching\b"
         r"|(?:spotbugs\w*|\btest)['\"]?\)?\s*\{[^\n]*\benabled\s*(?:=|\.set\s*\()\s*false|\bexclude\s*\(?\s*['\"][^'\"]*security",
         "Build scripts must not skip SpotBugs or the security tests. Use a reviewed exemption in the protected policy",
         (".gradle", ".kts", ".xml"), profiles=JVM_SERVER,
         files=("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "pom.xml")),
    # Signals: useful candidates with context-dependent meaning; advisory only.
    Rule("AUTH.PERMIT_ALL", "A01", SIGNAL, r"\bpermitAll\s*\(|@PermitAll\b",
         "Public authorization path; keep an explicit contract test for it", JVM),
    Rule("CONFIG.DEBUG", "A02", SIGNAL,
         r"\bdebug\s*[:=]\s*true\b|\bNODE_ENV\s*[:=]\s*['\"]development['\"]|Access-Control-Allow-Origin['\"]?\s*[:=,]\s*['\"]\*",
         "Development mode or unrestricted CORS in application source", JS + JVM + CONFIG, re.IGNORECASE),
    Rule("CRYPTO.WEAK", "A04", SIGNAL,
         r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]|hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1)['\"]"
         r"|Cipher\.getInstance\s*\(\s*['\"](?:DES|DESede|RC4|[A-Za-z0-9]+/ECB)\b",
         "Weak or context-dependent cryptographic primitive", JS + JVM + (".py",)),
    Rule("INJECT.SQL_CONCAT", "A05", SIGNAL,
         r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]{0,120}(?:\+\s*(?:req|request|params|input|user)\b|\$\{\s*(?:req|request|params|input|user)\b|%s|\{[a-z_]+\})",
         "SQL assembled from data; use parameterized queries", JS + JVM + (".py",), re.IGNORECASE),
    Rule("INJECT.SHELL", "A05", SIGNAL, r"\b(?:execSync|exec)\s*\(|Runtime\.getRuntime\(\)\.exec\s*\(|subprocess\.[a-z_]+\([^)]*shell\s*=\s*True|os\.system\s*\(",
         "Shell execution; pass argument vectors, never interpolated strings", JS + JVM + (".py",)),
    Rule("DESIGN.WEAK_RANDOM", "A06", SIGNAL, r"\bMath\.random\s*\(\s*\)|\bnew\s+Random\s*\(",
         "Non-cryptographic randomness; fine for UI, wrong for tokens", JS + JVM),
    Rule("AUTH.HARDCODED_SECRET", "A07", SIGNAL, r"\b(?:password|secret|api[_-]?key)\s*[:=]\s*['\"][^'\"\s]{8,}['\"]",
         "Possible hard-coded credential", JS + JVM + CONFIG + (".py",), re.IGNORECASE),
    Rule("INTEGRITY.DESERIALIZE", "A08", SIGNAL, r"\b(?:ObjectInputStream|pickle\.loads?|yaml\.load\s*\(|unserialize\s*\()",
         "Deserialization of possibly untrusted data", JS + JVM + (".py",)),
    Rule("LOG.SECRET", "A09", SIGNAL,
         r"\b(?:console\.(?:log|info|debug|warn)|logger\.(?:info|debug|warn)|log\.(?:info|debug|warn|[vdiwe])|print)\s*\([^\n]*\b(?:password|token|secret|authorization)\b",
         "Potential secret in application logs", JS + JVM + (".py",), re.IGNORECASE),
    Rule("ERROR.EMPTY_CATCH", "A10", SIGNAL, r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}",
         "Silent exception handling may hide a failed security control", JS + JVM),
    # Demo/sample data and non-production-gated registration: context decides whether these are
    # legitimate (a demo build, an intentional flag), so both stay signals; Gate 03 decides by probing.
    Rule("DEMO.MARKER", "A06", SIGNAL,
         r"lorem\s+ipsum|@example\.(?:com|org|net)\b|\bdemo-user\b|\bsample-user\b|\btest-user@example\b",
         "Demo or sample marker in source; keep fictitious data out of production paths (seed only in test/demo builds)",
         JS + JVM + CONFIG + (".py",), re.IGNORECASE),
    Rule("REACH.GATED_REGISTRATION", "A02", SIGNAL,
         r"\bNODE_ENV\s*!==?\s*['\"]production['\"]|\bFEATURE_[A-Z][A-Z0-9_]*\b|\bfeatureFlag\s*\(|\bisFeatureEnabled\s*\("
         r"|\bos\.environ\.get\(\s*['\"](?:FEATURE_|DEBUG)\b|\bgetenv\(\s*['\"](?:FEATURE_|DEBUG)\b",
         "Registration gated on environment or a feature flag; confirm it is reachable in the production-mode runtime "
         "(runtime.reachability_probes) or declare it disabled in the protected policy",
         JS + JVM + (".py",), re.IGNORECASE),
    # Android: the platform APIs that turn an app into an attack surface. Only the Java
    # trusted boundary under `security/` may use the WebView and TLS ones.
    Rule("ANDROID.WEBVIEW_JS_BRIDGE", "M4", BANNED, r"\baddJavascriptInterface\s*\(",
         "JavaScript bridges expose native methods to any page. Use SafeWebView.addMessageListener (origin allowlist)",
         JVM, profiles=ANDROID),
    Rule("ANDROID.WEBVIEW_JS", "M4", BANNED, r"\bsetJavaScriptEnabled\s*\(\s*true\b|\bjavaScriptEnabled\s*=\s*true\b",
         "Use SafeWebView to enable JavaScript: it loads only allowlisted origins with strict CSP", JVM, profiles=ANDROID),
    Rule("ANDROID.WEBVIEW_FILE_ACCESS", "M4", BANNED,
         r"\bsetAllow(?:File|Content|UniversalAccessFromFileURLs|FileAccessFromFileURLs)\w*\s*\(\s*true\b"
         r"|\ballow(?:FileAccess|ContentAccess|UniversalAccessFromFileURLs|FileAccessFromFileURLs)\s*=\s*true\b",
         "WebView file/content access lets pages read app files. Use WebViewAssetLoader via SafeWebView for local content",
         JVM, profiles=ANDROID),
    Rule("ANDROID.TRUST_ALL", "M5", BANNED,
         r"\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bX509TrustManager\b|[hH]ostnameVerifier[^\n]*->\s*true\b|\.proceed\s*\(\s*\)",
         "Custom trust managers, permissive hostname verifiers and SslErrorHandler.proceed() disable TLS. "
         "Use platform defaults; pin certificates in network_security_config.xml", JVM, profiles=ANDROID),
    Rule("ANDROID.WORLD_ACCESS", "M9", BANNED,
         r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b|\bset(?:Readable|Writable|Executable)\s*\(\s*true\s*,\s*false\s*\)",
         "World-accessible files leak data to other apps. Use app-private storage (Context.getFilesDir / MODE_PRIVATE)",
         JVM, profiles=ANDROID),
    Rule("ANDROID.MUTABLE_PENDING_INTENT", "M4", BANNED, r"\bFLAG_MUTABLE\b",
         "Mutable PendingIntents can be rewritten by the receiver. Use PendingIntent.FLAG_IMMUTABLE (SafeIntents)",
         JVM, profiles=ANDROID),
    Rule("ANDROID.DYNAMIC_CODE", "M2", BANNED,
         r"\b(?:DexClassLoader|InMemoryDexClassLoader|PathClassLoader)\b|\bCONTEXT_INCLUDE_CODE\b",
         "Loading code at runtime bypasses review and signing. Use code shipped in the APK/AAB instead", JVM, profiles=ANDROID),
    Rule("ANDROID.WEAK_CIPHER", "M10", BANNED,
         r"Cipher\.getInstance\s*\(\s*\"(?:AES|DES|DESede|RC4|Blowfish|[A-Za-z0-9]+/ECB/[^\"]*)\"",
         "Bare \"AES\" means ECB. Use SecureStorage (Android Keystore, AES/GCM/NoPadding)", JVM, profiles=ANDROID),
    Rule("ANDROID.MANIFEST_UNSAFE", "M8", BANNED,
         r"android:(?:debuggable|usesCleartextTraffic|testOnly)\s*=\s*\"true\"|cleartextTrafficPermitted\s*=\s*\"true\"",
         "Debuggable, test-only or cleartext settings do not ship. Use build types and network_security_config.xml",
         (".xml",), profiles=ANDROID, files=("AndroidManifest.xml", "network_security_config.xml")),
    # Build scripts are executable and not frozen by Gate 00, so the ways they can silence lint are banned.
    Rule("ANDROID.LINT_BYPASS", "M8", BANNED,
         r"\bbaseline\s*[=(]|\blintConfig\s*=|\b(?:is)?[aA]bortOnError\s*=\s*false\b|\bcheckReleaseBuilds\s*=\s*false\b"
         r"|\bcheckDependencies\s*=\s*false\b|\bignoreWarnings\s*=\s*true\b"
         r"|(?<![\w.])(?:disable|warning|informational|checkOnly)\s*(?:\+=|=|\()",
         "Build scripts must not baseline, relax or reconfigure lint. Use a reviewed exemption in the protected policy",
         (".kts", ".gradle"), profiles=ANDROID),
    # Lint also honours in-source suppressions. Lint issue ids are CamelCase ("SetJavaScriptEnabled"),
    # Kotlin/javac warning names are not ("UNCHECKED_CAST", "deprecation"), so only lint suppressions match.
    Rule("ANDROID.LINT_SUPPRESS", "M8", BANNED,
         r"@SuppressLint\b|@(?:file\s*:\s*)?Suppress(?:Warnings)?\s*\([^)]*\"(?:[A-Z][a-z]\w*|all)\""
         r"|//\s*noinspection\b|\btools\s*:\s*ignore\s*=",
         "Source suppressions silence the security lint checks. Fix the finding; otherwise use the protected "
         "security/ boundary or a reviewed exemption in the protected policy",
         JVM + (".xml",), profiles=ANDROID),
    Rule("ANDROID.SQL_CONCAT", "M4", SIGNAL,
         r"\b(?:rawQuery|execSQL)\s*\(\s*(?:\"[^\"]*\"\s*\+|\"[^\"]*\$)",
         "SQL built from strings; use Room or bound arguments", JVM, profiles=ANDROID),
    Rule("ANDROID.HTML_TEXT", "M4", SIGNAL, r"\b(?:Html\.fromHtml|HtmlCompat\.fromHtml|parseAsHtml)\s*\(",
         "HTML rendered into a TextView can carry clickable links; render text or sanitize", JVM, profiles=ANDROID),
)

# Production code must not import what the policy excludes from review (tests are not scanned).
TEST_IMPORT = Rule(
    "INTEGRITY.TEST_IMPORT", "A08", BANNED,
    r"^\s*(?:from|import)\s+(?:tests?|e2e)(?:\.|\s|$)"
    r"|(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|^\s*import\s*)['\"](?:[^'\"]*/)?(?:tests?|e2e|__tests__)/[^'\"]*['\"]"
    r"|(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|^\s*import\s*)['\"][^'\"]*\.(?:test|spec)(?:\.[cm]?[jt]sx?)?['\"]",
    "Production code imports test code, which Gate 01 does not scan. Use a module under the reviewed source tree",
    PY + JS + COMPONENTS)
RULES = RULES + (TEST_IMPORT,)

# File-tree rules (static.tree_findings): what Gate 01 cannot read would otherwise bypass it.
TREE_RULES = (
    Rule("INTEGRITY.OPAQUE_CODE", "A08", BANNED, "",
         "Python would load this bytecode without checking it against reviewed source (sourceless or unchecked-hash .pyc). "
         "Use source files; bytecode is regenerated by the interpreter", ()),
    Rule("INTEGRITY.SYMLINK", "A08", BANNED, "",
         "Symbolic links are not followed by the scan, so their target is unreviewed. Use a regular file, or a reviewed exemption",
         ()),
    Rule("INTEGRITY.VENDORED_DEPS", "A08", BANNED, "",
         "A committed or nested node_modules directory shadows the locked dependencies for every file below it. "
         "Use the lockfile at the project root", ()),
    Rule("PY.SHADOW_MODULE", "A08", BANNED, "",
         "This module shadows a standard-library or harness module for code run from the project root. Use a distinct name",
         (), profiles=PYTHON_API),
)

# Secrets and leaks (static.scan_secrets): every text file, not only source. Provider formats are
# specific enough to be verdicts; documented placeholders (AWS "...EXAMPLE") are not matched.
SECRET_RULES = (
    Rule("SECRET.PRIVATE_KEY", "A04", BANNED, r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----",
         "Private key committed to the repository. Revoke it, then use a secret manager or CI secret injected at runtime", ()),
    Rule("SECRET.PROVIDER_TOKEN", "A04", BANNED,
         r"\b(?:AKIA|ASIA|ABIA|ACCA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b"
         r"|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b|\bglpat-[A-Za-z0-9_-]{20,}\b"
         r"|\bxox[abposr]-[A-Za-z0-9-]{10,}\b|https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"
         r"|\b[rs]k_live_[A-Za-z0-9]{20,}\b|\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}T3BlbkFJ[A-Za-z0-9_-]{16,}"
         r"|\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{40,}|\bAIza[0-9A-Za-z_-]{35}\b|\bnpm_[A-Za-z0-9]{36}\b"
         r"|\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}|\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"
         r"|\bsk-or-v1-[0-9a-f]{64}\b|\bnvapi-[A-Za-z0-9_-]{40,}",
         "Live credential committed to the repository. Revoke it, then use an environment variable or secret manager", ()),
    Rule("SECRET.ENV_FILE", "A04", BANNED, "",
         "Environment file committed to the repository. Use .env.example with placeholders and keep real values out of git",
         ()),
    Rule("SECRET.URL_CREDENTIALS", "A04", SIGNAL,
         r"\b[a-z][a-z0-9+.-]*://(?![^\s:/@'\"]*:(?:\$\{|<|\*|\{\{|password@|pass@|secret@|changeme@))[^\s:/@'\"$]+:[^\s@/'\"$]{3,}@",
         "Credentials embedded in a URL; load them from the environment", ()),
)
ALL_RULES = RULES + TREE_RULES + SECRET_RULES
RULE_IDS = {rule.id for rule in ALL_RULES}

# These rules are emitted from the language parsers in Gate 01.  Their catalog
# entries stay here for the stable id, category and message used by policies.
MIGRATED_PYTHON_RULE_IDS = frozenset({
    "PY.DYNAMIC_EXEC", "PY.UNSAFE_DESERIALIZE", "PY.SHELL", "PY.TLS_VERIFY_OFF",
    "PY.SQL_FORMAT", "PY.TEMPLATE_AUTOESCAPE_OFF",
})
MIGRATED_JVM_RULE_IDS = frozenset({"SPRING.SQL_CONCAT", "SPRING.SHELL", "SPRING.TRUST_ALL"})
MIGRATED_RULE_IDS = MIGRATED_PYTHON_RULE_IDS | MIGRATED_JVM_RULE_IDS

# Recipes are data for tools and agents, never patches applied by the runner.
# Rules without a recipe retain the compatible, optional null remediation field.
REMEDIATION = {
    "PY.DYNAMIC_EXEC": {"summary": "Replace dynamic execution with an explicit dispatch table.",
                        "before": "result = eval(expression)", "after": "result = handlers[action](payload)",
                        "limits": "Validate the action and payload before dispatching."},
    "PY.UNSAFE_DESERIALIZE": {"summary": "Parse untrusted data with a safe, typed format.",
                              "before": "value = pickle.loads(blob)", "after": "value = Model.model_validate_json(blob)",
                              "limits": "Only migrate trusted historic data after a separate compatibility review."},
    "PY.SHELL": {"summary": "Use an argument vector and keep shell disabled.",
                 "before": "subprocess.run(command, shell=True)",
                 "after": "subprocess.run([program, argument], shell=False, check=True)",
                 "limits": "Validate any user-controlled argument against its business allowlist."},
    "PY.TLS_VERIFY_OFF": {"summary": "Keep certificate verification enabled.",
                          "before": "httpx.get(url, verify=False)", "after": "httpx.get(url, verify=True)",
                          "limits": "Use a reviewed pinned CA bundle when private PKI is required."},
    "PY.SQL_FORMAT": {"summary": "Bind SQL values instead of interpolating them.",
                      "before": "db.execute(f\"SELECT * FROM note WHERE id = {note_id}\")",
                      "after": "db.execute(\"SELECT * FROM note WHERE id = ?\", (note_id,))",
                      "limits": "Identifiers such as table names need a fixed allowlist; placeholders bind values only."},
    "PY.TEMPLATE_AUTOESCAPE_OFF": {"summary": "Keep template autoescaping on and pass plain data.",
                                    "before": "Environment(autoescape=False)",
                                    "after": "Environment(autoescape=select_autoescape())",
                                    "limits": "Sanitized trusted HTML belongs only in the protected rendering boundary."},
    "SPRING.SQL_CONCAT": {"summary": "Bind query values instead of concatenating SQL.",
                           "before": "jdbc.queryForList(\"SELECT * FROM note WHERE id = \" + id)",
                           "after": "jdbc.queryForList(\"SELECT * FROM note WHERE id = ?\", id)",
                           "limits": "Identifiers need a fixed allowlist; JDBC placeholders bind values only."},
    "SPRING.SHELL": {"summary": "Start a fixed program with separate arguments.",
                      "before": "new ProcessBuilder(\"sh\", \"-c\", command).start()",
                      "after": "new ProcessBuilder(\"git\", \"status\").start()",
                      "limits": "Validate any variable argument against the command's accepted values."},
    "SPRING.TRUST_ALL": {"summary": "Use the JVM default trust store and hostname verification.",
                          "before": "HttpClients.custom().setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE)",
                          "after": "HttpClients.custom().build()",
                          "limits": "Private PKI requires a reviewed trust store, never a trust-all manager."},
}


def rule_for_id(rule_id: str) -> Rule:
    return next(rule for rule in RULES if rule.id == rule_id)

# The same generic rule reported in the Mobile Top 10 taxonomy for the android profile.
MOBILE_CATEGORY = {
    "XSS.HTML_SINK": "M4", "XSS.TEMPLATE_RAW": "M4", "XSS.JS_URL": "M4", "XSS.INLINE_HANDLER": "M4",
    "INJECT.DYNAMIC_EXEC": "M4", "SUPPLY.UNPINNED": "M2", "AUTH.PERMIT_ALL": "M3", "CONFIG.DEBUG": "M8",
    "CRYPTO.WEAK": "M10", "INJECT.SQL_CONCAT": "M4", "INJECT.SHELL": "M4", "DESIGN.WEAK_RANDOM": "M10",
    "AUTH.HARDCODED_SECRET": "M1", "INTEGRITY.DESERIALIZE": "M4", "LOG.SECRET": "M6", "ERROR.EMPTY_CATCH": "M8",
    "SECRET.PRIVATE_KEY": "M1", "SECRET.PROVIDER_TOKEN": "M1", "SECRET.ENV_FILE": "M1", "SECRET.URL_CREDENTIALS": "M1",
    "INTEGRITY.OPAQUE_CODE": "M2", "INTEGRITY.SYMLINK": "M2", "INTEGRITY.VENDORED_DEPS": "M2", "INTEGRITY.TEST_IMPORT": "M2",
}


def category_for(rule: Rule, profile: str) -> str:
    return MOBILE_CATEGORY.get(rule.id, rule.category) if profile in ANDROID else rule.category


def rules_for(suffix: str, profile: str = "", name: str = ""):
    return ((rule, re.compile(rule.pattern, rule.flags)) for rule in RULES
            if suffix in rule.languages and (not rule.profiles or profile in rule.profiles)
            and (not rule.files or name in rule.files))
