"""Versioned policy: security invariants defined outside the agent loop.

The policy is itself protected (Gate 00). In protected CI it is always loaded
from the base branch, so a PR cannot relax its own rules or add exemptions.
"""

from dataclasses import dataclass, field as dataclass_field
from datetime import date
import json
from pathlib import Path
import re
import tomllib
from urllib.parse import urlsplit

from .catalog import RULE_IDS
from .route_discovery import (parse_authorization_matrix, parse_contamination_probes, parse_counterfactual_probes,
                              parse_error_probes, parse_flow_probes, parse_identities, parse_isolation_probes,
                              parse_ownership_probes, parse_reachability_probes, parse_semantic_probes,
                              parse_xsrf_probes)
from .static import SECRET_DEFAULT_EXCLUDE
from . import architecture as architecture_gate
from . import baseline
from . import provenance as provenance_gate
from . import quality as quality_stacks
from . import suites
from .guardrails import GuardrailsConfig, parse_guardrails_config
from .mcp_security import MCPSecurityConfig, parse_mcp_security_config
from .runtime_monitoring import MonitoringConfig, parse_monitoring_config
from .supply_chain import SupplyChainConfig, parse_supply_chain_config
from .taxonomy import Taxonomy, for_profile


POLICY_VERSION = 2
PROVIDERS = ("openai", "anthropic", "google", "openrouter", "nvidia")
# The one place a provider's key variable is named: judge requests, doctor and the protected workflow use it.
PROVIDER_KEYS = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY", "google": "GEMINI_API_KEY",
                 "openrouter": "OPENROUTER_API_KEY", "nvidia": "NVIDIA_API_KEY"}
# Policies written before judge.shadow existed compared the primary with every other original provider.
LEGACY_SHADOW_PROVIDERS = ("openai", "anthropic", "google")
NVIDIA_HOSTED_URL = "https://integrate.api.nvidia.com/v1"
MAX_JUDGE_CHAIN = 6
# New policies: NVIDIA first, then OpenRouter's free models, then Gemini. OpenAI and Anthropic stay off
# until a project adds them to the chain or the shadow list.
DEFAULT_JUDGE_CHAIN = ["nvidia", "openrouter:qwen/qwen3.8-27b:free",
                       "openrouter:nvidia/nemotron-3-super-120b-a12b:free", "google"]
DEFAULT_JUDGE_MODELS = {"google": "gemini-3.8-flash", "nvidia": "nvidia/nemotron-3-ultra-550b-a55b"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
JUDGE_MODES = ("off", "advisory", "blocking")
RUNTIME_KINDS = ("document", "api", "android", "none")
DEFAULT_COMMAND_TIMEOUT = 600

# Agent instructions are part of the harness: the rules files and the installed skills (a weakened playbook is a weakened gate).
JS_AST_PROFILES = {"nextjs", "vite-react", "express"}
JS_AST_LINES = ("# Tree-sitter layer on top of the regex rules: sinks reached through folded constants (el['inner' + 'HTML']),",
                "# indirect eval, Reflect.set and destructured Object/document members. Needs the reviewed parser wheels",
                "# (.assurance/requirements-parser.txt); with this on, a missing parser fails Gate 01 instead of being skipped.",
                "js_ast = true")
COMMON_PROTECT = ["assurance.toml", ".assurance/**", ".github/workflows/**", ".agents/rules/**", ".agents/skills/**",
                  ".claude/skills/**", "AGENTS.md", "CLAUDE.md"]
COMMON_EXCLUDE = ["dist/**", "build/**", "out/**", "target/**", "coverage/**", "tests/**", "test/**", "e2e/**",
                  "src/test/**", "**/__tests__/**", "**/*.test.*", "**/*.spec.*"]
def _builtin(name: str) -> list[str]:
    """A deterministic check shipped with the harness (android.EVIDENCE, web.EVIDENCE); a floor, not app-specific proof."""
    return ["{python}", ".assurance/verify.py", "evidence", name, "--project", "."]


JS_GATES = {
    "build": ["npm", "run", "build"],
    # --no-inline-config: an eslint-disable comment in the code under review cannot switch a rule off.
    "lint": ["npx", "--no-install", "eslint", "--no-inline-config", "-c", "eslint.assurance.config.mjs", "."],
    "safe_types": ["npx", "--no-install", "tsec", "-p", "tsconfig.assurance.json"],
    # tsec exits 0 on an empty program; this proves every browser-bound source was in it.
    "ts_coverage": _builtin("ts-coverage"),
}
JS_SECURITY_TOOLS = {"devDependencies": ("typescript", "eslint", "typescript-eslint", "tsec", "@safety-web/eslint-plugin", "@playwright/test"),
                     "dependencies": ("safevalues",)}
# `.npmrc` can set node-options, which npm/npx turn into NODE_OPTIONS (e.g. --require) for every tool
# they start, the protected Playwright suite and eslint included.
NPM_CONFIG = ".npmrc"
# pnpm control files that can alter resolution, run hooks during install, or suppress audit findings.
PNPM_CONTROL_PROTECT = [
    ".pnpmfile.cjs",
    "pnpmfile.cjs",
    "pnpm-workspace.yaml",
    ".corepack.env",
    "package.json#packageManager",
    "package.json#pnpm",
]
JS_PROTECT = ["eslint.assurance.config.mjs", "tsconfig.assurance.json", "src/security/**", "tests/security/**",
              "playwright.config.ts", "package.json#scripts", NPM_CONFIG]
JS_PROTECT += [f"package.json#{section}.{name}" for section, names in JS_SECURITY_TOOLS.items() for name in names]
# The lockfile decides what actually gets installed; pin the security tools' resolved/integrity entries too.
JS_PROTECT += [f"package-lock.json#packages.node_modules/{name}" for names in JS_SECURITY_TOOLS.values() for name in names]
JS_BOUNDARY = ["src/security/trusted-boundary.ts"]
# Gradle build scripts execute code, so the wrapper, dependency verification, lint config,
# network security config, the security package and the security tool versions are pinned.
ANDROID_CATALOG = "gradle/libs.versions.toml"
ANDROID_PROTECT = [
    "gradle/wrapper/gradle-wrapper.properties", "gradle/wrapper/gradle-wrapper.jar", "gradle/verification-metadata.xml",
    "settings.gradle.kts", "settings.gradle", "**/lint.xml", "app/src/main/res/xml/network_security_config.xml",
    "app/src/main/java/**/security/**", "app/src/main/kotlin/**/security/**", "app/src/androidTest/**/security/**",
    "app/src/debug/assets/assurance/**",
    # A new lint baseline would silently suppress every existing error; creating one is a harness change.
    "**/lint-baseline.xml",
    # The harness block `harden` appends to the build script, and the PGP keys dependency verification trusts.
    "app/build.gradle.kts@agentic-assurance", "gradle/verification-keyring.*",
] + [f"{ANDROID_CATALOG}#{key}" for key in (
    "versions.agp", "versions.securityLint", "libraries.security-lint", "plugins.android-application")]
ANDROID_BOUNDARY = ["app/src/main/java/**/security/**", "app/src/main/kotlin/**/security/**"]
ANDROID_EXCLUDE = COMMON_EXCLUDE + ["**/build/**", ".gradle/**", "app/src/test/**", "app/src/androidTest/**", "app/src/debug/**"]
ANDROID_GATES = {
    "build": ["./gradlew", "assembleRelease"],
    "lint": ["./gradlew", "lintRelease"],
    # AGP 9 creates host tests only for the tested build type; `test` runs every one that exists.
    "unit": ["./gradlew", "test"],
}
def _connected(test_class: str) -> list[str]:
    """Run one preset instrumented test class (package-independent) on the connected emulator."""
    return ["./gradlew", "connectedDebugAndroidTest",
            f"-Pandroid.testInstrumentationRunnerArguments.tests_regex=.*\\.security\\.{test_class}.*"]


ANDROID_EVIDENCE = {
    "M1": _builtin("apk-secrets"),
    "M2": ["./gradlew", "--dependency-verification=strict", "assembleRelease"],
    # The app's own exported surface; SafeWebViewXssTest (the boundary) is required by Gate 03's required_tests.
    "M4": _connected("ExportedSurfaceFuzzTest"),
    "M5": _connected("CleartextBlockedTest"),
    "M6": _builtin("permissions"),
    "M7": _builtin("minified"),
    "M8": _builtin("manifest"),
    "M9": _connected("SecureStorageTest"),
    "M10": _connected("CryptoPolicyTest"),
    # M3 (authentication/authorization) is app-specific and stays empty until a human writes it.
}
# The instrumented run must contain these preset classes, so an empty or filtered suite cannot pass.
ANDROID_REQUIRED_TESTS = ["StrictModeCanaryTest", "SafeWebViewXssTest", "CleartextBlockedTest", "SecureStorageTest",
                          "CryptoPolicyTest", "ExportedSurfaceFuzzTest"]
# Android 16 (API 36): the Google Play floor for new apps and updates since 2026-08-31.
ANDROID_TARGET_SDK_MIN = 36
BROWSER_XSS = ["npx", "--no-install", "playwright", "test", "tests/security", "--reporter=junit"]
# A03 floor: known high/critical advisories in the dependencies that ship (the lockfile, not dev tooling).
NPM_AUDIT = ["npm", "audit", "--omit=dev", "--audit-level=high"]
PNPM_AUDIT = ["pnpm", "audit", "--prod", "--audit-level=high"]
PIP_AUDIT = ["{python}", "-m", "pip_audit", "--strict", "-r", "requirements.txt"]
CI_PLATFORM_AUDIT = _builtin("python-audit")
# A03 floor for Spring Boot and plain JVM: published OSV advisories on locked runtime coordinates.
JVM_OSV = _builtin("jvm-dependencies")
JVM_OSV_RESOLVED = _builtin("jvm-dependencies-resolved")
# FastAPI: `__PKG_DIR__` and `__APP__` are filled in by init from the detected `app = FastAPI(...)`.
# Ruff's flake8-bandit rules with --isolated (no project config), --ignore-noqa and gitignored files included,
# so neither an inline noqa directive nor an edit to pyproject.toml or .gitignore can switch a check off.
FASTAPI_GATES = {
    "security_lint": ["{python}", "-m", "ruff", "check", "--isolated", "--no-cache", "--ignore-noqa", "--no-respect-gitignore",
                      "--select", "S", "--ignore", "S101", "--extend-exclude", "tests,test,.assurance", "."],
}
FASTAPI_PROTECT = ["tests/security/**", "__PKG_DIR__security/**", "requirements-assurance.txt"]
FASTAPI_EXCLUDE = COMMON_EXCLUDE + [".venv/**", "venv/**"]
# Python libraries and CLIs: the same Ruff security floor and banned-API scan as FastAPI, no web runtime to probe.
# Categories that need a network surface are waived in the reviewed policy; the rest stay required.
PYTHON_LIB_PROTECT = ["requirements-assurance.txt"]
PYTHON_LIB_WAIVED = {
    "A01": "library: no routes or resources to authorize",
    "A02": "library: no running server whose headers or configuration could be probed",
    "A07": "library: no login, session or token flow",
}
# CI/automation platforms (workflow/action repos without a web runtime): same Python security floor as python-lib,
# without requiring a single importable package directory or web server.
CI_PLATFORM_WAIVED = {
    "A01": "ci-platform: no user-facing routes or tenant resources to authorize",
    "A02": "ci-platform: no running HTTP server whose headers or runtime configuration could be probed",
    "A07": "ci-platform: no login, session or user token flow",
}
# Express (Node JS/TS APIs): `__APP_*__` are filled in by init from the detected `const app = express()`.
EXPRESS_TOOLS = ("eslint", "eslint-plugin-security", "typescript-eslint", "typescript")
EXPRESS_PROTECT = (["eslint.assurance.config.mjs", "src/security/**", "tests/security/**", "package.json#scripts", NPM_CONFIG]
                   + [f"package.json#devDependencies.{name}" for name in EXPRESS_TOOLS]
                   + [f"package-lock.json#packages.node_modules/{name}" for name in EXPRESS_TOOLS])
EXPRESS_GATES = {"security_lint": ["npx", "--no-install", "eslint", "--no-inline-config", "-c", "eslint.assurance.config.mjs", "."]}
# Spring Boot: init picks the variant from the build files (Gradle is the Initializr default).
SPRING_PROTECT = ["config/spotbugs/**", "src/main/java/**/security/**", "src/test/java/**/security/**"]
SPRING_START = "--server.address=127.0.0.1 --server.port=3100"
SPRING_VARIANTS = {
    "gradle": {
        "gates": {"spotbugs": ["./gradlew", "spotbugsMain"], "spotbugs_report": _builtin("spotbugs-report")},
        "protect": ["build.gradle@agentic-assurance", "build.gradle.kts@agentic-assurance", "settings.gradle", "settings.gradle.kts",
                    "gradle/wrapper/gradle-wrapper.properties", "gradle/wrapper/gradle-wrapper.jar", *SPRING_PROTECT],
        "start": ["./gradlew", "bootRun", f"--args={SPRING_START}"],
    },
    "maven": {
        "gates": {"spotbugs": ["./mvnw", "-B", "compile", "spotbugs:spotbugs"], "spotbugs_report": _builtin("spotbugs-report")},
        "protect": ["pom.xml@agentic-assurance", ".mvn/wrapper/maven-wrapper.properties", *SPRING_PROTECT],
        "start": ["./mvnw", "-B", "spring-boot:run", f"-Dspring-boot.run.arguments={SPRING_START}"],
    },
}

# Java/Kotlin without Spring Boot (services, CLIs, libraries): SpotBugs + FindSecBugs and the generic JVM
# banned APIs; no web runtime, so Gate 03 does not apply and the web-facing categories stay human.
JVM_PROTECT = ["config/spotbugs/**"]
JVM_VARIANTS = {
    tool: {"gates": variant["gates"], "start": [],
           "protect": [entry for entry in variant["protect"] if entry not in SPRING_PROTECT] + JVM_PROTECT}
    for tool, variant in SPRING_VARIANTS.items()
}

PROFILES = {
    "nextjs": {
        "gates": JS_GATES, "protect": JS_PROTECT + ["proxy.ts"], "boundary": JS_BOUNDARY, "evidence": {"A03": NPM_AUDIT, "A05": BROWSER_XSS},
        "runtime": {"start": ["npx", "--no-install", "next", "start", "-H", "127.0.0.1", "-p", "3100"],
                    "url": "http://127.0.0.1:3100", "kind": "document", "paths": ["/"], "isolated_paths": ["/"],
                    "discovery": "nextjs"},
    },
    "vite-react": {
        "gates": JS_GATES, "protect": JS_PROTECT, "boundary": JS_BOUNDARY, "evidence": {"A03": NPM_AUDIT, "A05": BROWSER_XSS},
        # `vite preview` serves the build with the headers the protected vite-strict-csp plugin computes.
        "runtime": {"start": ["npx", "--no-install", "vite", "preview", "--host", "127.0.0.1", "--port", "3100", "--strictPort"],
                    "url": "http://127.0.0.1:3100", "kind": "document", "paths": ["/"], "isolated_paths": ["/"]},
    },
    "spring-boot": {
        "gates": SPRING_VARIANTS["maven"]["gates"], "protect": SPRING_VARIANTS["maven"]["protect"],
        "boundary": ["src/main/java/**/security/**"], "exclude": COMMON_EXCLUDE + ["**/build/**", ".gradle/**", ".mvn/**"],
        "evidence": {"A01": _builtin("spring-access-control"), "A02": _builtin("spring-headers"), "A03": JVM_OSV},
        "command_timeout": 1800,
        "runtime": {"start": SPRING_VARIANTS["maven"]["start"], "url": "http://127.0.0.1:3100", "kind": "api",
                    "paths": ["/"], "isolated_paths": ["/"], "ready_timeout": 300},
        "variants": SPRING_VARIANTS,
    },
    "jvm": {
        "gates": JVM_VARIANTS["gradle"]["gates"], "protect": JVM_VARIANTS["gradle"]["protect"], "boundary": [],
        "exclude": COMMON_EXCLUDE + ["**/build/**", ".gradle/**", ".mvn/**", "**/src/test/**"], "evidence": {"A03": JVM_OSV},
        "command_timeout": 1800, "runtime": {"kind": "none"}, "variants": JVM_VARIANTS,
    },
    "http-api": {
        "gates": {"build": []}, "protect": [], "boundary": [], "evidence": {},
        "runtime": {"start": [], "url": "", "kind": "api", "paths": [], "isolated_paths": []},
    },
    "express": {
        "gates": EXPRESS_GATES, "protect": EXPRESS_PROTECT, "boundary": [],
        "evidence": {"A01": _builtin("express-access-control"), "A02": _builtin("express-headers"), "A03": NPM_AUDIT},
        "runtime": {"start": ["npm", "start"], "url": "http://127.0.0.1:3100", "kind": "api", "paths": ["/"],
                    "isolated_paths": ["/"], "env": {"NODE_ENV": "production", "PORT": "3100", "HOST": "127.0.0.1"}},
    },
    "fastapi": {
        "gates": FASTAPI_GATES, "protect": FASTAPI_PROTECT, "boundary": [], "exclude": FASTAPI_EXCLUDE,
        "evidence": {"A01": _builtin("api-access-control"), "A02": _builtin("api-headers"), "A03": PIP_AUDIT},
        "runtime": {"start": ["{python}", "-m", "uvicorn", "__APP__", "--host", "127.0.0.1", "--port", "3100"],
                    "url": "http://127.0.0.1:3100", "kind": "api", "paths": ["/"], "isolated_paths": ["/"],
                    "discovery": "fastapi", "app_ref": "__APP__"},
    },
    "python-lib": {
        "gates": FASTAPI_GATES, "protect": PYTHON_LIB_PROTECT, "boundary": [], "exclude": FASTAPI_EXCLUDE,
        "evidence": {"A03": PIP_AUDIT}, "waived": PYTHON_LIB_WAIVED, "runtime": {"kind": "none"},
    },
    "ci-platform": {
        "gates": FASTAPI_GATES, "protect": PYTHON_LIB_PROTECT, "boundary": [], "exclude": FASTAPI_EXCLUDE,
        "evidence": {"A03": CI_PLATFORM_AUDIT}, "waived": CI_PLATFORM_WAIVED, "runtime": {"kind": "none"},
    },
    "android": {
        "gates": ANDROID_GATES, "protect": ANDROID_PROTECT, "boundary": ANDROID_BOUNDARY, "evidence": ANDROID_EVIDENCE,
        "exclude": ANDROID_EXCLUDE, "command_timeout": 1800,
        "runtime": {"kind": "android", "apk": "app/build/outputs/apk/release/*.apk", "target_sdk_min": ANDROID_TARGET_SDK_MIN,
                    "exported_allowlist": [], "instrumented": ["./gradlew", "connectedDebugAndroidTest"],
                    "required_tests": ANDROID_REQUIRED_TESTS, "permissions_allowlist": []},
    },
}


@dataclass(frozen=True)
class Config:
    profile: str
    exclude: list[str]
    trusted_boundary: list[str]
    protect: list[str]
    gates: dict[str, list[str]]
    runtime: dict
    evidence: dict[str, list[str]]
    judge: dict
    exemptions: list[dict]
    controls: dict[str, dict]
    taxonomy: Taxonomy
    evidence_contracts: dict[str, dict]
    require_evidence_contracts: bool = False
    command_timeout: int = DEFAULT_COMMAND_TIMEOUT
    quality: tuple[str, ...] = ()
    secrets_exclude: tuple[str, ...] = tuple(SECRET_DEFAULT_EXCLUDE)
    architecture: dict | None = None
    tests: dict | None = None
    allow_pin_bumps: tuple[str, ...] = ()
    baseline: dict = dataclass_field(default_factory=dict)  # (rule, path, line_sha256) -> known occurrences; see baseline.py
    baseline_path: str = ""
    baseline_strict: bool = True
    waived: dict[str, str] = dataclass_field(default_factory=dict)  # category -> reviewed reason; profiles without a web runtime only
    baseline_expires: date | None = None  # after this day the baseline covers nothing: legacy findings block again
    js_ast: bool = False  # [scan] js_ast: add the tree-sitter JS/TS layer; off for policies written before it existed
    ui_quality: dict | None = None  # Gate 04: UI quality configuration
    guardrails: GuardrailsConfig | None = None  # LLM guardrails for agent inputs/outputs
    mcp_security: MCPSecurityConfig | None = None  # MCP server security validation
    supply_chain: SupplyChainConfig | None = None  # Supply chain attestation (SBOM + SLSA)
    runtime_monitoring: MonitoringConfig | None = None  # Post-deploy runtime monitoring
    provenance: dict | None = None  # [provenance]: declared artifacts bound to this candidate tree (Gate 02)


@dataclass
class UIQualityConfig:
    """Parsed UI quality configuration from assurance.toml."""
    enabled: bool = True
    profile: str = "strict"
    tokens: dict = None
    accessibility: dict = None
    components: dict = None
    responsive: dict = None
    motion: dict = None
    visual_hierarchy: dict = None
    lint: dict = None
    runtime: dict = None
    skills: dict = None

    @classmethod
    def from_toml(cls, data: dict) -> "UIQualityConfig":
        ui_data = data.get("ui_quality", {})
        return cls(
            enabled=ui_data.get("enabled", True),
            profile=ui_data.get("profile", "strict"),
            tokens=ui_data.get("tokens", {}),
            accessibility=ui_data.get("accessibility", {}),
            components=ui_data.get("components", {}),
            responsive=ui_data.get("responsive", {}),
            motion=ui_data.get("motion", {}),
            visual_hierarchy=ui_data.get("visual_hierarchy", {}),
            lint=ui_data.get("lint", {}),
            runtime=ui_data.get("runtime", {}),
            skills=ui_data.get("skills", {}),
        )


def _toml(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return json.dumps(value)


def _runtime_lines(runtime: dict) -> list[str]:
    if runtime["kind"] == "none":
        return ["", "[runtime]", "# No web runtime for this profile: Gate 03 does not apply.", 'kind = "none"']
    if runtime["kind"] == "android":
        return ["", "[runtime]",
                "# Gate 03: the platform enforces. The merged manifest of the built release APK must be non-debuggable,",
                "# cleartext-free, backup-safe, reach the targetSdk floor and export only allowlisted components;",
                "# `instrumented` runs the StrictMode penaltyDeath() suite on an emulator (required).",
                'kind = "android"', f"apk = {_toml(runtime['apk'])}", f"target_sdk_min = {runtime['target_sdk_min']}",
                "# Reviewed list of components allowed to be exported, e.g. the launcher activity.",
                f"exported_allowlist = {_toml(runtime['exported_allowlist'])}",
                f"instrumented = {_toml(runtime['instrumented'])}",
                "# The instrumented run must include these classes with zero failures (no vacuous passes).",
                f"required_tests = {_toml(runtime['required_tests'])}",
                "# Reviewed dangerous permissions the app may request (M6), e.g. \"android.permission.CAMERA\".",
                f"permissions_allowlist = {_toml(runtime['permissions_allowlist'])}"]
    comment = ("# Gate 03: the app is started on loopback and every response must ship strict CSP,\n"
               "# Trusted Types, COOP/CORP, nosniff and framing protection; Fetch Metadata must refuse cross-site subresources."
               if runtime["kind"] == "document" else
               "# Gate 03: the API is started on loopback; every answer must carry nosniff, CORP and framing protection,\n"
               "# and Fetch Metadata must refuse cross-site subresource requests.")
    env = runtime.get("env", {"NODE_ENV": "production"})
    return ["", "[runtime]", comment,
             f"start = {_toml(runtime['start'])}", f"url = {_toml(runtime['url'])}", f"kind = {_toml(runtime['kind'])}",
             f"paths = {_toml(runtime['paths'])}", f"isolated_paths = {_toml(runtime['isolated_paths'])}",
             f"discovery = {_toml(runtime.get('discovery', 'none'))}",
             f"app_ref = {_toml(runtime.get('app_ref', ''))}",
             "route_examples = {}", "error_probes = []",
             "# Optional, reviewed: state-changing endpoints that must answer 403 to a cross-site request, e.g.",
             "# xsrf_probes = [{ path = \"/notes\", method = \"POST\" }]",
             "# Optional, reviewed object-level authorization (BOLA/IDOR): `owner` reads the concrete resource at `path`; `other` and an",
             "# anonymous caller must get 401, 403 or 404. `identities` names the ASSURANCE_IDENTITY_* variables that hold each test",
             "# user's Authorization header value (throwaway users of the instance under test; the policy never holds a credential), e.g.",
             "# identities = { alice = \"ASSURANCE_IDENTITY_ALICE\", bob = \"ASSURANCE_IDENTITY_BOB\" }",
             "# ownership_probes = [{ path = \"/notes/1\", owner = \"alice\", other = \"bob\" }]",
             "# Optional, reviewed extension probes (Gate 03, GET unless a flow writes on a disposable runtime), e.g.",
             "# semantic_probes = [{ name = \"note\", path = \"/notes/1\", identity = \"alice\", assertions = [{ field = \"title\", op = \"eq\", value = \"x\" }] }]",
             "# reachability_probes = [{ name = \"notes\", path = \"/notes\", expect = \"reachable\" }]",
             "# contamination_probes = [{ name = \"users\", path = \"/api/users\", absent_contains = [\"demo-user\"] }]",
             "# isolation_probes = [{ name = \"ctx\", path = \"/notes/1\", sequence = [\"alice\", \"bob\", \"alice\"], markers = { alice = \"a-marker\", bob = \"b-marker\" } }]",
             "# counterfactual_probes = [{ name = \"price\", baseline_path = \"/price?qty=2\", variant_path = \"/price?qty=3\", field = \"total\", op = \"gt\" }]",
             "# flow_probes = [{ name = \"roundtrip\", steps = [{ method = \"POST\", path = \"/notes\", body = \"{}\", capture = \"id\", capture_field = \"id\" }, { method = \"GET\", path = \"/notes/{id}\", contains = [\"{id}\"] }] }]",
             f"ready_timeout = {runtime.get('ready_timeout', 90)}", "", "[runtime.env]",
            *(f"{name} = {_toml(value)}" for name, value in env.items())]


def detect_policy_lockfile(protect: list[str]) -> str:
    """Return the protected JS lockfile path (supporting monorepo prefixes; pnpm wins over npm) or 'package-lock.json'."""
    npm_candidate = ""
    for entry in protect:
        if "#" in entry:
            file_part = entry.partition("#")[0]
            name = Path(file_part).name
            if name == "pnpm-lock.yaml":
                return file_part
            if name == "package-lock.json" and not npm_candidate:
                npm_candidate = file_part
    return npm_candidate or "package-lock.json"


def _detect_npm_workspace_rel(protect: list[str], lockfile: str) -> str:
    """Extract the workspace relative path (e.g. 'apps/web') from workspace-local package-lock.json pins."""
    if _is_pnpm_lockfile(lockfile):
        return ""
    prefix = f"{lockfile}#packages."
    for entry in protect:
        if entry.startswith(prefix):
            rest = entry[len(prefix):]
            if "/node_modules/" in rest and not rest.startswith("node_modules/"):
                return rest.split("/node_modules/", 1)[0]
    return ""


def _is_pnpm_lockfile(lockfile: str) -> bool:
    return Path(lockfile).name == "pnpm-lock.yaml"


def _lockfile_guard_entries(profile: str, lockfile: str) -> list[str]:
    """Fail-closed lockfile & control-file guards enforced for JS profiles (including monorepo prefix)."""
    if profile not in JS_AST_PROFILES:
        return []
    prefix = Path(lockfile).parent.as_posix()
    has_prefix = bool(prefix and prefix != ".")
    if _is_pnpm_lockfile(lockfile):
        guards = [*PNPM_CONTROL_PROTECT, "package-lock.json", "npm-shrinkwrap.json"]
        if has_prefix:
            guards += [
                f"{prefix}/.pnpmfile.cjs",
                f"{prefix}/pnpmfile.cjs",
                f"{prefix}/pnpm-workspace.yaml",
                f"{prefix}/.corepack.env",
                f"{prefix}/.npmrc",
                f"{prefix}/package.json#packageManager",
                f"{prefix}/package.json#pnpm",
                f"{prefix}/package-lock.json",
                f"{prefix}/npm-shrinkwrap.json",
            ]
        return guards
    guards = ["pnpm-lock.yaml", "npm-shrinkwrap.json", ".corepack.env"]
    if has_prefix:
        guards += [
            f"{prefix}/.npmrc",
            f"{prefix}/pnpm-lock.yaml",
            f"{prefix}/npm-shrinkwrap.json",
            f"{prefix}/.corepack.env",
        ]
    return guards


def _apply_lockfile(profile: str, preset: dict, lockfile: str, workspace_rel: str = "") -> dict:
    guards = _lockfile_guard_entries(profile, lockfile)
    if not _is_pnpm_lockfile(lockfile):
        protect = []
        for entry in preset["protect"]:
            if entry.startswith("package-lock.json#"):
                pointer = entry.split("#", 1)[1]
                protect.append(f"{lockfile}#{pointer}")
                # On npm workspaces, also pin the workspace-local override slot so a PR cannot
                # shadow a hoisted tool via packages["<workspace_rel>/node_modules/<tool>"].
                if workspace_rel and pointer.startswith("packages.node_modules/"):
                    tool_sub = pointer[len("packages.node_modules/"):]
                    protect.append(f"{lockfile}#packages.{workspace_rel}/node_modules/{tool_sub}")
            else:
                protect.append(entry)
        return {**preset, "protect": list(dict.fromkeys([*protect, *guards]))} if (guards or lockfile != "package-lock.json") else preset
    protect = [
        f"{lockfile}#packages.{entry[len('package-lock.json#packages.node_modules/'):]}"
        if entry.startswith("package-lock.json#packages.node_modules/") else entry
        for entry in preset["protect"]
    ]
    protect = list(dict.fromkeys([*protect, *guards]))
    gates = {
        name: (["pnpm", *argv[1:]] if argv and argv[0] == "npm" else argv)
        for name, argv in preset["gates"].items()
    }
    evidence = {
        cat: (PNPM_AUDIT if argv == NPM_AUDIT else argv)
        for cat, argv in preset["evidence"].items()
    }
    return {**preset, "protect": protect, "gates": gates, "evidence": evidence}


def _preset(profile: str, variant: str | None, lockfile: str = "package-lock.json", workspace_rel: str = "") -> dict:
    preset = PROFILES[profile]
    if variant:
        chosen = preset["variants"][variant]
        runtime = {**preset["runtime"], "start": chosen["start"]} if preset["runtime"]["kind"] != "none" else preset["runtime"]
        preset = {**preset, "gates": chosen["gates"], "protect": chosen["protect"], "runtime": runtime}
    return _apply_lockfile(profile, preset, lockfile, workspace_rel=workspace_rel)


def default_evidence(profile: str, category: str) -> list[str]:
    """The shipped Gate 02 command for a category; variants never change evidence."""
    return PROFILES[profile]["evidence"].get(category, [])


def is_custom_evidence(config: "Config", category: str) -> bool:
    """A project-supplied command, which a require = true policy accepts only with a reviewed contract."""
    argv = config.evidence[category]
    if config.profile in {"spring-boot", "jvm"} and category == "A03" and argv == JVM_OSV_RESOLVED:
        return False
    if config.profile in {"nextjs", "vite-react", "express"} and category == "A03" and argv == PNPM_AUDIT:
        return False
    return bool(argv) and argv != default_evidence(config.profile, category)


def _quality_lines(profile: str, stacks) -> list[str]:
    available = quality_stacks.PROFILE_STACKS.get(profile, ())
    lines = ["", "[quality]", "# Opt-in code quality gates (Gate 01), judged by each tool's report. Their configuration and pinned",
             "# tools are added to the protected entries automatically. Available for this profile:"]
    lines += [f"#   {stack}: {quality_stacks.STACKS[stack]}" for stack in available] or ["#   none"]
    return lines + [f"stacks = {_toml(list(stacks))}"]


def default_text(profile: str, variant: str | None = None, quality=(), architecture: bool = False,
                 tests: bool = False, lockfile: str = "package-lock.json", workspace_rel: str = "") -> str:
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    quality = quality_stacks.validate(list(quality), profile)
    preset = _preset(profile, variant, lockfile=lockfile, workspace_rel=workspace_rel)
    runtime = preset["runtime"]
    lines = [
        "# Security invariants for this project. Defined outside the agent loop:",
        "# protected CI loads this file from the base branch and Gate 00 rejects any PR that edits it.",
        f"version = {POLICY_VERSION}", f"profile = {_toml(profile)}", "",
        "[scan]", f"exclude = {_toml(preset.get('exclude', COMMON_EXCLUDE))}",
        "# The only files allowed to touch banned sinks. Keep them tiny and protected.",
        f"trusted_boundary = {_toml(preset['boundary'])}",
        *(JS_AST_LINES if profile in JS_AST_PROFILES else ()), "",
        "[secrets]", "# Every other file is scanned for committed credentials (tests and configs too). Only generated output",
        "# may be excluded; a known fake key in a fixture gets a reviewed exemption instead.",
        f"exclude = {_toml(SECRET_DEFAULT_EXCLUDE)}", "",
        "[integrity]", "# Files or JSON keys (file#key.sub) the agent must not change. Checked before any project code runs.",
        f"protect = {_toml(COMMON_PROTECT + preset['protect'])}", "",
        "[gates]", "# Compile/commit-time verdicts. An empty command is a failed gate.",
    ]
    lines += [f"{name} = {_toml(argv)}" for name, argv in preset["gates"].items()]
    if "command_timeout" in preset:
        lines += ["", "[limits]", "# Seconds per command; cold Gradle builds and emulator runs are slow.",
                  f"command_timeout = {preset['command_timeout']}"]
    lines += _runtime_lines(runtime)
    lines += _quality_lines(profile, quality)
    lines += architecture_gate.template_lines(profile, architecture)
    lines += suites.template_lines(profile, tests)
    lines += ["", "[evidence]", "# Focused executable tests per OWASP category. Each must fail when its assertion breaks."]
    for category, (_, expectation) in for_profile(profile).categories.items():
        lines += [f"# {category}: {expectation}", f"{category} = {_toml(preset['evidence'].get(category, []))}"]
    if preset.get("waived"):
        lines += ["", "[evidence.waived]", "# Reviewed: a category this kind of project has no surface for. A waived category needs no",
                  "# evidence command; protected CI reads the list from the base branch, so a PR cannot add to it."]
        lines += [f"{category} = {_toml(reason)}" for category, reason in preset["waived"].items()]
    lines += ["", "[evidence_contracts]", "# New policies require a reviewed contract for custom Gate 02 commands.",
              "require = true"]
    for category, argv in preset["evidence"].items():
        if argv in (NPM_AUDIT, PNPM_AUDIT, PIP_AUDIT):
            lines += ["", f"[evidence_contracts.{category}]", 'kind = "audit"']
        elif argv == BROWSER_XSS:
            lines += ["", f"[evidence_contracts.{category}]", 'kind = "junit"',
                      "min_cases = 8", 'required_prefixes = ["payload stays inert:"]', "required_tests = []"]
    lines += ["", "[judge]", "# Seam patrol: model review of changed files. Advisory by default; findings are candidates, never proof.",
              f"# Providers: {', '.join(PROVIDERS)}. `chain` reviews every change, in order: a judge that fails",
              "# (quota, outage, invalid output) is skipped for the rest of the review and the next one takes over.",
              '# Entries are "provider" (uses <provider>_model) or "provider:model-id". `shadow` providers also review',
              "# a sampled shadow_percent of PRs, for comparison. A provider in neither list is off and needs no key.",
              '# mode = "off" turns the whole review off.',
              'mode = "advisory"', f"chain = {_toml(DEFAULT_JUDGE_CHAIN)}", "shadow = []", "shadow_percent = 10"]
    lines += [f"{provider}_model = {_toml(DEFAULT_JUDGE_MODELS.get(provider, ''))}" for provider in PROVIDERS]
    lines += ["# NVIDIA NIM: the hosted API, or a self-hosted NIM (https, or http on loopback only).",
              f"nvidia_base_url = {_toml(NVIDIA_HOSTED_URL)}",
              '# "deny" routes only to OpenRouter endpoints that do not collect prompts. Some free endpoints may',
              '# need "allow", which lets that provider keep the reviewed source; the chain skips them otherwise.',
              'openrouter_data_collection = "deny"',
              "# Opt-in: candidates may carry one safe replayable request (docs/CI_AND_TRUST.md). It adds nullable unions to the",
              "# schema, so turn it on only after every judge in the chain accepted it against its live API.",
              "probes = false"]
    lines += ["", "[ui_quality]", "# Gate 04: UI Quality - design tokens, WCAG 2.2 AA, component patterns, responsive, motion",
              "# enabled = true", 'profile = "strict"  # "baseline" | "strict"',
              "",
              "# [ui_quality.tokens]",
              "# require_three_layer = true",
              "# ban_hardcoded_values = true",
              '# token_files = ["src/design-tokens/**/*.json", "tokens/**/*.json"]',
              '# required_primitive_categories = ["color", "space", "radius", "font", "font-size", "font-weight", "line-height", "shadow", "duration", "easing", "z-index", "breakpoint"]',
              '# required_semantic_categories = ["color", "space", "radius", "shadow", "transition"]',
              "",
              "# [ui_quality.accessibility]",
              '# wcag_level = "AA"',
              "# contrast_minimum = 4.5",
              "# contrast_large_text = 3.0",
              "# non_text_contrast = 3.0",
              "# touch_target_min = 24",
              "# focus_visible_required = true",
              "# prefers_reduced_motion_required = true",
              "",
              "# [ui_quality.components]",
              "# max_props = 7",
              '# require_compound_pattern_for = ["Tabs", "Select", "Combobox", "Menu", "Dialog", "Accordion", "Disclosure", "Popover", "Tooltip"]',
              '# require_slots_pattern_for = ["Card", "Modal", "Drawer", "PageSection", "Layout", "Header", "Footer", "Sidebar", "Hero", "FeatureGrid"]',
              "# ban_boolean_explosion = true",
              "# max_boolean_props = 3",
              "",
              "# [ui_quality.responsive]",
              "# mobile_first_required = true",
              "# require_clamp_typography = true",
              "# require_container_queries = true",
              "# fluid_spacing_required = true",
              "",
              "# [ui_quality.motion]",
              "# micro_interaction_max_ms = 500",
              "# transition_max_ms = 300",
              "# animation_max_ms = 5000",
              "# require_pause_control_for_autoplay_ms = 5000",
              "",
              "# [ui_quality.visual_hierarchy]",
              "# enforce_heading_hierarchy = true",
              "# spacing_base_unit = 8",
              "# semantic_color_required = true",
              "",
              "# [ui_quality.runtime]",
              '# probe_checks = ["focus-visible-on-interactive", "touch-target-size", "heading-hierarchy", "landmark-structure", "color-contrast", "prefers-reduced-motion-media-query", "skip-link-present", "focus-trap-on-modal", "focus-restoration", "live-regions-on-dynamic-content", "no-flash-above-threshold", "horizontal-scroll-at-200-percent"]',
              "",
              "# [ui_quality.skills]",
              '# generate_skills = ["design-token-usage", "accessible-component-patterns", "compound-component-pattern", "fluid-responsive-design", "motion-accessibility", "visual-hierarchy-tokens", "form-accessibility-patterns", "modal-dialog-accessibility"]',
              "",
              "# [guardrails]", "# LLM guardrails for agent inputs and outputs (deterministic, model-free)",
              "# enabled = true",
              "",
              "# [guardrails.injection_detection]",
              "# injections = [\"code\", \"sqli\", \"template\", \"xss\"]  # enabled injection types",
              "# action = \"reject\"  # \"reject\" or \"omit\"",
              "# yara_path = \".assurance/yara_rules\"  # optional custom YARA rules directory",
              "# yara_rules = { custom_rule = \"rule custom { strings: $a = \\\"pattern\\\" condition: $a }\" }",
              "",
              "# [guardrails.context_bloat_detection]",
              "# max_chars = 5000      # maximum input size",
              "# min_chars = 50        # minimum size for entropy/repetition checks",
              "# min_entropy = 3.5     # Shannon entropy floor (bits/char)",
              "# max_repetition_ratio = 0.4  # repeated n-gram ratio ceiling",
              "# ngram_size = 3        # n-gram size for repetition detection",
              "# max_run_ratio = 0.1   # longest single-character run ratio ceiling",
              "# action = \"reject\"     # \"reject\", \"truncate\", or \"warn\"",
              "",
              "# [mcp_security]", "# MCP server security validation (deterministic, model-free)",
              "# allowlist = []  # list of allowed MCP server names; empty = all allowed (not recommended)",
              "# block_auto_approve_all = true  # reject autoApprove: [\"*\"] or [\"all\"]",
              "# require_scoped_credentials = true  # require MCP_*/ASSURANCE_* prefixed env vars for credentials",
              "# allowed_commands = []  # allowed commands for MCP servers; empty = use forbidden list only",
              '# forbidden_commands = ["bash", "sh", "cmd", "powershell", "python", "node", "npx", "npm", "yarn", "pnpm"]',
              "# max_tools_per_server = 50  # limit tools per server",
              '# allowed_env_prefixes = ["MCP_", "ASSURANCE_"]  # allowed prefixes for credential env vars',
              "",
              "# [supply_chain]", "# Supply chain attestation (SBOM + SLSA provenance)",
              "# [supply_chain.sbom]",
              '# format = "cyclonedx"  # or "spdx"',
              '# output_file = ".assurance/sbom.json"',
              "# include_dev = false  # include dev dependencies in SBOM",
              "# [supply_chain.slsa]",
              "# required_level = 2  # SLSA level 1-4",
              '# provenance_file = ".assurance/provenance.intoto.jsonl"',
              "# builder_id = \"\"  # expected builder identity (optional)",
              "# verify_dependencies = true  # run vulnerability scan on dependencies",
              "# fail_on_vulnerability = true  # fail gate on high/critical vulns",
              "# allowed_vulnerabilities = []  # reviewed CVE exceptions (CVE IDs)",
              "",
              "# [runtime_monitoring]", "# Post-deploy runtime monitoring (Gate 04 extension)",
              "# enabled = true",
              "# anomaly_detection = true",
              '# metrics = ["error_rates", "latency", "auth_failures", "cpu", "memory"]',
              "# error_rate_threshold = 0.05  # 5% error rate",
              "# latency_p99_threshold_ms = 1000  # 1 second",
              "# auth_failure_threshold = 100  # per minute",
              "# check_interval_seconds = 60",
              "# monitoring_duration_seconds = 300  # 5 minutes",
              "# alert_webhook = \"\"  # webhook URL for alerts",
              "# alert_on_anomaly = true",
              '# baseline_file = ".assurance/baseline_metrics.json"',
              "",
              "# Reviewed exemptions only. They take effect in protected CI once merged to the base branch.",
              "# [[exemptions]]", '# rule = "XSS.HTML_SINK"', '# path = "src/legacy/widget.ts"',
              '# line_sha256 = "<sha256 of the stripped source line, printed in the finding>"',
              '# reviewer = "security-reviewer@example.com"', '# reason = "Static trusted template, tracked in SEC-123"']
    return "\n".join(lines) + "\n"


def _pin_bump_repos(value) -> tuple[str, ...]:
    """`owner/repo` or `owner/*`: repositories whose workflow `uses:` pins may change without a human-reviewed PR."""
    repos = _strings(value, "integrity.allow_pin_bumps")
    for repo in repos:
        if not re.fullmatch(r"[\w.-]+/(?:[\w.-]+|\*)", repo):
            raise ValueError(f"integrity.allow_pin_bumps entries must be owner/repo or owner/*: {repo!r}")
    return tuple(repos)


def _strings(value, name):
    if not isinstance(value, list) or any(not isinstance(x, str) or not x for x in value):
        raise ValueError(f"{name} must be a list of non-empty strings")
    return value


def _table(data, name):
    value = data.get(name, {})
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a table")
    return value


def _paths(values, name):
    for path in _strings(values, name):
        if not path.startswith("/") or path.startswith("//") or "#" in path:
            raise ValueError(f"{name} entries must be absolute same-origin paths")
    return values


def _android_runtime(runtime):
    spec = {
        "kind": "android",
        "apk": runtime.get("apk", ""),
        "target_sdk_min": runtime.get("target_sdk_min", ANDROID_TARGET_SDK_MIN),
        "exported_allowlist": _strings(runtime.get("exported_allowlist", []), "runtime.exported_allowlist"),
        "instrumented": _strings(runtime.get("instrumented", []), "runtime.instrumented"),
        "required_tests": _strings(runtime.get("required_tests", ANDROID_REQUIRED_TESTS), "runtime.required_tests"),
        "permissions_allowlist": _strings(runtime.get("permissions_allowlist", []), "runtime.permissions_allowlist"),
    }
    if not isinstance(spec["apk"], str) or not spec["apk"] or spec["apk"].startswith(("/", "\\")) or ".." in spec["apk"]:
        raise ValueError("runtime.apk must be a relative glob inside the project")
    if type(spec["target_sdk_min"]) is not int or not 1 <= spec["target_sdk_min"] <= 100:
        raise ValueError("runtime.target_sdk_min must be an API level")
    return spec


def _runtime(data):
    runtime = _table(data, "runtime")
    if runtime.get("kind") == "android":
        return _android_runtime(runtime)
    if runtime.get("kind") == "none":
        if PROFILES[data["profile"]]["runtime"]["kind"] != "none":
            raise ValueError(f"runtime.kind = \"none\" is only allowed for profiles without a runtime, not {data['profile']}")
        return {"kind": "none"}
    spec = {
        "start": _strings(runtime.get("start", []), "runtime.start"),
        "url": runtime.get("url", ""),
        "kind": runtime.get("kind", "document"),
        "paths": _paths(runtime.get("paths", []), "runtime.paths"),
        "isolated_paths": _paths(runtime.get("isolated_paths", []), "runtime.isolated_paths"),
        "ready_timeout": runtime.get("ready_timeout", 90),
        "env": runtime.get("env", {}),
        "discovery": runtime.get("discovery", "none"),
        "app_ref": runtime.get("app_ref", ""),
        "route_examples": runtime.get("route_examples", {}),
        "error_probes": runtime.get("error_probes", []),
        "xsrf_probes": runtime.get("xsrf_probes", []),
        "identities": runtime.get("identities", {}),
        "ownership_probes": runtime.get("ownership_probes", []),
        "authorization_matrix": runtime.get("authorization_matrix", []),
        "semantic_probes": runtime.get("semantic_probes", []),
        "reachability_probes": runtime.get("reachability_probes", []),
        "contamination_probes": runtime.get("contamination_probes", []),
        "isolation_probes": runtime.get("isolation_probes", []),
        "counterfactual_probes": runtime.get("counterfactual_probes", []),
        "flow_probes": runtime.get("flow_probes", []),
        "disposable": runtime.get("disposable", False),
    }
    _validate_web_runtime(spec)
    return spec



def _validate_web_runtime(spec):
    if not isinstance(spec["url"], str) or spec["kind"] not in RUNTIME_KINDS[:2]:
        raise ValueError("runtime.url must be a string and runtime.kind document or api")
    if type(spec["ready_timeout"]) is not int or not 1 <= spec["ready_timeout"] <= 600:
        raise ValueError("runtime.ready_timeout must be 1..600 seconds")
    if not isinstance(spec["env"], dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in spec["env"].items()):
        raise ValueError("runtime.env must map strings to strings")
    if spec["discovery"] not in {"none", "fastapi", "nextjs"}:
        raise ValueError("runtime.discovery must be none, fastapi or nextjs")
    if spec["discovery"] == "fastapi" and (not isinstance(spec["app_ref"], str) or ":" not in spec["app_ref"]):
        raise ValueError("runtime.app_ref must name the FastAPI module:object")
    _validate_route_examples(spec["route_examples"])
    parse_error_probes(spec["error_probes"])  # DiscoveryError is a ValueError
    parse_xsrf_probes(spec["xsrf_probes"])
    parse_identities(spec["identities"])
    parse_ownership_probes(spec["ownership_probes"], spec["identities"])
    parse_authorization_matrix(spec["authorization_matrix"], spec["identities"])
    parse_semantic_probes(spec["semantic_probes"], spec["identities"])
    parse_reachability_probes(spec["reachability_probes"], spec["identities"])
    parse_contamination_probes(spec["contamination_probes"], spec["identities"])
    parse_isolation_probes(spec["isolation_probes"], spec["identities"])
    parse_counterfactual_probes(spec["counterfactual_probes"], spec["identities"])
    parse_flow_probes(spec["flow_probes"], spec["identities"])
    if type(spec["disposable"]) is not bool:
        raise ValueError("runtime.disposable must be a boolean")


def _validate_route_examples(examples):
    if not isinstance(examples, dict):
        raise ValueError("runtime.route_examples must be a table of route templates and example paths")
    for template, example in examples.items():
        _paths([template], "runtime.route_examples")
        _paths([example], "runtime.route_examples")
        if any(marker in example for marker in ("{", "}", "[", "]")):
            raise ValueError("runtime.route_examples values must be concrete paths")

def _evidence_contracts(data, categories):
    raw = _table(data, "evidence_contracts")
    required = raw.get("require", False)
    if type(required) is not bool:
        raise ValueError("evidence_contracts.require must be a boolean")
    contracts = {}
    for category, spec in raw.items():
        if category == "require":
            continue
        if category not in categories or not isinstance(spec, dict):
            raise ValueError(f"Unknown evidence contract: {category}")
        kind = spec.get("kind")
        if kind == "audit":
            if set(spec) != {"kind"}:
                raise ValueError(f"Audit evidence contract {category} accepts only kind")
            contracts[category] = {"kind": kind}
        elif kind == "junit":
            names = _strings(spec.get("required_tests", []), f"evidence_contracts.{category}.required_tests")
            prefixes = _strings(spec.get("required_prefixes", []), f"evidence_contracts.{category}.required_prefixes")
            minimum = spec.get("min_cases", 1)
            if not names and not prefixes:
                raise ValueError(f"evidence_contracts.{category}.required_tests or required_prefixes is required")
            if type(minimum) is not int or minimum < 1:
                raise ValueError(f"evidence_contracts.{category}.min_cases must be positive")
            contracts[category] = {"kind": kind, "required_tests": names,
                                   "required_prefixes": prefixes, "min_cases": minimum}
        else:
            raise ValueError(f"evidence_contracts.{category}.kind must be audit or junit")
    return required, contracts


def _waivers(data, categories, evidence, runtime) -> dict[str, str]:
    """`[evidence.waived]`: only a profile with no web runtime may waive a category, and never one that has a command."""
    raw = _table(_table(data, "evidence"), "waived")
    if raw and runtime["kind"] != "none":
        raise ValueError("evidence.waived is only allowed for profiles without a runtime (a web or mobile target is probed, not waived)")
    for category, reason in raw.items():
        if category not in categories:
            raise ValueError(f"evidence.waived names an unknown category: {category}")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"evidence.waived.{category} needs a reviewed reason")
        if evidence[category]:
            raise ValueError(f"{category} has an evidence command and cannot also be waived")
    return dict(raw)


def _judge_chain(raw) -> list[tuple[str, str]]:
    """judge.chain: ordered fallbacks, each "provider" (uses <provider>_model) or "provider:model-id"."""
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_JUDGE_CHAIN:
        raise ValueError(f"judge.chain must list 1..{MAX_JUDGE_CHAIN} judges")
    chain = []
    for entry in raw:
        provider, _, model = entry.partition(":") if isinstance(entry, str) else ("", "", "")
        if provider not in PROVIDERS or (_ and not model):
            raise ValueError(f"judge.chain entries must be one of {', '.join(PROVIDERS)}, optionally as provider:model")
        chain.append((provider, model))
    if len(set(chain)) != len(chain):
        raise ValueError("judge.chain must not repeat a judge")
    return chain


def _judge(data):
    judge = _table(data, "judge")
    if "chain" in judge and "primary" in judge:
        raise ValueError("Set judge.chain or judge.primary, not both")
    # A policy written before judge.chain names one primary; the chain then is that provider alone.
    chain = _judge_chain(judge["chain"]) if "chain" in judge else None
    primary = chain[0][0] if chain else judge.get("primary", "openai")
    spec = {"mode": judge.get("mode", "advisory"), "primary": primary, "chain": chain,
            "shadow": judge.get("shadow", [p for p in LEGACY_SHADOW_PROVIDERS if p != primary]),
            "shadow_percent": judge.get("shadow_percent", 0),
            "models": {provider: judge.get(f"{provider}_model", "") for provider in PROVIDERS},
            "base_urls": {"nvidia": judge.get("nvidia_base_url", NVIDIA_HOSTED_URL)},
            "openrouter_data_collection": judge.get("openrouter_data_collection", "deny"),
            "probes": judge.get("probes", False), "block_on": judge.get("block_on", "all")}
    if spec["mode"] not in JUDGE_MODES:
        raise ValueError("judge.mode must be off, advisory or blocking")
    if primary not in PROVIDERS:
        raise ValueError(f"judge.primary must be one of {', '.join(PROVIDERS)}")
    reviewing = {provider for provider, _ in chain} if chain else {primary}
    shadow = spec["shadow"]
    if (not isinstance(shadow, list) or any(p not in PROVIDERS for p in shadow)
            or len(set(shadow)) != len(shadow) or reviewing & set(shadow)):
        raise ValueError(f"judge.shadow must list distinct providers from {', '.join(PROVIDERS)} that are not in the chain")
    if type(spec["probes"]) is not bool:
        raise ValueError("judge.probes must be true or false")
    if spec["block_on"] not in {"all", "confirmed"}:
        raise ValueError("judge.block_on must be all or confirmed")
    if spec["openrouter_data_collection"] not in {"deny", "allow"}:
        raise ValueError("judge.openrouter_data_collection must be deny or allow")
    if type(spec["shadow_percent"]) is not int or not 0 <= spec["shadow_percent"] <= 100:
        raise ValueError("judge.shadow_percent must be 0..100")
    if any(not isinstance(model, str) for model in spec["models"].values()):
        raise ValueError("Judge models must be strings")
    _judge_base_url(spec["base_urls"]["nvidia"], "judge.nvidia_base_url")
    return spec


def _judge_base_url(url, label: str) -> str:
    """Source code is sent there, so it comes from the protected policy and never travels in clear off-host."""
    parts = urlsplit(url) if isinstance(url, str) else None
    secure = parts is not None and (parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS))
    if not secure or not parts.hostname or parts.query or parts.fragment or parts.username or parts.password:
        raise ValueError(f"{label} must be an https URL (http only on loopback) without credentials, query or fragment")
    return url


def judge_chain(judge: dict) -> list[tuple[str, str]]:
    """The reviewing judges in fallback order, as (provider, model); an empty model means none is configured."""
    chain = judge.get("chain") or [(judge["primary"], "")]
    return [(provider, model or judge["models"][provider]) for provider, model in chain]


def enabled_judge_providers(judge: dict) -> list[str]:
    """The providers a review can call: the chain, plus the shadow list when PR sampling is on."""
    chain = list(dict.fromkeys(provider for provider, _ in judge_chain(judge)))
    return [*chain, *(judge["shadow"] if judge["shadow_percent"] else [])]


def _controls(data):
    controls = _table(data, "controls")
    for control_id, control in controls.items():
        if not re.fullmatch(r"(?:ARCH|QUALITY|QA)\.[A-Z0-9_]+", control_id) or not isinstance(control, dict):
            raise ValueError(f"Invalid extension control: {control_id}")
        for field in ("description", "judge_focus"):
            if not isinstance(control.get(field), str) or not control[field].strip():
                raise ValueError(f"Missing {field} for {control_id}")
        control["command"] = _strings(control.get("command", []), f"controls.{control_id}.command")
        if not control["command"]:
            raise ValueError(f"Missing command for {control_id}")
        pattern, extensions = control.get("pattern", ""), control.get("extensions", [])
        if not isinstance(pattern, str) or len(pattern) > 300 or not isinstance(extensions, list) or any(not isinstance(x, str) or not x.startswith(".") for x in extensions):
            raise ValueError(f"Invalid static pattern or extensions for {control_id}")
        if pattern:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid regex for {control_id}: {exc}") from exc
        control["pattern"], control["extensions"] = pattern, extensions
    return controls


def _exemptions(data, controls):
    exemptions = data.get("exemptions", [])
    if not isinstance(exemptions, list):
        raise ValueError("exemptions must be an array of tables")
    for item in exemptions:
        if not isinstance(item, dict) or set(item) != {"rule", "path", "line_sha256", "reviewer", "reason"}:
            raise ValueError("Each exemption needs exactly rule, path, line_sha256, reviewer and reason")
        if item["rule"] not in RULE_IDS and item["rule"] not in controls:
            raise ValueError(f"Exemption names unknown rule: {item['rule']}")
        if not isinstance(item["line_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", item["line_sha256"]):
            raise ValueError("Exemption line_sha256 must be a sha256 hex digest")
        if any(not isinstance(item[k], str) or not item[k].strip() for k in ("path", "reviewer", "reason")):
            raise ValueError("Exemption path, reviewer and reason must be non-empty")
    return exemptions


def _baseline(data, project: Path, missing_ok: bool = False):
    """(path, entries, strict). An enabled baseline that cannot be read fails the load: never a silent pass.
    missing_ok is only for the human `baseline` command that creates the file."""
    table = _table(data, "baseline")
    if not table:
        return "", {}, True, None
    if set(table) - {"path", "strict", "expires"}:
        raise ValueError("baseline accepts only path, strict and expires")
    relative, strict = table.get("path", ".assurance/baseline.json"), table.get("strict", True)
    if not isinstance(strict, bool):
        raise ValueError("baseline.strict must be true or false")
    expires = baseline.parse_expiry(table.get("expires"))
    if missing_ok and not baseline.resolve(project, relative).is_file():
        return relative, {}, strict, expires
    return relative, baseline.load_file(project, relative), strict, expires


def load(project: Path, *, missing_baseline_ok: bool = False) -> Config:
    path = project / "assurance.toml"
    if not path.is_file():
        raise ValueError("Missing assurance.toml; run init")
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    if type(data.get("version")) is not int or data["version"] != POLICY_VERSION or data.get("profile") not in PROFILES:
        raise ValueError(f"Unsupported assurance policy version or profile (expected version {POLICY_VERSION})")
    scan, integrity = _table(data, "scan"), _table(data, "integrity")
    gates, evidence = _table(data, "gates"), _table(data, "evidence")
    if not gates:
        raise ValueError("At least one gate is required")
    controls = _controls(data)
    taxonomy = for_profile(data["profile"])
    require_evidence_contracts, evidence_contracts = _evidence_contracts(data, taxonomy.categories)
    timeout = _table(data, "limits").get("command_timeout", DEFAULT_COMMAND_TIMEOUT)
    stacks = quality_stacks.validate(_table(data, "quality").get("stacks", []), data["profile"])
    tests = suites.parse(data)
    baseline_path, baseline_entries, baseline_strict, baseline_expires = _baseline(data, project, missing_baseline_ok)
    js_ast = scan.get("js_ast", False)
    if type(js_ast) is not bool:
        raise ValueError("scan.js_ast must be true or false")
    if type(timeout) is not int or not 30 <= timeout <= 7200:
        raise ValueError("limits.command_timeout must be 30..7200 seconds")
    ui_quality_raw = data.get("ui_quality")
    if ui_quality_raw is not None and not isinstance(ui_quality_raw, dict):
        raise ValueError("ui_quality must be a table")
    ui_quality = UIQualityConfig.from_toml({"ui_quality": ui_quality_raw}) if ui_quality_raw else None
    guardrails = parse_guardrails_config(data) if "guardrails" in data else None
    mcp_security = parse_mcp_security_config(data) if "mcp_security" in data else None
    supply_chain = parse_supply_chain_config(data) if "supply_chain" in data else None
    runtime_monitoring = parse_monitoring_config(data) if "runtime_monitoring" in data else None
    evidence_commands = {name: _strings(evidence.get(name, []), f"evidence.{name}") for name in taxonomy.categories}
    runtime = _runtime(data)
    raw_protect = _strings(integrity.get("protect", []), "integrity.protect")
    lockfile = detect_policy_lockfile(raw_protect)
    workspace_rel = _detect_npm_workspace_rel(raw_protect, lockfile)
    lockfile_guards = _lockfile_guard_entries(data["profile"], lockfile)
    return Config(
        profile=data["profile"],
        exclude=_strings(scan.get("exclude", []), "scan.exclude"),
        trusted_boundary=_strings(scan.get("trusted_boundary", []), "scan.trusted_boundary"),
        # A quality stack's configuration, pinned tools and lockfile guards are protected whether or not the file lists them.
        protect=list(dict.fromkeys(raw_protect + lockfile_guards + quality_stacks.protect(stacks, lockfile=lockfile, workspace_rel=workspace_rel)
                                   + suites.protect(tests) + ([baseline_path] if baseline_path else []))),
        gates={name: _strings(argv, f"gates.{name}") for name, argv in gates.items()},
        runtime=runtime,
        evidence=evidence_commands,
        judge=_judge(data),
        exemptions=_exemptions(data, controls),
        controls=controls,
        taxonomy=taxonomy,
        evidence_contracts=evidence_contracts,
        require_evidence_contracts=require_evidence_contracts,
        command_timeout=timeout,
        quality=stacks,
        secrets_exclude=tuple(_strings(_table(data, "secrets").get("exclude", SECRET_DEFAULT_EXCLUDE), "secrets.exclude")),
        allow_pin_bumps=_pin_bump_repos(integrity.get("allow_pin_bumps", [])),
        architecture=architecture_gate.parse(data),
        tests=tests,
        baseline=baseline_entries,
        baseline_path=baseline_path,
        baseline_strict=baseline_strict,
        waived=_waivers(data, taxonomy.categories, evidence_commands, runtime),
        baseline_expires=baseline_expires,
        js_ast=js_ast,
        ui_quality=ui_quality,
        guardrails=guardrails,
        mcp_security=mcp_security,
        supply_chain=supply_chain,
        runtime_monitoring=runtime_monitoring,
        provenance=provenance_gate.parse(data),
    )
