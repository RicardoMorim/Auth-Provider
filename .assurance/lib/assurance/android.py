"""Gate 03 for Android: the platform enforces what the merged manifest declares.

The release APK's merged manifest (app plus every library manifest) is what the OS enforces,
so it is read from the built artifact with `aapt2 dump xmltree`, not from source. The PR gate
never holds a signing key: the unsigned release APK is checked here, and the signature scheme
belongs to the release pipeline.
"""

from dataclasses import dataclass, field
from pathlib import Path
import glob
import os
import re
import subprocess
import time
import zipfile
from . import xml_safe

from .process import child_env, resolve_argv, sandbox_kwargs

ANDROID_NS = "http://schemas.android.com/apk/res/android:"
GRADLE_VERIFICATION_NS = "https://schema.gradle.org/dependency-verification"
COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")
LINE = re.compile(r"^(?P<indent>\s*)(?P<kind>[EA]): (?P<body>.*)$")
ATTRIBUTE = re.compile(r'^(?P<name>[^(=]+)(?:\(0x[0-9a-f]+\))?=(?P<value>.*?)(?: \(Raw: .*\))?$')


@dataclass
class Element:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    children: list["Element"] = field(default_factory=list)

    def attr(self, name: str) -> str | None:
        return self.attrs.get(ANDROID_NS + name, self.attrs.get(name))

    def find_all(self, tag: str):
        for child in self.children:
            if child.tag == tag:
                yield child
            yield from child.find_all(tag)


def parse_xmltree(text: str) -> Element:
    """Parse `aapt2 dump xmltree` output into an element tree (namespace lines are skipped)."""
    root = Element("#document")
    stack: list[tuple[int, Element]] = [(-1, root)]
    for raw in text.splitlines():
        match = LINE.match(raw)
        if not match:
            continue
        indent, body = len(match.group("indent")), match.group("body")
        if match.group("kind") == "E":
            element = Element(body.split(" (line=")[0].strip())
            while stack[-1][0] >= indent:
                stack.pop()
            stack[-1][1].children.append(element)
            stack.append((indent, element))
        else:
            attribute = ATTRIBUTE.match(body)
            if attribute:
                stack[-1][1].attrs[attribute.group("name").strip()] = attribute.group("value").strip().strip('"')
    return root


def _true(value: str | None) -> bool:
    return value is not None and value.lower() in {"true", "0xffffffff", "-1"}


def _is_launcher_only(component: Element) -> bool:
    filters = list(component.find_all("intent-filter"))
    if not filters:
        return False
    for intent_filter in filters:
        actions = {a.attr("name") for a in intent_filter.find_all("action")}
        categories = {c.attr("name") for c in intent_filter.find_all("category")}
        if actions != {"android.intent.action.MAIN"} or categories != {"android.intent.category.LAUNCHER"} \
                or any(True for _ in intent_filter.find_all("data")):
            return False
    return True


def _full_name(name: str, package: str) -> str:
    return package + name if name.startswith(".") else name


def check_manifest(tree: Element, *, target_sdk_min: int, exported_allowlist) -> list[tuple[str, str]]:
    """Returns [(check, error or "")] for the merged manifest."""
    manifest = next(tree.find_all("manifest"), None)
    application = next(tree.find_all("application"), None)
    if manifest is None or application is None:
        return [("manifest", "merged manifest has no <manifest>/<application>")]
    package = manifest.attr("package") or ""
    results = [
        ("debuggable", "release build is debuggable" if _true(application.attr("debuggable")) else ""),
        ("test-only", "release build is testOnly" if _true(application.attr("testOnly")) else ""),
        ("cleartext", "usesCleartextTraffic is true" if _true(application.attr("usesCleartextTraffic")) else ""),
        ("network-security-config", "" if application.attr("networkSecurityConfig") else "application has no networkSecurityConfig"),
        ("backup", "" if application.attr("allowBackup") in {"false", "0x0"} or application.attr("dataExtractionRules")
         else "allowBackup is not false and no dataExtractionRules restrict backups"),
    ]
    sdk = next(tree.find_all("uses-sdk"), None)
    target = sdk.attr("targetSdkVersion") if sdk is not None else None
    try:
        target_level = int(target, 0) if target else 0
    except ValueError:
        target_level = 0
    results.append(("target-sdk", "" if target_level >= target_sdk_min else
                    f"targetSdkVersion {target_level or 'missing'} is below the floor {target_sdk_min}"))
    allowed = set(exported_allowlist)
    exposed = []
    for tag in COMPONENTS:
        for component in application.find_all(tag):
            name = _full_name(component.attr("name") or "?", package)
            if not _true(component.attr("exported")) or component.attr("permission") or name in allowed:
                continue
            if tag in {"activity", "activity-alias"} and _is_launcher_only(component):
                continue
            exposed.append(f"{tag} {name}")
    results.append(("exported-components", "" if not exposed else
                    "exported without permission or reviewed allowlist entry: " + ", ".join(exposed)))
    return results


def find_sdk(project: Path) -> Path | None:
    candidates = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    local = project / "local.properties"
    if local.is_file():
        for line in local.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("sdk.dir="):
                candidates.append(line.split("=", 1)[1].replace("\\:", ":").replace("\\\\", "\\"))
    candidates += [os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk"),
                   os.path.join(Path.home(), "Android", "Sdk"), os.path.join(Path.home(), "Library", "Android", "sdk")]
    for candidate in candidates:
        if candidate and (Path(candidate) / "build-tools").is_dir():
            return Path(candidate)
    return None


def find_aapt2(sdk: Path) -> Path | None:
    names = ("aapt2.exe", "aapt2") if os.name == "nt" else ("aapt2",)
    versions = sorted((sdk / "build-tools").iterdir(), key=lambda p: [int(x) if x.isdigit() else x for x in re.split(r"[.-]", p.name)])
    for version in reversed(versions):
        for name in names:
            if (version / name).is_file():
                return version / name
    return None


def _check(name: str, error: str):
    return {"name": f"runtime:{name}", "status": "failed" if error else "passed", "detail": error}


def _manifest_checks(project: Path, spec: dict):
    apks = sorted(glob.glob(str(project / spec["apk"])), key=os.path.getmtime)
    if not apks:
        return [_check("apk", f"No APK matches {spec['apk']}; the build gate must produce the release APK first")]
    sdk = find_sdk(project)
    aapt2 = find_aapt2(sdk) if sdk else None
    if aapt2 is None:
        return [_check("aapt2", "Android SDK build-tools (aapt2) not found; set ANDROID_HOME")]
    completed = subprocess.run([str(aapt2), "dump", "xmltree", "--file", "AndroidManifest.xml", apks[-1]],
                               env=child_env(), capture_output=True, encoding="utf-8", errors="replace", timeout=120, check=False,
                               **sandbox_kwargs())
    if completed.returncode != 0:
        return [_check("manifest", f"aapt2 could not read the manifest: {completed.stderr.strip()[:500]}")]
    tree = parse_xmltree(completed.stdout)
    return [_check(name, error) for name, error in
            check_manifest(tree, target_sdk_min=spec["target_sdk_min"], exported_allowlist=spec["exported_allowlist"])]


def _fresh(paths, since: float):
    return [path for path in paths if path.stat().st_mtime >= since]


def _lint_inputs_mtime(project: Path) -> float:
    """Newest input lint analyses: sources, build scripts and lint config (build outputs excluded)."""
    newest = 0.0
    candidates = [project / "app" / "lint.xml", project / "gradle" / "libs.versions.toml", *project.glob("*.gradle.kts"),
                  *project.glob("app/*.gradle.kts")]
    candidates += [p for p in (project / "app" / "src").rglob("*") if p.is_file()] if (project / "app" / "src").is_dir() else []
    for path in candidates:
        if path.is_file():
            newest = max(newest, path.stat().st_mtime)
    return newest


def check_lint_report(project: Path, since: float = 0.0) -> str:
    """Gate 01 evidence: a lint report no older than its inputs, with no error, whatever the build script says.

    A disabled lint task, `abortOnError = false` or a redirected report would otherwise turn the lint
    gate into an exit code with nothing behind it. An up-to-date (cached) report is accepted only
    while nothing it analysed has changed since, so disabling lint and then editing code fails.
    """
    threshold = max(_lint_inputs_mtime(project), since)
    reports = _fresh(project.glob("**/build/reports/lint-results-*.xml"), threshold)
    if not reports:
        return "no lint XML report newer than the sources; lint was skipped, disabled or redirected"
    for report in reports:
        try:
            root = xml_safe.fromstring(report.read_bytes())
        except xml_safe.ParseError as exc:
            return f"unreadable lint report {report.name}: {exc}"
        errors = sorted({issue.get("id", "?") for issue in root.iter("issue") if issue.get("severity") in {"Error", "Fatal"}})
        if errors:
            return f"{report.name} reports errors: {', '.join(errors)}"
    return ""


def check_instrumented_results(project: Path, since: float, required) -> str:
    """Gate 03b evidence: the suite ran now, ran tests, had no failures and included every required class."""
    reports = _fresh(project.glob("**/build/outputs/androidTest-results/connected/**/*.xml"), since)
    if not reports:
        return "no instrumented test results were produced by this run"
    total, failed, classes = 0, 0, set()
    for report in reports:
        try:
            root = xml_safe.fromstring(report.read_bytes())
        except xml_safe.ParseError as exc:
            return f"unreadable instrumented results {report.name}: {exc}"
        for case in root.iter("testcase"):
            total += 1
            classes.add(case.get("classname", "").rsplit(".", 1)[-1])
            if case.find("failure") is not None or case.find("error") is not None:
                failed += 1
    if total == 0:
        return "the instrumented suite ran zero tests"
    if failed:
        return f"{failed} instrumented test(s) failed"
    missing = sorted(set(required) - classes)
    return f"required instrumented tests did not run: {', '.join(missing)}" if missing else ""


def _instrumented(project: Path, spec: dict, timeout: int):
    """Gate 03b: the instrumented suite under the StrictMode penaltyDeath() runner (required)."""
    if not spec["instrumented"]:
        return {"name": "runtime:instrumented", "status": "missing", "detail": "No instrumented command; the StrictMode gate is required"}
    env = child_env()
    started = time.time() - 1
    try:
        completed = subprocess.run(resolve_argv(project, spec["instrumented"], env), cwd=project, env=env, encoding="utf-8",
                                   errors="replace", capture_output=True, timeout=timeout, check=False, **sandbox_kwargs())
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _check("instrumented", f"instrumented suite did not complete: {type(exc).__name__}")
    if completed.returncode != 0:
        output = (completed.stdout + completed.stderr)[-2000:]
        return _check("instrumented", "instrumented suite failed (StrictMode violation, crash or test failure; "
                                      "is an emulator connected?)\n" + output)
    return _check("instrumented", check_instrumented_results(project, started, spec.get("required_tests", [])))


def check_dependency_verification(project: Path) -> str:
    """M2 fails closed: Gradle only verifies dependencies when this metadata file exists and is enabled."""
    path = project / "gradle" / "verification-metadata.xml"
    if not path.is_file():
        return ("gradle/verification-metadata.xml is missing, so dependencies are not verified. A human generates it with "
                "`./gradlew --write-verification-metadata sha256 assembleRelease lintRelease assembleDebugAndroidTest test`")
    try:
        root = xml_safe.fromstring(path.read_bytes())
    except xml_safe.ParseError as exc:
        return f"gradle/verification-metadata.xml is not valid XML: {exc}"
    enabled = root.find(f"{{{GRADLE_VERIFICATION_NS}}}configuration/{{{GRADLE_VERIFICATION_NS}}}verify-metadata")
    if enabled is None or (enabled.text or "").strip() != "true":
        return "gradle/verification-metadata.xml does not enable <verify-metadata>true</verify-metadata>"
    if root.find(f"{{{GRADLE_VERIFICATION_NS}}}components/{{{GRADLE_VERIFICATION_NS}}}component") is None:
        return "gradle/verification-metadata.xml lists no verified components"
    return ""


# Mobile Top 10 evidence floors: deterministic checks on the built APK. Each is a floor, not a proof.
SECRET_PATTERNS = {
    "private key": re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "AWS access key id": re.compile(rb"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
    "GitHub token": re.compile(rb"gh[pousr]_[A-Za-z0-9]{36}"),
    "Stripe live key": re.compile(rb"[sr]k_live_[0-9a-zA-Z]{24,}"),
    "Slack token": re.compile(rb"xox[baprs]-[0-9A-Za-z-]{10,}"),
    "Google service account": re.compile(rb'"type"\s*:\s*"service_account"'),
}
SCANNED_ENTRIES = re.compile(r"^(?:classes\d*\.dex|resources\.arsc|assets/.+|res/raw/.+)$")
DANGEROUS_PERMISSIONS = {f"android.permission.{name}" for name in (
    "READ_CALENDAR WRITE_CALENDAR CAMERA READ_CONTACTS WRITE_CONTACTS GET_ACCOUNTS ACCESS_FINE_LOCATION "
    "ACCESS_COARSE_LOCATION ACCESS_BACKGROUND_LOCATION RECORD_AUDIO READ_PHONE_STATE READ_PHONE_NUMBERS CALL_PHONE "
    "ANSWER_PHONE_CALLS READ_CALL_LOG WRITE_CALL_LOG ADD_VOICEMAIL USE_SIP PROCESS_OUTGOING_CALLS BODY_SENSORS "
    "BODY_SENSORS_BACKGROUND SEND_SMS RECEIVE_SMS READ_SMS RECEIVE_WAP_PUSH RECEIVE_MMS READ_EXTERNAL_STORAGE "
    "WRITE_EXTERNAL_STORAGE MANAGE_EXTERNAL_STORAGE READ_MEDIA_IMAGES READ_MEDIA_VIDEO READ_MEDIA_AUDIO "
    "READ_MEDIA_VISUAL_USER_SELECTED ACCESS_MEDIA_LOCATION ACTIVITY_RECOGNITION BLUETOOTH_SCAN BLUETOOTH_CONNECT "
    "BLUETOOTH_ADVERTISE UWB_RANGING NEARBY_WIFI_DEVICES POST_NOTIFICATIONS SYSTEM_ALERT_WINDOW "
    "QUERY_ALL_PACKAGES REQUEST_INSTALL_PACKAGES READ_PRIVILEGED_PHONE_STATE").split()}


def _latest_apk(project: Path, spec: dict):
    apks = sorted(glob.glob(str(project / spec["apk"])), key=os.path.getmtime)
    return Path(apks[-1]) if apks else None


def evidence_apk_secrets(project: Path, spec: dict) -> str:
    """M1 floor: unambiguous secret formats shipped inside the release APK (dex, resources, assets)."""
    apk = _latest_apk(project, spec)
    if apk is None:
        return f"No APK matches {spec['apk']}"
    found = []
    with zipfile.ZipFile(apk) as archive:
        for entry in archive.namelist():
            if SCANNED_ENTRIES.match(entry):
                data = archive.read(entry)
                found += [f"{name} in {entry}" for name, pattern in SECRET_PATTERNS.items() if pattern.search(data)]
    return "secrets shipped in the APK: " + "; ".join(sorted(set(found))) if found else ""


def evidence_minified(project: Path, spec: dict) -> str:
    """M7 floor: R8 ran for this release APK (a mapping file at least as new as the APK)."""
    apk = _latest_apk(project, spec)
    if apk is None:
        return f"No APK matches {spec['apk']}"
    mappings = [p for p in project.glob("**/build/outputs/mapping/release/mapping.txt") if p.stat().st_size > 0]
    if not mappings or max(p.stat().st_mtime for p in mappings) < apk.stat().st_mtime - 300:
        return "release build is not minified (no fresh R8 mapping.txt); set isMinifyEnabled = true for release"
    return ""


def _merged_manifest(project: Path, spec: dict):
    apk = _latest_apk(project, spec)
    sdk = find_sdk(project)
    aapt2 = find_aapt2(sdk) if sdk else None
    if apk is None or aapt2 is None:
        return None, "No release APK or aapt2 to read the merged manifest"
    completed = subprocess.run([str(aapt2), "dump", "xmltree", "--file", "AndroidManifest.xml", str(apk)], env=child_env(),
                               capture_output=True, encoding="utf-8", errors="replace", timeout=120, check=False,
                               **sandbox_kwargs())
    if completed.returncode != 0:
        return None, f"aapt2 could not read the manifest: {completed.stderr.strip()[:300]}"
    return parse_xmltree(completed.stdout), ""


def dangerous_permissions(tree: Element) -> set[str]:
    return {p.attr("name") for tag in ("uses-permission", "uses-permission-sdk-23") for p in tree.find_all(tag)} & DANGEROUS_PERMISSIONS


def evidence_permissions(project: Path, spec: dict) -> str:
    """M6 floor: every dangerous permission in the merged manifest is on the reviewed allowlist."""
    tree, error = _merged_manifest(project, spec)
    if tree is None:
        return error
    extra = sorted(dangerous_permissions(tree) - set(spec.get("permissions_allowlist", [])))
    return "dangerous permissions not on runtime.permissions_allowlist: " + ", ".join(extra) if extra else ""


def evidence_manifest(project: Path, spec: dict) -> str:
    """M8: the merged-manifest invariants of Gate 03, reported as category evidence."""
    tree, error = _merged_manifest(project, spec)
    if tree is None:
        return error
    errors = [f"{name}: {message}" for name, message in
              check_manifest(tree, target_sdk_min=spec["target_sdk_min"], exported_allowlist=spec["exported_allowlist"]) if message]
    return "; ".join(errors)


EVIDENCE = {"apk-secrets": evidence_apk_secrets, "minified": evidence_minified,
            "permissions": evidence_permissions, "manifest": evidence_manifest}


def run_android(project: Path, spec: dict, timeout: int = 1800):
    """Gate 03 for the android runtime kind: merged-manifest invariants, dependency verification, StrictMode suite."""
    return (_manifest_checks(project, spec) + [_check("dependency-verification", check_dependency_verification(project))]
            + [_instrumented(project, spec, timeout)])
