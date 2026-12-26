"""`harden`: the mechanical Android setup a human used to do by hand after `init`.

Run by a human, once and again after dependency changes. Every step is idempotent. The review
itself is not automated on purpose: the resulting diff is a harness change that lands through a
human-reviewed PR, which is where the assurance comes from.
"""

from hashlib import sha256
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit
from urllib.request import urlopen

from .integrity import BLOCK_END, BLOCK_START
from .process import child_env, resolve_argv

VERSIONS = {"webkit": "1.17.1", "core": "1.19.1", "security_lint": "1.0.4", "test_runner": "1.7.0", "test_junit": "1.3.0"}
VERIFY_TASKS = ["assembleRelease", "lintRelease", "assembleDebugAndroidTest", "test"]
DISTRIBUTION = re.compile(r"^distributionUrl=(\S+)$", re.MULTILINE)


def build_block(package: str) -> str:
    v = VERSIONS
    return f"""
// {BLOCK_START}:v2 — installed by `assurance harden`, protected by Gate 00; change it only in a reviewed PR.
// SDK levels only ever move up: compile 37 (androidx.core {v['core']}), min 26 (boundary APIs), target 36 (policy floor).
android {{
    compileSdk = maxOf(compileSdk ?: 37, 37)
    defaultConfig {{
        minSdk = maxOf(minSdk ?: 26, 26)
        targetSdk = maxOf(targetSdk ?: 36, 36)
        testInstrumentationRunner = "{package}.security.AssuranceTestRunner"
    }}
    lint {{
        abortOnError = true
        checkDependencies = true
    }}
}}
dependencies {{
    implementation("androidx.webkit:webkit:{v['webkit']}")
    implementation("androidx.core:core:{v['core']}")
    lintChecks("com.android.security.lint:lint:{v['security_lint']}")
    androidTestImplementation("androidx.test:runner:{v['test_runner']}")
    androidTestImplementation("androidx.test.ext:junit:{v['test_junit']}")
}}
// {BLOCK_END}
"""


def patch_build_script(project: Path, package: str) -> str:
    script = project / "app" / "build.gradle.kts"
    if not script.is_file():
        raise ValueError("harden supports the Kotlin DSL only: app/build.gradle.kts not found")
    text = script.read_text(encoding="utf-8")
    if BLOCK_START in text:
        return "build script: harness block already present"
    script.write_text(text.rstrip("\n") + "\n" + build_block(package), encoding="utf-8")
    return "build script: harness block appended"


def patch_manifest(project: Path) -> str:
    manifest = project / "app" / "src" / "main" / "AndroidManifest.xml"
    if not manifest.is_file():
        raise ValueError("app/src/main/AndroidManifest.xml not found")
    text = manifest.read_text(encoding="utf-8")
    if "android:networkSecurityConfig" in text:
        return "manifest: networkSecurityConfig already set (Gate 03 verifies it)"
    patched, count = re.subn(r"<application\b", '<application\n        android:networkSecurityConfig="@xml/network_security_config"',
                             text, count=1)
    if not count:
        raise ValueError("AndroidManifest.xml has no <application> element")
    manifest.write_text(patched, encoding="utf-8")
    return "manifest: networkSecurityConfig added"


def _fetch(url: str) -> str:
    with urlopen(url, timeout=30) as response:
        return response.read(200).decode("ascii", errors="replace").strip()


def pin_wrapper(project: Path, fetch=_fetch) -> str:
    properties = project / "gradle" / "wrapper" / "gradle-wrapper.properties"
    if not properties.is_file():
        raise ValueError("gradle/wrapper/gradle-wrapper.properties not found")
    text = properties.read_text(encoding="utf-8")
    if "distributionSha256Sum=" in text:
        return "wrapper: distributionSha256Sum already pinned"
    match = DISTRIBUTION.search(text)
    if not match:
        raise ValueError("gradle-wrapper.properties has no distributionUrl")
    url = match.group(1).replace("\\:", ":")
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname != "services.gradle.org" or not parts.path.endswith(".zip"):
        raise ValueError(f"Refusing to pin a non-official Gradle distribution: {url}")
    checksum = fetch(url + ".sha256")
    if not re.fullmatch(r"[0-9a-f]{64}", checksum):
        raise ValueError("services.gradle.org returned no valid SHA-256")
    properties.write_text(text.rstrip("\n") + f"\ndistributionSha256Sum={checksum}\n", encoding="utf-8")
    return "wrapper: distributionSha256Sum pinned from services.gradle.org"


PLATFORMS = ("linux", "osx", "windows")
AAPT2_ARTIFACT = re.compile(r'( *)<artifact name="aapt2-(?P<version>[\w.-]+?)-(?P<os>linux|osx|windows)\.jar">.*?</artifact>\n', re.DOTALL)
GOOGLE_MAVEN = "https://dl.google.com/android/maven2/com/android/tools/build/aapt2"


def _fetch_bytes(url: str) -> bytes:
    with urlopen(url, timeout=120) as response:
        return response.read()


def cover_platforms(project: Path, fetch=_fetch_bytes) -> str:
    """aapt2 ships one jar per OS; Gradle records only the current one, so CI on another OS would fail
    verification. Add the other OS jars' SHA-256, computed from the same official Google Maven source."""
    metadata = project / "gradle" / "verification-metadata.xml"
    text = metadata.read_text(encoding="utf-8")
    found = list(AAPT2_ARTIFACT.finditer(text))
    if not found:
        return "dependency verification: no platform-specific aapt2 artifact to cover"
    indent, version = found[0].group(1), found[0].group("version")
    present = {match.group("os") for match in found if match.group("version") == version}
    added = []
    for os_name in PLATFORMS:
        if os_name in present:
            continue
        name = f"aapt2-{version}-{os_name}.jar"
        digest = sha256(fetch(f"{GOOGLE_MAVEN}/{version}/{name}")).hexdigest()
        added.append(f'{indent}<artifact name="{name}">\n{indent}   <sha256 value="{digest}" origin="agentic-assurance harden: '
                     f'dl.google.com"/>\n{indent}</artifact>\n')
    if added:
        end = found[-1].end()
        metadata.write_text(text[:end] + "".join(added) + text[end:], encoding="utf-8")
    return f"dependency verification: aapt2 {version} covered for {', '.join(PLATFORMS)}"


def write_verification(project: Path, timeout: int = 1800, fetch=_fetch_bytes) -> str:
    """Trust on first use, made reviewable: PGP signatures where published, SHA-256 for the rest."""
    env = child_env()
    for kinds, extra in (("pgp,sha256", ["--export-keys"]), ("sha256", [])):
        argv = resolve_argv(project, ["./gradlew", "--no-daemon", "--write-verification-metadata", kinds, *extra, *VERIFY_TASKS], env)
        completed = subprocess.run(argv, cwd=project, env=env, encoding="utf-8", errors="replace",
                                   capture_output=True, timeout=timeout, check=False)
        if completed.returncode == 0:
            return (f"dependency verification: gradle/verification-metadata.xml written ({kinds}); "
                    + cover_platforms(project, fetch))
    raise ValueError("Gradle could not write verification metadata:\n" + (completed.stdout + completed.stderr)[-1500:])
