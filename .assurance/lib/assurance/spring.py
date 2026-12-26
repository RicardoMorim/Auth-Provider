"""Spring Boot profile (Gradle or Maven): SpotBugs/FindSecBugs and the protected MockMvc suite as evidence.

Build scripts are project code the PR controls, so exit codes are not trusted: the SpotBugs XML
report must be newer than its inputs, cover at least one class and hold no SECURITY finding, and the
security tests must appear, passed, in JUnit reports written by this run.
"""

from hashlib import sha256
from pathlib import Path
import re
import shutil
import subprocess
import time
from urllib.request import urlopen
from . import xml_safe

from .junit import junit_problems
from .osv import check_dependencies, check_resolved_dependencies, gradle_build_scripts
from .process import child_env, resolve_argv


PACKAGE_DECLARATION = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.MULTILINE)
SPOTBUGS_REPORT = {"gradle": "build/reports/spotbugs/main.xml", "maven": "target/spotbugsXml.xml"}
TEST_RESULTS = {"gradle": "build/test-results/test", "maven": "target/surefire-reports"}
BUILD_INPUTS = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "pom.xml")
TEST_METHOD = re.compile(r"@Test\s+(?:public\s+)?void\s+(\w+)\s*\(")
VERSIONS = {"spotbugs-gradle-plugin": "6.5.12", "spotbugs": "4.10.4", "spotbugs-maven-plugin": "4.10.4.1",
            "findsecbugs": "1.14.0"}
BLOCK_START, BLOCK_END = ">>> agentic-assurance", "<<< agentic-assurance"


def build_tool(project: Path) -> str:
    if (project / "build.gradle").is_file() or (project / "build.gradle.kts").is_file():
        return "gradle"
    if (project / "pom.xml").is_file():
        return "maven"
    raise ValueError("No build.gradle(.kts) or pom.xml: scaffold the Spring Boot app first")


def detect_package(project: Path) -> str:
    """The package of the @SpringBootApplication class; the security package goes under it."""
    for path in sorted((project / "src" / "main" / "java").rglob("*.java")):
        text = path.read_text(encoding="utf-8", errors="replace")
        if "@SpringBootApplication" in text:
            match = PACKAGE_DECLARATION.search(text)
            if match:
                return match.group(1)
    raise ValueError("No @SpringBootApplication class with a package under src/main/java")


def _newest(paths) -> float:
    return max((p.stat().st_mtime for p in paths if p.is_file()), default=0.0)


def check_spotbugs_report(project: Path, config) -> str:
    """Gate 01 evidence: a SpotBugs report for the current sources with zero SECURITY findings."""
    report = project / SPOTBUGS_REPORT[build_tool(project)]
    if not report.is_file():
        return f"{report.relative_to(project).as_posix()} missing: SpotBugs did not run"
    inputs = [*(project / "src" / "main").rglob("*"), *(project / "config" / "spotbugs").rglob("*"),
              *(project / name for name in BUILD_INPUTS)]
    if report.stat().st_mtime < _newest(inputs):
        return "SpotBugs report is older than the sources or build scripts: the analysis did not run on this code"
    try:
        root = xml_safe.parse_root(report)
    except xml_safe.ParseError as exc:
        return f"unreadable SpotBugs report: {exc}"
    summary = root.find("FindBugsSummary")
    if summary is None or int(summary.get("total_classes", "0")) == 0:
        return "SpotBugs analysed no classes: the security analysis would be vacuous"
    findings = [bug.get("type", "?") for bug in root.iter("BugInstance") if bug.get("category") == "SECURITY"]
    return f"{len(findings)} FindSecBugs finding(s): {', '.join(sorted(set(findings)))}" if findings else ""


def _test_command(tool: str, test_class: str) -> list[str]:
    if tool == "gradle":
        return ["./gradlew", "test", "--rerun", "--tests", f"*.security.{test_class}"]
    return ["./mvnw", "-B", "test", f"-Dtest={test_class}", "-Dsurefire.failIfNoSpecifiedTests=true"]


def run_security_test(project: Path, config, test_class: str) -> str:
    """Run one protected test class and judge it by the JUnit report this run wrote."""
    tool = build_tool(project)
    sources = list((project / "src" / "test" / "java").rglob(f"security/{test_class}.java"))
    if len(sources) != 1:
        return f"protected test {test_class}.java not found under src/test/java/**/security/"
    required = set(TEST_METHOD.findall(sources[0].read_text(encoding="utf-8")))
    results = project / TEST_RESULTS[tool]
    shutil.rmtree(results, ignore_errors=True)
    started, env = time.time(), child_env()
    try:
        completed = subprocess.run(resolve_argv(project, _test_command(tool, test_class), env), cwd=project, env=env,
                                   encoding="utf-8", errors="replace", capture_output=True,
                                   timeout=config.command_timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"{test_class} did not run: {type(exc).__name__}"
    reports = [p for p in results.glob(f"TEST-*.security.{test_class}.xml") if p.stat().st_mtime >= started - 1]
    if not reports:
        return f"no JUnit report for {test_class} from this run: {(completed.stdout + completed.stderr).strip()[-400:]}"
    problems = junit_problems([p.read_text(encoding="utf-8") for p in reports], required)
    if problems or completed.returncode:
        return problems or f"test run exited {completed.returncode}: {(completed.stdout + completed.stderr).strip()[-400:]}"
    return ""


def evidence_access_control(project: Path, config) -> str:
    """A01 floor: every non-public endpoint denies anonymous callers; unmapped paths are denied."""
    return run_security_test(project, config, "AccessControlTest")


def evidence_headers(project: Path, config) -> str:
    """A02 floor: security headers on every response, cross-site subresource requests refused."""
    return run_security_test(project, config, "SecurityHeadersTest")


EVIDENCE = {"spotbugs-report": check_spotbugs_report, "spring-access-control": evidence_access_control,
            "spring-headers": evidence_headers, "jvm-dependencies": check_dependencies,
            "jvm-dependencies-resolved": check_resolved_dependencies}


GRADLE_PLUGIN = f"id 'com.github.spotbugs' version '{VERSIONS['spotbugs-gradle-plugin']}'"
GRADLE_BLOCK = f"""
// {BLOCK_START}: Gate 01 SpotBugs + FindSecBugs (SECURITY category). Protected by Gate 00.
dependencies {{
    spotbugsPlugins 'com.h3xstream.findsecbugs:findsecbugs-plugin:{VERSIONS['findsecbugs']}'
}}
spotbugs {{
    toolVersion = '{VERSIONS['spotbugs']}'
    ignoreFailures = false
    effort = com.github.spotbugs.snom.Effort.valueOf('MAX')
    reportLevel = com.github.spotbugs.snom.Confidence.valueOf('MEDIUM')
    includeFilter = file('config/spotbugs/security-include.xml')
}}
tasks.named('spotbugsMain') {{
    reports {{
        create('xml') {{ required = true }}
    }}
}}
allprojects {{
    dependencyLocking {{
        lockAllConfigurations()
    }}
    tasks.register("resolveAndLockAll") {{
        notCompatibleWithConfigurationCache("Filters configurations at execution time")
        doFirst {{
            if (!gradle.startParameter.writeDependencyLocks) {{
                throw new GradleException("resolveAndLockAll must be run with --write-locks")
            }}
        }}
        doLast {{
            configurations.findAll {{ it.canBeResolved }}.each {{ it.resolve() }}
        }}
    }}
}}
// {BLOCK_END}
"""
GRADLE_PLUGIN_KTS = f"id(\"com.github.spotbugs\") version \"{VERSIONS['spotbugs-gradle-plugin']}\""
GRADLE_BLOCK_KTS = f"""
// {BLOCK_START}: Gate 01 SpotBugs + FindSecBugs (SECURITY category). Protected by Gate 00.
dependencies {{
    spotbugsPlugins("com.h3xstream.findsecbugs:findsecbugs-plugin:{VERSIONS['findsecbugs']}")
}}
spotbugs {{
    toolVersion.set("{VERSIONS['spotbugs']}")
    ignoreFailures.set(false)
    effort.set(com.github.spotbugs.snom.Effort.MAX)
    reportLevel.set(com.github.spotbugs.snom.Confidence.MEDIUM)
    includeFilter.set(file("config/spotbugs/security-include.xml"))
}}
tasks.named<com.github.spotbugs.snom.SpotBugsTask>("spotbugsMain") {{
    reports.create("xml") {{ required.set(true) }}
}}
allprojects {{
    dependencyLocking {{
        lockAllConfigurations()
    }}
    tasks.register("resolveAndLockAll") {{
        notCompatibleWithConfigurationCache("Filters configurations at execution time")
        doFirst {{
            if (!gradle.startParameter.isWriteDependencyLocks) {{
                throw GradleException("resolveAndLockAll must be run with --write-locks")
            }}
        }}
        doLast {{
            configurations.filter {{ it.isCanBeResolved }}.forEach {{ it.resolve() }}
        }}
    }}
}}
// {BLOCK_END}
"""
MAVEN_BLOCK = f"""\t\t\t<!-- {BLOCK_START}: Gate 01 SpotBugs + FindSecBugs (SECURITY category). Protected by Gate 00. -->
\t\t\t<plugin>
\t\t\t\t<groupId>com.github.spotbugs</groupId>
\t\t\t\t<artifactId>spotbugs-maven-plugin</artifactId>
\t\t\t\t<version>{VERSIONS['spotbugs-maven-plugin']}</version>
\t\t\t\t<configuration>
\t\t\t\t\t<effort>Max</effort>
\t\t\t\t\t<threshold>Medium</threshold>
\t\t\t\t\t<xmlOutput>true</xmlOutput>
\t\t\t\t\t<includeFilterFile>config/spotbugs/security-include.xml</includeFilterFile>
\t\t\t\t\t<plugins>
\t\t\t\t\t\t<plugin>
\t\t\t\t\t\t\t<groupId>com.h3xstream.findsecbugs</groupId>
\t\t\t\t\t\t\t<artifactId>findsecbugs-plugin</artifactId>
\t\t\t\t\t\t\t<version>{VERSIONS['findsecbugs']}</version>
\t\t\t\t\t\t</plugin>
\t\t\t\t\t</plugins>
\t\t\t\t</configuration>
\t\t\t</plugin>
\t\t\t<!-- {BLOCK_END} -->
"""


def patch_build(project: Path) -> str:
    """Add SpotBugs + FindSecBugs as the marker-delimited, Gate 00-protected harness block."""
    if build_tool(project) == "gradle":
        script = project / ("build.gradle" if (project / "build.gradle").is_file() else "build.gradle.kts")
        kotlin_dsl = script.suffix == ".kts"
        text = script.read_text(encoding="utf-8")
        if BLOCK_START in text:
            return "build: harness block already present"
        match = re.search(r"^plugins\s*\{\s*$", text, re.MULTILINE)
        if not match:
            return "build: no plugins { } block found; add SpotBugs by hand"
        plugin, block = (GRADLE_PLUGIN_KTS, GRADLE_BLOCK_KTS) if kotlin_dsl else (GRADLE_PLUGIN, GRADLE_BLOCK)
        text = text[:match.end()] + f"\n    {plugin}" + text[match.end():].rstrip("\n") + "\n" + block
        script.write_text(text, encoding="utf-8")
        return f"build: {script.name} runs SpotBugs + FindSecBugs"
    pom = project / "pom.xml"
    text = pom.read_text(encoding="utf-8")
    if BLOCK_START in text:
        return "build: harness block already present"
    end = text.find("</plugins>", text.find("<build>"))
    if text.find("<build>") < 0 or end < 0:
        return "build: no <build><plugins> section in pom.xml; add the SpotBugs plugin by hand"
    pom.write_text(text[:end].rstrip() + "\n" + MAVEN_BLOCK + "\t\t" + text[end:], encoding="utf-8")
    return "build: pom.xml runs SpotBugs + FindSecBugs"


def write_dependency_locks(project: Path, timeout: int, run=subprocess.run) -> str:
    """Human ``harden`` step for Gradle: ``./gradlew resolveAndLockAll --write-locks``.

    ``dependencies --write-locks`` resolves only the root project. The harness block registers
    ``resolveAndLockAll`` on every project. Maven has no lockfile command; pin every non-test
    coordinate to a literal version. This runs the project's build scripts, so it stays out of
    the gates. An existing harness block is not rewritten.
    """
    if build_tool(project) != "gradle":
        return "maven: pin every non-test dependency to a literal version"
    env = child_env()
    argv = ["./gradlew", "resolveAndLockAll", "--write-locks", "--no-daemon"]
    try:
        completed = run(resolve_argv(project, argv, env), cwd=project, env=env, encoding="utf-8", errors="replace",
                        capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"Gradle could not write gradle.lockfile: {type(exc).__name__}") from exc
    if completed.returncode:
        detail = (completed.stdout + completed.stderr).strip()[-400:]
        raise ValueError(f"Gradle could not write gradle.lockfile: {detail}")
    scripts = gradle_build_scripts(project)
    if not scripts:
        raise ValueError("no Gradle build script to lock")
    missing = []
    for script in scripts:
        lock = script.parent / "gradle.lockfile"
        if lock.is_symlink() or not lock.is_file():
            rel = script.parent.relative_to(project).as_posix()
            missing.append("." if rel == "." else rel)
    if missing:
        shown = ", ".join(sorted(set(missing)))
        raise ValueError(f"no gradle.lockfile beside the build script ({shown}): the harness block must register "
                         "resolveAndLockAll with lockAllConfigurations(); an existing block is not rewritten")
    return "gradle.lockfile written beside every build script"


def _download(url: str) -> bytes:
    with urlopen(url, timeout=60) as response:
        return response.read()


def pin_maven_wrapper(project: Path, fetch=_download) -> str:
    """Pin the Maven distribution the wrapper downloads (official repo.maven.apache.org URLs only)."""
    properties = project / ".mvn" / "wrapper" / "maven-wrapper.properties"
    if not properties.is_file():
        return "maven wrapper: none (commit mvnw so the gates run a pinned Maven)"
    text = properties.read_text(encoding="utf-8")
    if "distributionSha256Sum=" in text:
        return "maven wrapper: already pinned"
    match = re.search(r"^distributionUrl=(\S+)$", text, re.MULTILINE)
    if not match or not match.group(1).startswith("https://repo.maven.apache.org/maven2/org/apache/maven/"):
        raise ValueError("maven-wrapper.properties must download Maven from https://repo.maven.apache.org/maven2/")
    digest = sha256(fetch(match.group(1))).hexdigest()
    properties.write_text(text.rstrip("\n") + f"\ndistributionSha256Sum={digest}\n", encoding="utf-8")
    return "maven wrapper: distributionSha256Sum pinned from repo.maven.apache.org"
