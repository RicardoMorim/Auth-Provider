<!-- agentic-assurance:v2 -->
# Assurance contract (high-assurance agentic engineering, Spring Boot)

Read these rules before writing code. The gates are verdicts: loop until
`python .assurance/verify.py verify --project .` passes (`py` on Windows).

- **Gate 00, integrity.** Never edit `assurance.toml`, `.assurance/`, the `security` package under
  `src/main/java` and `src/test/java`, `config/spotbugs/`, the `agentic-assurance` block of the build
  script, the wrapper or CI workflows, and never run `seal`, `harden` or `baseline` (a human review step). If a gate blocks
  you, change the code, never the gate.
- **Gate 01, rules.** Security configuration (`permitAll`, CSRF, `SecurityFilterChain`,
  `web.ignoring`) lives only in the protected `security` package. Banned elsewhere: SQL built by
  string concatenation, `String.format` or `.formatted` (use bound parameters or Spring Data
  queries), `ObjectInputStream`/`XMLDecoder` and polymorphic Jackson typing, trust-all TLS,
  `Runtime.exec` and shell `-c` invocations, `@SuppressFBWarnings`, and build-script switches that
  skip SpotBugs or tests. SpotBugs + FindSecBugs must report zero SECURITY findings on fresh
  analysis of this code.
- **Gate 02, tests.** The protected MockMvc suite enumerates every endpoint: each one that is not in
  `SecurityConfig.PUBLIC_ENDPOINTS` must answer 401/403 to anonymous callers, unmapped paths must be
  denied, and every response must carry the security headers. Never widen `PUBLIC_ENDPOINTS` yourself.
  `harden` writes `gradle.lockfile` for every project (`./gradlew resolveAndLockAll --write-locks`;
  the harness block enables locking on every project). Commit those files. A known OSV advisory on a locked
  runtime coordinate fails the gate. Do not drop a coordinate from the lockfile to silence it.
- **Gate 03, runtime.** The app is started on loopback and probed for nosniff, CORP, framing
  protection and Fetch Metadata isolation.
- **Engineering gates (when `assurance.toml` enables them).** `[architecture]`: imports point inwards only
  (domain, then application, adapters, infrastructure); never import an outer layer or a forbidden framework
  from an inner one, and never compute an import at runtime. `[tests]`: work test-first. Write the failing test,
  then the code: every line you change must be executed by the coverage tier, and the unit, integration and e2e
  suites must each pass with real cases.
- **Seam review.** Model findings are candidates to investigate, not proof in either direction.

A false positive goes to a human reviewer as a recorded exemption; never work around a rule.
The protected CI status is the authority; a green local run is not a release approval.
