---
name: safe-api-replacement
description: Replace an API the rules gate bans with its safe equivalent. Use when Gate 01 reports a banned finding or before writing code that touches HTML, code execution, shells, SQL, deserialization or TLS.
---

# Safe API replacement

Generated from the banned-API catalog for the `spring-boot` profile. A banned finding is a build error: change the
code to the replacement, never the gate. A genuine false positive goes to a human as a reviewed exemption.

| Rule | Category | Do this instead |
| --- | --- | --- |
| `XSS.HTML_SINK` | A05 | Raw HTML sink. Use textContent on a concrete element type (e.g. HTMLParagraphElement), framework escaping, or renderSanitizedHtml from the trusted boundary (safevalues) |
| `XSS.TEMPLATE_RAW` | A05 | Template output without contextual auto-escaping. Render escaped text, or pass sanitized typed HTML through the trusted boundary |
| `XSS.JS_URL` | A05 | javascript: URIs are incompatible with strict CSP. Use a button/anchor with addEventListener |
| `XSS.INLINE_HANDLER` | A05 | Inline event handlers are incompatible with strict CSP. Use addEventListener or framework event bindings |
| `INJECT.DYNAMIC_EXEC` | A05 | String-to-code execution is banned (and blocked by Trusted Types). Use data, not code |
| `SPRING.SECURITY_CONFIG` | A01 | Access-control configuration outside the protected security package. Use SecurityConfig (PUBLIC_ENDPOINTS is changed only in a human-reviewed PR) |
| `SPRING.SQL_CONCAT` | A05 | SQL built from strings is injectable. Use bound parameters (? or :name) or a Spring Data query method |
| `SPRING.UNSAFE_DESERIALIZE` | A08 | Native or polymorphic deserialization of untrusted data runs code. Use JSON into concrete DTO types |
| `SPRING.TRUST_ALL` | A04 | Trust-all TLS enables interception. Use the JVM defaults or a pinned trust store in the security package |
| `SPRING.SHELL` | A05 | Shell invocation is injectable. Use ProcessBuilder with a fixed program and separate arguments |
| `SPRING.SUPPRESS` | A05 | Suppressions silence FindSecBugs. Fix the finding; otherwise use a reviewed exemption in the protected policy |
| `SPRING.BUILD_BYPASS` | A05 | Build scripts must not skip SpotBugs or the security tests. Use a reviewed exemption in the protected policy |
| `INTEGRITY.TEST_IMPORT` | A08 | Production code imports test code, which Gate 01 does not scan. Use a module under the reviewed source tree |

## Worked examples

### SPRING.SQL_CONCAT

Bind query values instead of concatenating SQL.

```
- jdbc.queryForList("SELECT * FROM note WHERE id = " + id)
+ jdbc.queryForList("SELECT * FROM note WHERE id = ?", id)
```

Limit: Identifiers need a fixed allowlist; JDBC placeholders bind values only.

### SPRING.TRUST_ALL

Use the JVM default trust store and hostname verification.

```
- HttpClients.custom().setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE)
+ HttpClients.custom().build()
```

Limit: Private PKI requires a reviewed trust store, never a trust-all manager.

### SPRING.SHELL

Start a fixed program with separate arguments.

```
- new ProcessBuilder("sh", "-c", command).start()
+ new ProcessBuilder("git", "status").start()
```

Limit: Validate any variable argument against the command's accepted values.
