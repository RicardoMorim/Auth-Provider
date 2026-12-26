# Configuration Properties Quick Reference

Complete reference for `ricardo.auth.*` properties in v5.x (Java 21+, Spring Boot 3.5+).

> JWT signing uses **RS256** via `RsaKeyProvider`. `ricardo.auth.jwt.secret` is legacy and ignored at runtime.

## Essential Profiles

### Development (`application-dev.yml`)

```yaml
ricardo:
  auth:
    jwt:
      access-token-expiration: 1800000
    cookies:
      access:
        secure: false
      refresh:
        secure: false
    redirect-https: false
    password-reset:
      require-https: false
    openapi:
      public-access: true
```

### Production (`application-prod.yml`)

```yaml
ricardo:
  auth:
    jwt:
      kid: "auth-key-1"
      issuer: "https://auth.example.com"
      audience: "my-app"
      clock-skew-seconds: 30
      include-user-id-claim: true
      access-token-expiration: 900000      # 15 minutes
      refresh-token-expiration: 604800000  # 7 days
      rsa:
        private-key-pem: ${AUTH_JWT_PRIVATE_PEM}
        public-key-pem: ${AUTH_JWT_PUBLIC_PEM}
        key-id: "auth-key-1"
    cookies:
      access:
        secure: true
        http-only: true
        same-site: Strict
        path: "/"
      refresh:
        secure: true
        http-only: true
        same-site: Strict
        path: "/api/auth"
    cors:
      allowed-origins:
        - "https://app.example.com"
      allow-credentials: true
    redirect-https: true
    rate-limiter:
      enabled: true
      type: REDIS
      max-requests: 100
      time-window-ms: 60000
      fail-closed: false
    token-blocklist:
      enabled: true
      type: REDIS
    cache:
      enabled: true
    openapi:
      public-access: false
```

### Verifier-Only / Resource-Server Mode

```yaml
ricardo:
  auth:
    jwt:
      issuer: "https://auth.example.com"
      audience: "my-app"
      rsa:
        public-key-pem: ${AUTH_JWT_PUBLIC_PEM}
        key-id: "auth-key-1"
    security:
      endpoints-enabled: false
    controllers:
      auth:
        enabled: false
      user:
        enabled: false
```

---

## Complete Properties Reference

### Core & Security Routing

```yaml
ricardo:
  auth:
    enabled: true
    redirect-https: true
    security:
      endpoints-enabled: true
      additional-public-endpoints: []
      additional-csrf-ignored-endpoints: []
    openapi:
      public-access: false
```

### JWT & RSA Keys

```yaml
ricardo:
  auth:
    jwt:
      kid: "auth-key-1"
      issuer: ""
      audience: ""
      clock-skew-seconds: 30
      include-user-id-claim: true
      access-token-expiration: 900000
      refresh-token-expiration: 604800000
      rsa:
        public-key-pem: ""
        private-key-pem: ""
        key-id: "auth-key-1"
```

### Controllers

```yaml
ricardo:
  auth:
    controllers:
      auth:
        enabled: true
      user:
        enabled: true
```

### Cookies

```yaml
ricardo:
  auth:
    cookies:
      access:
        secure: true
        http-only: true
        same-site: Strict      # Strict | Lax | None
        path: "/"
        domain: ""             # Leave empty for host-only cookies (safest)
      refresh:
        secure: true
        http-only: true
        same-site: Strict
        path: "/api/auth"      # Covers both /api/auth/refresh and /api/auth/logout
        domain: ""
```

### CORS

```yaml
ricardo:
  auth:
    cors:
      allowed-origins:
        - "https://app.example.com"
      allowed-methods:
        - "GET"
        - "POST"
        - "PUT"
        - "DELETE"
        - "OPTIONS"
      allowed-headers:
        - "Content-Type"
        - "X-XSRF-TOKEN"
      allow-credentials: true
      allow-unsafe-wildcard-credentials: false  # Wildcard + credentials fails fast unless true
      max-age: 3600
```

### Security Headers

```yaml
ricardo:
  auth:
    security-headers:
      csp:
        enabled: true
        policy: "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
      hsts:
        enabled: true
        max-age-seconds: 31536000
        include-sub-domains: true
        preload: true
      corp:
        enabled: true
        policy: SAME_ORIGIN                  # SAME_ORIGIN | SAME_SITE | CROSS_ORIGIN
      fetch-metadata-enabled: true           # Blocks cross-site non-navigation subresource requests (403)
```

> **Cross-site SPA consumers**: When your frontend is hosted on a different site (not same-origin / same-site) with explicit `ricardo.auth.cors.allowed-origins`, set `ricardo.auth.security-headers.fetch-metadata-enabled=false` and `ricardo.auth.security-headers.corp.policy=CROSS_ORIGIN` because `FetchMetadataFilter` refuses `Sec-Fetch-Site: cross-site` non-navigation requests with `403`.

### Password Policy

```yaml
ricardo:
  auth:
    password-policy:
      min-length: 10
      max-length: 72                         # BCrypt 72-byte UTF-8 safe cap
      bcrypt-strength: 10                    # Validated range: 4..31
      require-uppercase: true
      require-lowercase: true
      require-digits: true
      require-special-chars: true
      allowed-special-chars: "!@#$%^&*()_+-=[]{}|;:,.<>?"
      prevent-common-passwords: true
      common-passwords-file-path: "/commonpasswords.txt"
```

### Refresh Tokens

```yaml
ricardo:
  auth:
    refresh-tokens:
      enabled: true
      max-tokens-per-user: 5
      rotate-on-refresh: true
      auto-cleanup: true
      cleanup-interval: 3600000
```

### Rate Limiting, IP Resolution & Login Lockout

```yaml
ricardo:
  auth:
    rate-limiter:
      enabled: true
      type: MEMORY                           # MEMORY | REDIS
      max-requests: 150
      time-window-ms: 60000
      fail-closed: false                     # Set true to deny when Redis is unreachable
    ip-resolver:
      trusted-proxies: []                    # Empty = use request.getRemoteAddr() only
    login-lockout:
      enabled: true
      max-failed-attempts: 10
      attempt-window-ms: 900000
      lock-duration-ms: 900000
```

### Token Blocklist & Redis Cache

```yaml
ricardo:
  auth:
    token-blocklist:
      enabled: true
      type: MEMORY                           # MEMORY | REDIS
    cache:
      enabled: false                         # Opt-in Redis caching (default false)
      allowed-packages: []                   # Additional trusted packages for safe cache JSON
    redis:
      host: localhost
      port: 6379
      password: ""
      database: 0
```

### Repository, Password Reset, Email & Role Management

```yaml
ricardo:
  auth:
    repository:
      type: JPA                              # JPA | POSTGRESQL
      database:
        refresh-tokens-table: "refresh_tokens"
        password-reset-tokens-table: "password_reset_tokens"
        schema: "public"
    password-reset:
      enabled: true
      token-expiry-hours: 1                  # Validated range: 1..24
      token-length: 32                       # Validated minimum: 32
      max-attempts: 3
      time-window-ms: 3600000
      enable-cleanup: true
      cleanup-interval-hours: 24
      require-https: true
      base-url: "https://app.example.com"
    email:
      from-address: "noreply@example.com"
      from-name: "Auth Service"
      reset-subject: "Password Reset Request"
      reset-template: "default"
    role-management:
      enable-role-events: true
      allow-self-role-modification: false
```

## Related Documentation

- [Documentation Index](index.md)
- [Getting Started](getting-started.md)
- [Developer Bean Documentation](developer-bean-documentation.md)
- [Security Guide](security-guide.md)
- [Cookie Authentication Guide](cookie-authentication-guide.md)
- [API Reference](api-reference.md)
