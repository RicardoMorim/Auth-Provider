# Ricardo Auth Spring Boot Starter

[![Maven Central](https://img.shields.io/maven-central/v/io.github.ricardomorim/auth-spring-boot-starter?color=blue&label=Maven%20Central)](https://central.sonatype.com/artifact/io.github.ricardomorim/auth-spring-boot-starter)
[![GitHub release](https://img.shields.io/github/release/RicardoMorim/Auth-Provider.svg)](https://github.com/RicardoMorim/Auth-Provider/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=RicardoMorim_Auth-Provider&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=RicardoMorim_Auth-Provider)
[![Vulnerabilities](https://sonarcloud.io/api/project_badges/measure?project=RicardoMorim_Auth-Provider&metric=vulnerabilities)](https://sonarcloud.io/summary/new_code?id=RicardoMorim_Auth-Provider)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=RicardoMorim_Auth-Provider&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=RicardoMorim_Auth-Provider)

A **plug-and-play, extensible** Spring Boot starter that adds RS256 JWT cookie authentication, refresh-token rotation, password reset, rate limiting, and user/role management to your application while preserving full bean-level customizability (`@ConditionalOnMissingBean`, pluggable interfaces, and `AuthProperties`).

> **Prerequisites:** Java 21+, Spring Boot 3.5+, and Maven or Gradle.  
> **Benchmarks:** Stress-tested with 100k users — see [benchmark_results/Conclusions.md](./benchmark_results/Conclusions.md).

## What You Get

- **RS256 JWT & JWKS**: Asymmetric RSA JWT signing/verification via `RsaKeyProvider` (including PEM key configuration, public-key-only verifier mode, and `GET /api/auth/.well-known/jwks.json`).
- **Secure Cookie Authentication**: HttpOnly, Secure, SameSite cookies (`access_token`, `refresh_token`) with built-in CSRF protection (`XSRF-TOKEN` / `X-XSRF-TOKEN`).
- **Refresh Token Rotation & Reuse Detection**: SHA-256 hashed refresh tokens with atomic single-use rotation, reuse detection, and automatic cleanup.
- **Account & Brute-Force Protection**: Configurable password policies (including common-password checks and BCrypt), login lockout (`LoginLockoutService`), rate limiting (`memory` or `redis`), and SHA-256 hashed token blocklists (`memory` or `redis`).
- **Password Reset**: Time-limited, single-use hashed reset tokens with email delivery and HTTPS enforcement.
- **Role-Based Access Control (RBAC)**: Extensible `Role` / `AuthUser<ID, R>` generics, method security, and admin role-management endpoints.
- **Pluggable Storage & Opt-In Caching**: JPA or direct PostgreSQL repositories, plus opt-in Redis caching (`ricardo.auth.cache.enabled=true`).
- **Domain Events & OpenAPI**: Audit events for auth/user/role/reset lifecycle and optional SpringDoc OpenAPI integration.

## Ready-to-Use API Endpoints

| Area | Endpoints |
|------|-----------|
| **Auth** | `POST /api/auth/login`, `POST /api/auth/refresh`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/revoke` (ADMIN), `GET /api/auth/.well-known/jwks.json`, `GET /api/csrf-token` |
| **Password Reset** | `POST /api/auth/reset-request`, `POST /api/auth/reset/{token}`, `GET /api/auth/reset/{token}/validate` |
| **Users** | `POST /api/users/create` (public), `GET /api/users` (ADMIN), `GET /api/users/search` (ADMIN), `GET /api/users/{username}`, `GET /api/users/email/{email}`, `GET /api/users/exists/{email}`, `PUT /api/users/update/{username}`, `DELETE /api/users/delete/{username}` |
| **Roles (ADMIN)** | `GET /api/users/{username}/roles`, `POST /api/users/{username}/roles`, `DELETE /api/users/{username}/roles`, `PUT /api/users/{username}/roles/bulk` |

## Quick Setup

### 1. Add Dependency

```xml
<dependency>
    <groupId>io.github.ricardomorim</groupId>
    <artifactId>auth-spring-boot-starter</artifactId>
    <version>5.1.0</version>
</dependency>

<!-- Required: database support (JPA or PostgreSQL JDBC) -->
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-data-jpa</artifactId>
</dependency>
```

### 2. Generate RSA Key Pair (RS256)

Starting in v5.0.0, JWTs are signed exclusively with **RS256** via `RsaKeyProvider` (`ricardo.auth.jwt.secret` is legacy and ignored at runtime).

```bash
# Generate a 2048-bit RSA private key (PKCS#8) and extract its public key
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out private.pem
openssl rsa -pubout -in private.pem -out public.pem
```

Supply the PEM keys via environment variables (or provide your own `@Bean RsaKeyProvider` implementation). Downstream verifier/resource services only need `public-key-pem` (public-key-only verifier mode).

### 3. Configure `application.yml`

```yaml
ricardo:
  auth:
    jwt:
      kid: "auth-key-1"
      issuer: "https://auth.example.com"
      audience: "my-app"
      access-token-expiration: 900000      # 15 minutes
      refresh-token-expiration: 604800000  # 7 days
      rsa:
        private-key-pem: ${AUTH_JWT_PRIVATE_PEM:}
        public-key-pem: ${AUTH_JWT_PUBLIC_PEM:}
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
    email:
      from-address: "noreply@example.com"
      from-name: "Your App"

spring:
  datasource:
    url: jdbc:postgresql://localhost:5432/yourdb
    username: ${DB_USERNAME}
    password: ${DB_PASSWORD}
  mail:
    host: smtp.example.com
    port: 587
    username: ${MAIL_USERNAME:}
    password: ${MAIL_PASSWORD:}
    properties:
      mail:
        smtp:
          auth: true
          starttls:
            enable: true
```

### 4. Verifier-Only / Resource-Server Mode (Microservices)

Downstream services that only verify JWTs issued by your auth service can configure only the public key and disable auth controllers/endpoints:

```yaml
ricardo:
  auth:
    jwt:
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

### 5. Quick API Smoke Test

```bash
# 1. Create a user
curl -X POST http://localhost:8080/api/users/create \
  -H "Content-Type: application/json" \
  -d '{"username":"johndoe","email":"john@example.com","password":"SecurePass@123!"}'

# 2. Login (stores access_token & refresh_token cookies in cookies.txt)
curl -c cookies.txt -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"john@example.com","password":"SecurePass@123!"}'

# 3. Call authenticated endpoint
curl -b cookies.txt http://localhost:8080/api/auth/me

# 4. Fetch CSRF token for state-changing requests
CSRF_TOKEN=$(curl -b cookies.txt -c cookies.txt -s http://localhost:8080/api/csrf-token | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')

# 5. Refresh access token
curl -b cookies.txt -c cookies.txt -X POST http://localhost:8080/api/auth/refresh \
  -H "X-XSRF-TOKEN: ${CSRF_TOKEN}"
```

## Documentation

| Guide | Purpose |
|-------|---------|
| **[Documentation Index](docs/index.md)** | Full documentation map |
| **[Getting Started](docs/getting-started.md)** | 5-minute setup guide |
| **[Properties Quick Reference](docs/properties-quick-reference.md)** | Complete `ricardo.auth.*` configuration reference |
| **[API Reference](docs/api-reference.md)** | All REST endpoints, payloads, CSRF & status codes |
| **[Security Guide](docs/security-guide.md)** | Production hardening: RS256, cookies, CSRF, CORS, headers, rate limiting |
| **[Cookie Authentication Guide](docs/cookie-authentication-guide.md)** | Browser & SPA cookie integration |
| **[Developer Bean Documentation](docs/developer-bean-documentation.md)** | Auto-configured beans and `@ConditionalOnMissingBean` overrides |
| **[Swagger / OpenAPI Guide](docs/swagger-api-documentation.md)** | Interactive API documentation configuration |

## Local Development Services

A local development `compose.yaml` (pinned `postgres:17-alpine` + `redis:7-alpine`, loopback-only ports) is included:

```bash
docker compose up -d
./mvnw test
```

## Customization & Extensibility

Every major component is registered behind an interface with `@ConditionalOnMissingBean`:

- `RsaKeyProvider` — supply keys from KMS, Vault, JKS, or PEM.
- `JwtService`, `RefreshTokenService`, `TokenBlocklist`, `RateLimiter`, `LoginLockoutService`, `IpResolver` — swap implementations without forking.
- `UserService<U, R, ID>`, `RoleService<U, R, ID>`, `UserRepository<U, R, ID>`, `AuthUserFactory<U, R, ID>` — extend with custom user entities, roles, and ID types.
- `SecurityFilterChain`, `CsrfTokenRepository`, `CorsConfigurationSource` — customize security rules or add `ricardo.auth.security.additional-public-endpoints` / `additional-csrf-ignored-endpoints`.

## Changelog, Contributing & License

- See [CHANGELOG.md](CHANGELOG.md) for v5.1.0 features, v5.0.0 breaking changes, and release history.
- See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines and security reporting.
- Licensed under the [MIT License](LICENSE).
