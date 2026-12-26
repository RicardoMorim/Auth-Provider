---
Version: 5.x
---

# Documentation Index

Welcome to the Ricardo Auth Spring Boot Starter documentation.

## Breaking Highlights in v5.x

- **RS256 JWT Signing (`RsaKeyProvider`)**: Asymmetric RSA signing with JWKS (`GET /api/auth/.well-known/jwks.json`), native PEM configuration (`ricardo.auth.jwt.rsa.*`), and public-key-only verifier mode. `ricardo.auth.jwt.secret` is legacy and ignored at runtime.
- **Java 21 & Spring Boot 3.5+**: Targets Java 21 with Spring Boot 3.5.x auto-configuration.
- **Hardened Defaults**: Cookie-only authentication (`access_token` path `/`, `refresh_token` path `/api/auth`), CSRF protection, login lockout (`LoginLockoutService`), opt-in Redis caching (`ricardo.auth.cache.enabled=false`), and gated OpenAPI public access (`ricardo.auth.openapi.public-access=false`).

## Documentation Map

| Guide | What You'll Learn |
|-------|-------------------|
| **[Getting Started](getting-started.md)** | 5-minute setup with Java 21, RS256 keys, and first API calls |
| **[Properties Quick Reference](properties-quick-reference.md)** | Full `ricardo.auth.*` reference (dev, prod, test, and verifier-only profiles) |
| **[API Reference](api-reference.md)** | All authentication, password reset, user, and role endpoints |
| **[Security Guide](security-guide.md)** | Production security: RS256 key management, cookies, CSRF, CORS, headers, rate limiting, and lockout |
| **[Cookie Authentication Guide](cookie-authentication-guide.md)** | Frontend integration (Fetch, Axios, React) with HttpOnly cookies and CSRF |
| **[Developer Bean Documentation](developer-bean-documentation.md)** | Auto-configured beans, conditional wiring, and `@ConditionalOnMissingBean` overrides |
| **[Swagger / OpenAPI Documentation](swagger-api-documentation.md)** | Enabling and using interactive OpenAPI 3 documentation |

## Recommended Reading by Role

- **Application Developers**: [Getting Started](getting-started.md) → [API Reference](api-reference.md) → [Cookie Authentication Guide](cookie-authentication-guide.md) → [Developer Bean Documentation](developer-bean-documentation.md)
- **DevOps / Security Engineers**: [Security Guide](security-guide.md) → [Properties Quick Reference](properties-quick-reference.md)
- **QA Engineers**: [API Reference](api-reference.md) → [Swagger / OpenAPI Documentation](swagger-api-documentation.md)

## Project Files

- [README](../README.md)
- [Changelog](../CHANGELOG.md)
- [Contributing Guide](../CONTRIBUTING.md)
- [MIT License](../LICENSE)
