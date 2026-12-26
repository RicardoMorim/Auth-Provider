# Getting Started with Ricardo Auth

Get up and running with Ricardo Auth Spring Boot Starter (`5.x`, Java 21+, Spring Boot 3.5+) in 5 minutes.

## Step 1: Add Dependencies

Add to your `pom.xml`:

```xml
<dependency>
    <groupId>io.github.ricardomorim</groupId>
    <artifactId>auth-spring-boot-starter</artifactId>
    <version>5.1.0</version>
</dependency>

<!-- Required: database support -->
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-data-jpa</artifactId>
</dependency>
<dependency>
    <groupId>com.h2database</groupId>
    <artifactId>h2</artifactId>
    <scope>runtime</scope>
</dependency>
```

## Step 2: Configure RSA Keys & `application.yml`

Generate a development RSA key pair (in production, inject PEMs from your secret manager or register a custom `RsaKeyProvider` bean):

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out private.pem
openssl rsa -pubout -in private.pem -out public.pem
```

> If no `RsaKeyProvider` bean or PEM properties are configured, the starter falls back to an ephemeral `InMemoryRsaKeyProvider` (suitable for local testing only; emits a startup warning).

Add to `application.yml`:

```yaml
spring:
  datasource:
    url: jdbc:h2:mem:testdb
    driver-class-name: org.h2.Driver
    username: sa
    password: ""
  jpa:
    hibernate:
      ddl-auto: create-drop
  mail:
    host: "smtp.example.com"
    port: 587
    username: ${MAIL_USERNAME:}
    password: ${MAIL_PASSWORD:}
    properties:
      mail:
        smtp:
          auth: true
          starttls:
            enable: true

ricardo:
  auth:
    jwt:
      kid: "auth-key-1"
      access-token-expiration: 900000      # 15 minutes
      refresh-token-expiration: 604800000  # 7 days
      rsa:
        private-key-pem: ${AUTH_JWT_PRIVATE_PEM:}
        public-key-pem: ${AUTH_JWT_PUBLIC_PEM:}
        key-id: "auth-key-1"
    refresh-tokens:
      enabled: true
      max-tokens-per-user: 5
      rotate-on-refresh: true
      auto-cleanup: true
    token-blocklist:
      enabled: true
      type: MEMORY  # or REDIS
    rate-limiter:
      enabled: true
      type: MEMORY  # or REDIS
      max-requests: 150
      time-window-ms: 60000
    cookies:
      access:
        secure: false        # Set true in production (HTTPS)
        http-only: true
        same-site: Strict
        path: "/"
      refresh:
        secure: false        # Set true in production (HTTPS)
        http-only: true
        same-site: Strict
        path: "/api/auth"
    redirect-https: false    # Set true in production
    cors:
      allowed-origins:
        - "http://localhost:3000"
      allow-credentials: true
    email:
      from-address: "noreply@example.com"
      from-name: "Your App Name"
    password-reset:
      enabled: true
      token-expiry-hours: 1
      max-attempts: 3
      require-https: false   # Set true in production
```

## Step 3: Start Your Application

```java
@SpringBootApplication
public class MyApplication {
    public static void main(String[] args) {
        SpringApplication.run(MyApplication.class, args);
    }
}
```

Run `./mvnw spring-boot:run`.

## Step 4: Test the API

**Create a user:**

```bash
curl -X POST http://localhost:8080/api/users/create \
  -H "Content-Type: application/json" \
  -d '{
    "username": "john",
    "email": "john@example.com",
    "password": "SecurePass@123!"
  }'
```

**Login (sets `access_token` and `refresh_token` cookies):**

```bash
curl -c cookies.txt -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "john@example.com",
    "password": "SecurePass@123!"
  }'
```

**Access protected endpoint:**

```bash
curl -b cookies.txt http://localhost:8080/api/auth/me
```

**Fetch CSRF token and refresh access token:**

```bash
CSRF_TOKEN=$(curl -b cookies.txt -c cookies.txt -s http://localhost:8080/api/csrf-token | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')

curl -b cookies.txt -c cookies.txt -X POST http://localhost:8080/api/auth/refresh \
  -H "X-XSRF-TOKEN: ${CSRF_TOKEN}"
```

**Request & complete password reset:**

```bash
# Request password reset
curl -X POST http://localhost:8080/api/auth/reset-request \
  -H "Content-Type: application/json" \
  -d '{"email": "john@example.com"}'

# Validate reset token
curl http://localhost:8080/api/auth/reset/RESET_TOKEN/validate

# Complete password reset
curl -X POST http://localhost:8080/api/auth/reset/RESET_TOKEN \
  -H "Content-Type: application/json" \
  -d '{
    "password": "NewSecurePass@456!",
    "confirmPassword": "NewSecurePass@456!"
  }'
```

**Inspect public JWKS:**

```bash
curl http://localhost:8080/api/auth/.well-known/jwks.json
```

## Common Issues

- **Ephemeral RSA key warning on startup** → Configure `ricardo.auth.jwt.rsa.{private-key-pem,public-key-pem}` or provide a persistent `RsaKeyProvider` bean.
- **CORS startup error with `*` and `allow-credentials: true`** → Configure explicit allowed origins in `ricardo.auth.cors.allowed-origins`.
- **403 Forbidden on POST/PUT/DELETE** → Fetch a CSRF token from `GET /api/csrf-token` and send it in the `X-XSRF-TOKEN` header.
- **401 Unauthorized on HTTP in local dev** → Set `ricardo.auth.cookies.access.secure=false`, `ricardo.auth.cookies.refresh.secure=false`, and `ricardo.auth.redirect-https=false` in your local `dev` profile only.
- **429 Too Many Requests** → Rate limiting or login lockout (`ricardo.auth.login-lockout.*`) was triggered.

## Next Steps

- [Properties Quick Reference](properties-quick-reference.md)
- [API Reference](api-reference.md)
- [Security Guide](security-guide.md)
- [Cookie Authentication Guide](cookie-authentication-guide.md)
- [Developer Bean Documentation](developer-bean-documentation.md)
- [Swagger / OpenAPI Documentation](swagger-api-documentation.md)
