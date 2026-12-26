package com.ricardo.auth.autoconfig;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.security.web.header.writers.CrossOriginResourcePolicyHeaderWriter;
import org.springframework.validation.annotation.Validated;

import java.util.List;

/**
 * Configuration properties for Ricardo Auth Starter.
 * This class enables IDE auto-completion on the application.properties file and allows users to configure some
 * settings without needing to write code.
 * Also enables users to create their own custom configuration class that extends this one, allowing them to
 * override the default values.
 */
@Getter
@Setter
@Validated
@ConfigurationProperties(prefix = "ricardo.auth")
public class AuthProperties {

    /**
     * Whether auth is enabled
     */
    private boolean enabled = true;

    /**
     * Whether to redirect HTTP to HTTPS
     */
    private boolean redirectHttps = true;

    private String baseUrl = "http://localhost:8080";

    /**
     * JWT configuration
     */
    @Valid
    private Jwt jwt = new Jwt();

    /**
     * Controller configuration
     */
    @Valid
    private Controllers controllers = new Controllers();

    /**
     * Security filter chain & endpoint exposure configuration
     */
    @Valid
    private Security security = new Security();

    /**
     * Password policy configuration
     */
    @Valid
    private PasswordPolicy passwordPolicy = new PasswordPolicy();

    /**
     * Refresh token configuration
     */
    @Valid
    private RefreshTokens refreshTokens = new RefreshTokens();

    /**
     * Rate limiter configuration
     */
    @Valid
    private RateLimiter rateLimiter = new RateLimiter();

    /**
     * Login lockout configuration
     */
    @Valid
    private LoginLockout loginLockout = new LoginLockout();

    /**
     * Token blocklist configuration
     */
    @Valid
    private TokenBlocklist tokenBlocklist = new TokenBlocklist();

    /**
     * Redis configuration
     */
    @Valid
    private Redis redis = new Redis();

    /**
     * Redis caching configuration (opt-in)
     */
    @Valid
    private Cache cache = new Cache();

    /**
     * Cookie configuration
     */
    @Valid
    private Cookies cookies = new Cookies();

    @Valid
    private Repository repository = new Repository();

    /**
     * Password reset configuration
     */
    @Valid
    private PasswordReset passwordReset = new PasswordReset();

    /**
     * Email configuration
     */
    @Valid
    private Email email = new Email();

    /**
     * Role management configuration
     */
    @Valid
    private RoleManagement roleManagement = new RoleManagement();

    /**
     * CORS configuration
     */
    @Valid
    private Cors cors = new Cors();

    /**
     * Security headers configuration
     */
    @Valid
    private SecurityHeaders securityHeaders = new SecurityHeaders();

    /**
     * OpenAPI / Swagger configuration
     */
    @Valid
    private OpenApi openapi = new OpenApi();

    /**
     * Client IP resolution configuration
     */
    @Valid
    private IpResolver ipResolver = new IpResolver();

    /**
     * Repository types for refresh tokens
     */
    public enum RepositoryType {
        /**
         * Jpa repository type.
         */
        JPA("jpa"),
        /**
         * Postgresql repository type.
         */
        POSTGRESQL("postgresql");

        @Getter
        private final String value;

        RepositoryType(String value) {
            this.value = value;
        }

        @Override
        public String toString() {
            return value;
        }
    }

    /**
     * Storage types for rate limiter and token blocklist
     */
    public enum StorageType {
        /**
         * Memory storage type.
         */
        MEMORY("memory"),
        /**
         * Redis storage type.
         */
        REDIS("redis");

        @Getter
        private final String value;

        StorageType(String value) {
            this.value = value;
        }

        @Override
        public String toString() {
            return value;
        }
    }

    /**
     * Cookie SameSite attribute values
     */
    public enum SameSitePolicy {
        /**
         * Strict same site policy.
         */
        STRICT("Strict"),
        /**
         * Lax same site policy.
         */
        LAX("Lax"),
        /**
         * None same site policy.
         */
        NONE("None");

        @Getter
        private final String value;

        SameSitePolicy(String value) {
            this.value = value;
        }

        @Override
        public String toString() {
            return value;
        }
    }

    /**
     * JWT configuration properties
     */
    @Getter
    @Setter
    public static class Jwt {
        /**
         * Deprecated legacy JWT secret key. RS256 with {@code RsaKeyProvider} is used for signing.
         * This value is ignored by default runtime wiring.
         */
        private String secret;

        /**
         * JWT access token expiration time in milliseconds (default: 15 minutes)
         */
        @Min(1000)
        private long accessTokenExpiration = 900000L;

        /**
         * JWT refresh token expiration time in milliseconds (default: 7 days)
         */
        @Min(1000)
        private long refreshTokenExpiration = 604800000L;

        /**
         * Key ID (kid) for JWT header and JWKS endpoint. If not set, a hash of the public key will be used.
         */
        private String kid;

        /**
         * Expected and emitted JWT issuer ({@code iss}) claim.
         */
        private String issuer = "ricardo-auth";

        /**
         * Expected and emitted JWT audience ({@code aud}) claim.
         */
        private String audience = "ricardo-auth-client";

        /**
         * Allowed clock skew in seconds when verifying JWT timestamps ({@code exp}, {@code nbf}).
         */
        @Min(0)
        private long clockSkewSeconds = 0L;

        /**
         * Whether to include the {@code uid} claim when a user ID is supplied to token generation.
         */
        private boolean includeUserIdClaim = true;

        /**
         * Built-in PEM RSA key configuration. When {@code publicKeyPem} is set (with optional
         * {@code privateKeyPem}), {@link com.ricardo.auth.service.PemRsaKeyProvider} is auto-configured.
         */
        @Valid
        private Rsa rsa = new Rsa();

        @Getter
        @Setter
        public static class Rsa {
            /**
             * X.509 PEM-encoded RSA public key (raw PEM text or {@code file:/path/to/public.pem}).
             */
            private String publicKeyPem;

            /**
             * Optional PKCS#8 PEM-encoded RSA private key (raw PEM text or {@code file:/path/to/private.pem}).
             * Omit for public-key-only verifier mode.
             */
            private String privateKeyPem;

            /**
             * Optional explicit key ID ({@code kid}) for the PEM key pair.
             */
            private String keyId;
        }
    }

    /**
     * Controller configuration properties
     */
    @Getter
    @Setter
    public static class Controllers {
        @Valid
        private Controller auth = new Controller();
        @Valid
        private Controller user = new Controller();

        /**
         * The type Controller.
         */
        @Getter
        @Setter
        public static class Controller {
            private boolean enabled = true;
        }
    }

    /**
     * Security filter chain & endpoint configuration properties
     */
    @Getter
    @Setter
    public static class Security {
        /**
         * When {@code false}, disables starter HTTP auth controllers and default {@code SecurityFilterChain}
         * so downstream resource servers can run in verifier-only mode.
         */
        private boolean endpointsEnabled = true;

        /**
         * Additional Ant-style URL patterns to treat as public (permitted without JWT authentication).
         */
        private List<String> additionalPublicEndpoints = List.of();

        /**
         * Additional Ant-style URL patterns to exclude from CSRF protection.
         */
        private List<String> additionalCsrfIgnoredEndpoints = List.of();
    }

    /**
     * Password policy configuration properties
     */
    @Getter
    @Setter
    public static class PasswordPolicy {
        /**
         * Minimum password length
         */
        @Min(1)
        private int minLength = 8;

        /**
         * Maximum password length
         */
        @Min(1)
        private int maxLength = 128;

        /**
         * Require at least one uppercase letter
         */
        private boolean requireUppercase = true;

        /**
         * Require at least one lowercase letter
         */
        private boolean requireLowercase = true;

        /**
         * Require at least one digit
         */
        private boolean requireDigits = true;

        /**
         * Require at least one special character
         */
        private boolean requireSpecialChars = false;

        /**
         * Allowed special characters
         */
        private String allowedSpecialChars = "!@#$%^&*()_+-=[]{}|;:,.<>?";

        /**
         * Prevent common passwords (basic check)
         */
        private boolean preventCommonPasswords = true;

        /**
         * Path to file containing common passwords (one per line)
         * Required when preventCommonPasswords is true
         */
        private String commonPasswordsFilePath = "/commonpasswords.txt";

        /**
         * BCrypt encoder strength (4 to 31). Default is 10.
         */
        @Min(4)
        @Max(31)
        private int bcryptStrength = 10;
    }

    /**
     * Refresh token configuration properties
     */
    @Getter
    @Setter
    public static class RefreshTokens {
        private boolean enabled = true;

        /**
         * Maximum number of refresh tokens per user (0 = unlimited)
         */
        @Min(0)
        private int maxTokensPerUser = 5;

        private boolean rotateOnRefresh = true;

        @Min(60000) // 1 minute
        private long cleanupInterval = 3600000L; // default 1 hour

        private boolean autoCleanup = true;
    }

    /**
     * Refresh token repository configuration properties
     */
    @Getter
    @Setter
    public static class Repository {
        /**
         * Repository type for refresh tokens
         */
        private RepositoryType type = RepositoryType.JPA;

        /**
         * Database-specific settings for refresh tokens
         */
        @Valid
        private Database database = new Database();
    }

    /**
     * Database configuration properties
     */
    @Getter
    @Setter
    public static class Database {
        private String refreshTokensTable = "refresh_tokens";
        private String passwordResetTokensTable = "password_reset_tokens";
        private String schema;
        private String url;
        private String driverClassName;
        private String username;
        private String password;
    }

    /**
     * Rate limiter configuration properties
     */
    @Getter
    @Setter
    public static class RateLimiter {
        private boolean enabled = true;
        private StorageType type = StorageType.MEMORY;
        @Min(1)
        private int maxRequests = 150;
        @Min(1)
        private long timeWindowMs = 60000L;
        /**
         * When {@code true}, denies requests if the backing rate-limit store (e.g., Redis) fails.
         * Defaults to {@code false} (fail-open) for backward compatibility.
         */
        private boolean failClosed = false;
        /**
         * Maximum tracked keys in memory for {@link com.ricardo.auth.ratelimiter.InMemoryRateLimiter}.
         */
        @Min(100)
        private int maxEntries = 100_000;
    }

    /**
     * Login lockout configuration properties
     */
    @Getter
    @Setter
    public static class LoginLockout {
        private boolean enabled = true;
        @Min(1)
        private int maxFailedAttempts = 10;
        @Min(1000)
        private long attemptWindowMs = 900000L;
        @Min(1000)
        private long lockDurationMs = 900000L;
        /**
         * Maximum tracked keys in memory for {@link com.ricardo.auth.service.InMemoryLoginLockoutService}.
         */
        @Min(100)
        private int maxEntries = 100_000;
    }

    /**
     * Token blocklist configuration properties
     */
    @Getter
    @Setter
    public static class TokenBlocklist {
        private boolean enabled = true;
        private StorageType type = StorageType.MEMORY;
        /**
         * Maximum tracked revoked tokens in memory for {@link com.ricardo.auth.blocklist.InMemoryTokenBlocklist}.
         */
        @Min(100)
        private int maxEntries = 100_000;
    }

    /**
     * Redis configuration properties
     */
    @Getter
    @Setter
    public static class Redis {
        private String host = "localhost";
        @Min(1)
        @Max(65535)
        private int port = 6379;
        private String password;
        @Min(0)
        private int database = 0;
        /**
         * Enable TLS/SSL for Lettuce Redis connections.
         */
        private boolean ssl = false;
    }

    /**
     * Opt-in Redis cache configuration properties
     */
    @Getter
    @Setter
    public static class Cache {
        /**
         * Whether to enable Redis-backed Spring CacheManager auto-configuration.
         * Defaults to {@code false} (opt-in) so consumers without Redis are unaffected.
         */
        private boolean enabled = false;

        /**
         * Optional consumer packages allowed for typed cache serialization extensions.
         */
        private List<String> allowedPackages = List.of();
    }

    /**
     * Cookie configuration properties
     */
    @Getter
    @Setter
    public static class Cookies {
        @Valid
        private AccessCookie access = new AccessCookie();
        @Valid
        private RefreshCookie refresh = new RefreshCookie();

        /**
         * Access token cookie configuration
         */
        @Getter
        @Setter
        public static class AccessCookie {
            private boolean secure = true;
            private boolean httpOnly = true;
            private SameSitePolicy sameSite = SameSitePolicy.STRICT;
            private String path = "/";
            /**
             * Optional cookie domain.
             * When unset, the cookie is host-only.
             */
            private String domain;
        }

        /**
         * Refresh token cookie configuration
         */
        @Getter
        @Setter
        public static class RefreshCookie {
            private boolean secure = true;
            private boolean httpOnly = true;
            private SameSitePolicy sameSite = SameSitePolicy.STRICT;
            private String path = "/api/auth";
            /**
             * Optional cookie domain.
             * When unset, the cookie is host-only.
             */
            private String domain;
        }
    }

    /**
     * Security headers configuration properties.
     */
    @Getter
    @Setter
    public static class SecurityHeaders {
        @Valid
        private Csp csp = new Csp();
        @Valid
        private Hsts hsts = new Hsts();
        @Valid
        private Corp corp = new Corp();
        /**
         * Enables Fetch Metadata resource isolation ({@link com.ricardo.auth.security.FetchMetadataFilter})
         * to block cross-site subresource requests while permitting same-origin/same-site and top-level GET navigations.
         */
        private boolean fetchMetadataEnabled = true;

        /**
         * Content Security Policy configuration.
         */
        @Getter
        @Setter
        public static class Csp {
            private boolean enabled = true;
            private String policy = "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'";
        }

        /**
         * HTTP Strict Transport Security configuration.
         */
        @Getter
        @Setter
        public static class Hsts {
            private boolean enabled = true;
            @Min(0)
            private long maxAgeSeconds = 31536000L;
            private boolean includeSubDomains = true;
            private boolean preload = true;
        }

        /**
         * Cross-Origin-Resource-Policy (CORP) header configuration.
         */
        @Getter
        @Setter
        public static class Corp {
            private boolean enabled = true;
            private CrossOriginResourcePolicyHeaderWriter.CrossOriginResourcePolicy policy =
                    CrossOriginResourcePolicyHeaderWriter.CrossOriginResourcePolicy.SAME_ORIGIN;
        }
    }

    /**
     * Password reset configuration properties
     */
    @Getter
    @Setter
    public static class PasswordReset {
        private boolean enabled = true;
        @Min(1)
        @Max(24)
        private int tokenExpiryHours = 1;
        @Min(1)
        private int maxAttempts = 3;
        @Min(1000)
        private int timeWindowMs = 3600000;
        private boolean enableCleanup = true;
        @Min(1)
        private int cleanupIntervalHours = 24;
        @Min(32)
        private int tokenLength = 32;
        private boolean requireHttps = true;
    }

    /**
     * Email configuration properties
     */
    @Getter
    @Setter
    public static class Email {
        private String fromAddress = "noreply@example.com";
        private String password;
        private String host = "smtp.gmail.com";
        @Min(1)
        @Max(65535)
        private int port = 587;
        private String fromName = "Auth Service";
        private String resetSubject = "Password Reset Request";
        private String resetTemplate = "default";
    }

    /**
     * Role management configuration properties
     */
    @Getter
    @Setter
    public static class RoleManagement {
        private boolean enableRoleEvents = true;
        private boolean requireAdminForRoleChanges = true;
        private boolean allowSelfRoleModification = false;
    }

    /**
     * CORS configuration properties
     */
    @Getter
    @Setter
    public static class Cors {
        /**
         * Allowed origin patterns for CORS requests.
         * Defaults to empty list (no cross-origin allowed).
         * Use specific origins like "https://example.com" instead of "*" for security.
         */
        private List<String> allowedOrigins = List.of();

        /**
         * Allowed HTTP methods for CORS requests.
         */
        private List<String> allowedMethods = List.of(
                "GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"
        );

        /**
         * Allowed headers for CORS requests.
         */
        private List<String> allowedHeaders = List.of(
                "Content-Type", "X-Requested-With", "Authorization",
                "X-XSRF-TOKEN", "Cache-Control", "Accept"
        );

        /**
         * Whether credentials (cookies) are allowed in CORS requests.
         */
        private boolean allowCredentials = true;

        /**
         * Explicit opt-in to allow insecure wildcard origin patterns ({@code *}, {@code https://*})
         * when {@code allowCredentials=true}. Defaults to {@code false} (fail fast).
         */
        private boolean allowUnsafeWildcardCredentials = false;

        /**
         * Max age (in seconds) for CORS preflight cache.
         */
        @Min(0)
        private long maxAge = 3600L;
    }

    /**
     * OpenAPI / Swagger exposure properties
     */
    @Getter
    @Setter
    public static class OpenApi {
        /**
         * Whether {@code /swagger-ui/**} and {@code /v3/api-docs/**} are permitted without authentication.
         * Defaults to {@code false} (secure by default).
         */
        private boolean publicAccess = false;
    }

    /**
     * Client IP resolver configuration properties
     */
    @Getter
    @Setter
    public static class IpResolver {
        /**
         * Trusted reverse proxy IPs or CIDR blocks (e.g., {@code 10.0.0.0/8}, {@code 127.0.0.1}).
         * When empty, {@code X-Forwarded-For} is never trusted and {@code request.getRemoteAddr()} is returned.
         */
        private List<String> trustedProxies = List.of();
    }
}
