package com.ricardo.auth.security;

import java.util.Set;

/**
 * Reviewed public endpoint inventory for agentic-assurance {@link AccessControlTest}.
 * <p>
 * Intentionally does NOT declare a {@code SecurityFilterChain} bean so Auth-Provider's pluggable
 * {@link com.ricardo.auth.config.SecurityConfig} ({@code @ConditionalOnMissingBean}) remains the
 * single configurable filter chain for consumers.
 */
public final class SecurityConfig {

    private SecurityConfig() {
    }

    /** Reviewed public endpoints as "METHOD /path". Everything else requires an authenticated caller. */
    public static final Set<String> PUBLIC_ENDPOINTS = Set.of(
            "GET /api/csrf-token",
            "GET /api/auth/.well-known/jwks.json",
            "POST /api/auth/login",
            "POST /api/auth/logout",
            "POST /api/auth/refresh",
            "POST /api/auth/reset-request",
            "POST /api/auth/reset/{token}",
            "GET /api/auth/reset/{token}/validate",
            "POST /api/auth/reset/complete",
            "POST /api/auth/reset/validate",
            "POST /api/users/create"
    );
}
