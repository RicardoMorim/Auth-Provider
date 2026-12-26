package com.ricardo.auth.config;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.IpResolver;
import com.ricardo.auth.core.RateLimiter;
import com.ricardo.auth.ratelimiter.RateLimiterFilter;
import com.ricardo.auth.security.FetchMetadataFilter;
import com.ricardo.auth.security.JwtAuthFilter;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.header.HeaderWriterFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.util.AntPathMatcher;
import org.springframework.util.StringUtils;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import static org.springframework.security.config.Customizer.withDefaults;

/**
 * Default Spring Security configuration for Auth-Provider.
 * All security beans use {@link ConditionalOnMissingBean} so consuming applications can override
 * any component without losing extensibility.
 */
@Configuration
@EnableMethodSecurity
public class SecurityConfig {
    // Public endpoints allowed through JwtAuthFilter (logout is permitted so expired access tokens can still revoke refresh tokens)
    private static final String[] JWT_PUBLIC_ENDPOINTS = {
            "/api/auth/refresh",
            "/api/auth/login",
            "/api/auth/logout",
            "/api/auth/reset-request",
            "/api/auth/reset/*/validate",
            "/api/auth/reset/**",
            "/api/users/create",
            "/api/csrf-token",
            "/api/auth/.well-known/jwks.json"
    };

    // Endpoints exempt from CSRF (Refresh and Logout REQUIRE CSRF protection)
    private static final String[] CSRF_PUBLIC_ENDPOINTS = {
            "/api/auth/login",
            "/api/users/create",
            "/api/auth/reset-request",
            "/api/auth/reset/**",
            "/api/csrf-token",
            "/api/auth/.well-known/jwks.json"
    };

    private static final String[] SWAGGER_ENDPOINTS = {
            "/swagger-ui/**",
            "/v3/api-docs/**"
    };

    private static final AntPathMatcher PATH_MATCHER = new AntPathMatcher();
    private static final Logger logger = LoggerFactory.getLogger(SecurityConfig.class);

    private final JwtAuthFilter jwtAuthFilter;
    private final AuthProperties authProperties;

    public SecurityConfig(JwtAuthFilter jwtAuthFilter, AuthProperties authProperties) {
        this.jwtAuthFilter = jwtAuthFilter;
        this.authProperties = authProperties;
    }

    /**
     * Checks whether the given URL matches the built-in public auth endpoints.
     *
     * @param url the request URI
     * @return {@code true} if the path matches a public endpoint
     */
    public static boolean isPublicEndpoint(String url) {
        return isPublicEndpoint(url, null);
    }

    /**
     * Checks whether the given URL matches built-in, optional OpenAPI, or consumer-configured public endpoints.
     *
     * @param url            the request URI
     * @param authProperties optional auth properties for dynamic public endpoints
     * @return {@code true} if the path matches a public endpoint
     */
    public static boolean isPublicEndpoint(String url, AuthProperties authProperties) {
        if (url == null) {
            return false;
        }
        String path = url.toLowerCase(Locale.ROOT);
        for (String endpoint : resolveJwtPublicEndpoints(authProperties)) {
            if (PATH_MATCHER.match(endpoint.toLowerCase(Locale.ROOT), path)) {
                return true;
            }
        }
        return false;
    }

    private static String[] resolveJwtPublicEndpoints(AuthProperties properties) {
        List<String> endpoints = new ArrayList<>(Arrays.asList(JWT_PUBLIC_ENDPOINTS));
        if (properties != null) {
            if (properties.getOpenapi() != null && properties.getOpenapi().isPublicAccess()) {
                endpoints.addAll(Arrays.asList(SWAGGER_ENDPOINTS));
            }
            if (properties.getSecurity() != null && properties.getSecurity().getAdditionalPublicEndpoints() != null) {
                for (String pattern : properties.getSecurity().getAdditionalPublicEndpoints()) {
                    if (StringUtils.hasText(pattern)) {
                        endpoints.add(pattern.trim());
                    }
                }
            }
        }
        return endpoints.toArray(new String[0]);
    }

    private static String[] resolveCsrfPublicEndpoints(AuthProperties properties) {
        List<String> endpoints = new ArrayList<>(Arrays.asList(CSRF_PUBLIC_ENDPOINTS));
        if (properties != null) {
            if (properties.getOpenapi() != null && properties.getOpenapi().isPublicAccess()) {
                endpoints.addAll(Arrays.asList(SWAGGER_ENDPOINTS));
            }
            if (properties.getSecurity() != null && properties.getSecurity().getAdditionalCsrfIgnoredEndpoints() != null) {
                for (String pattern : properties.getSecurity().getAdditionalCsrfIgnoredEndpoints()) {
                    if (StringUtils.hasText(pattern)) {
                        endpoints.add(pattern.trim());
                    }
                }
            }
        }
        return endpoints.toArray(new String[0]);
    }

    /**
     * Password encoder bean.
     *
     * @return the password encoder
     */
    @Bean
    @ConditionalOnMissingBean(PasswordEncoder.class)
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(authProperties.getPasswordPolicy().getBcryptStrength());
    }

    /**
     * Authentication manager bean.
     *
     * @param config the config
     * @return the authentication manager
     * @throws Exception the exception
     */
    @Bean
    @ConditionalOnMissingBean(AuthenticationManager.class)
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }

    /**
     * Custom authentication entry point that returns 401 without leaking internal details.
     *
     * @return the authentication entry point
     */
    @Bean
    @ConditionalOnMissingBean(AuthenticationEntryPoint.class)
    public AuthenticationEntryPoint authenticationEntryPoint() {
        return (request, response, authException) -> {
            logger.debug("Authentication failed: {}", authException.getMessage());
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setContentType("application/json");
            response.getWriter().write("{\"message\":\"Unauthorized\"}");
        };
    }

    /**
     * Shared CSRF token repository aligned with {@link AuthProperties.Cookies} security attributes.
     *
     * @return the csrf token repository
     */
    @Bean
    @ConditionalOnMissingBean(CsrfTokenRepository.class)
    public CsrfTokenRepository csrfTokenRepository() {
        CookieCsrfTokenRepository repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        AuthProperties.Cookies.AccessCookie accessCookie = authProperties.getCookies().getAccess();
        repository.setCookieCustomizer(builder -> {
            builder.secure(accessCookie.isSecure());
            if (accessCookie.getSameSite() != null) {
                builder.sameSite(accessCookie.getSameSite().getValue());
            }
            if (StringUtils.hasText(accessCookie.getDomain())) {
                builder.domain(accessCookie.getDomain().trim());
            }
        });
        return repository;
    }

    /**
     * CORS configuration source for cross-origin requests.
     * Fails fast when unsafe wildcard origin patterns are combined with {@code allowCredentials=true}.
     *
     * @return the cors configuration source
     */
    @Bean
    @ConditionalOnMissingBean(name = "corsConfigurationSource")
    public CorsConfigurationSource corsConfigurationSource() {
        AuthProperties.Cors corsConfig = authProperties.getCors();
        CorsConfiguration configuration = new CorsConfiguration();

        List<String> origins = corsConfig.getAllowedOrigins();
        if (origins == null || origins.isEmpty()) {
            logger.warn("No CORS allowed origins configured (ricardo.auth.cors.allowed-origins). " +
                    "Cross-origin requests will be rejected. Configure specific origins for your frontend.");
        } else {
            for (String origin : origins) {
                if (isUnsafeWildcardOrigin(origin)) {
                    if (corsConfig.isAllowCredentials() && !corsConfig.isAllowUnsafeWildcardCredentials()) {
                        throw new IllegalStateException(
                                "Insecure CORS configuration: wildcard origin pattern '" + origin +
                                "' cannot be used with allowCredentials=true. Configure explicit origins in " +
                                "ricardo.auth.cors.allowed-origins or explicitly set " +
                                "ricardo.auth.cors.allow-unsafe-wildcard-credentials=true for local development."
                        );
                    }
                    logger.warn("CORS is configured with wildcard origin pattern '{}'. " +
                            "This is insecure for cookie-based authentication.", origin);
                }
            }
        }

        configuration.setAllowedOriginPatterns(origins);
        configuration.setAllowedMethods(corsConfig.getAllowedMethods());
        configuration.setAllowedHeaders(corsConfig.getAllowedHeaders());
        configuration.setAllowCredentials(corsConfig.isAllowCredentials());
        configuration.setMaxAge(corsConfig.getMaxAge());

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }

    private static boolean isUnsafeWildcardOrigin(String origin) {
        if (!StringUtils.hasText(origin)) {
            return false;
        }
        String normalized = origin.trim().toLowerCase(Locale.ROOT);
        return "*".equals(normalized)
                || "http://*".equals(normalized)
                || "https://*".equals(normalized)
                || "*://*".equals(normalized)
                || normalized.endsWith("://*");
    }

    /**
     * Default HTTP security filter chain.
     * Disabled when {@code ricardo.auth.security.endpoints-enabled=false} (verifier-only mode)
     * or when the consuming application defines its own {@link SecurityFilterChain}.
     *
     * @param http                the http security builder
     * @param rateLimiter         the general rate limiter
     * @param ipResolver          the client IP resolver
     * @param csrfTokenRepository the CSRF token repository
     * @return the security filter chain
     * @throws Exception the exception
     */
    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    @ConditionalOnProperty(prefix = "ricardo.auth.security", name = "endpoints-enabled", havingValue = "true", matchIfMissing = true)
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    public SecurityFilterChain filterChain(
            HttpSecurity http,
            @Qualifier("generalRateLimiter") RateLimiter rateLimiter,
            IpResolver ipResolver,
            CsrfTokenRepository csrfTokenRepository,
            @Qualifier("corsConfigurationSource") CorsConfigurationSource corsConfigurationSource,
            AuthenticationEntryPoint authenticationEntryPoint
    ) throws Exception {
        if (authProperties.isRedirectHttps()) {
            http.redirectToHttps(withDefaults());
        }
        http
                .cors(cors -> cors.configurationSource(corsConfigurationSource))
                .csrf(csrf -> csrf
                        .csrfTokenRepository(csrfTokenRepository)
                        .ignoringRequestMatchers(resolveCsrfPublicEndpoints(authProperties))
                )
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(resolveJwtPublicEndpoints(authProperties)).permitAll()
                        .anyRequest().authenticated()
                )
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .headers(headers -> {
                    AuthProperties.SecurityHeaders securityHeaders = authProperties.getSecurityHeaders();

                    if (securityHeaders.getCsp().isEnabled()) {
                        headers.contentSecurityPolicy(csp -> csp.policyDirectives(securityHeaders.getCsp().getPolicy()));
                    }

                    headers.referrerPolicy(referrer -> referrer.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER));

                    if (securityHeaders.getCorp().isEnabled() && securityHeaders.getCorp().getPolicy() != null) {
                        headers.crossOriginResourcePolicy(corp -> corp.policy(securityHeaders.getCorp().getPolicy()));
                    }

                    if (securityHeaders.getHsts().isEnabled()) {
                        headers.httpStrictTransportSecurity(hsts -> hsts
                                .maxAgeInSeconds(securityHeaders.getHsts().getMaxAgeSeconds())
                                .includeSubDomains(securityHeaders.getHsts().isIncludeSubDomains())
                                .preload(securityHeaders.getHsts().isPreload())
                        );
                    } else {
                        headers.httpStrictTransportSecurity(hsts -> hsts.disable());
                    }
                })
                .exceptionHandling(ex -> ex.authenticationEntryPoint(authenticationEntryPoint));

        if (authProperties.getSecurityHeaders().isFetchMetadataEnabled()) {
            http.addFilterAfter(new FetchMetadataFilter(), HeaderWriterFilter.class);
        }

        return http
                // Rate limiting executes before CSRF and JWT cryptographic verification
                .addFilterBefore(new RateLimiterFilter(rateLimiter, ipResolver), CsrfFilter.class)
                .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class)
                .build();
    }
}
