package com.ricardo.auth.security;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.config.SecurityConfig;
import com.ricardo.auth.core.JwtService;
import com.ricardo.auth.core.ParsedJwt;
import com.ricardo.auth.core.TokenBlocklist;
import com.ricardo.auth.helper.LogSanitizer;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * Servlet filter authenticating requests via the {@code access_token} HTTP-only cookie.
 * <p>
 * Performs single-pass JWT verification via {@link JwtService#parseAndValidate(String)} and delegates
 * unauthenticated requests to the Spring Security filter chain rather than short-circuiting with 401,
 * allowing consumer {@code permitAll()} routes and {@link org.springframework.security.web.AuthenticationEntryPoint}
 * to function consistently.
 * Bean creation is handled in {@link com.ricardo.auth.autoconfig.AuthAutoConfiguration}.
 */
public class JwtAuthFilter extends OncePerRequestFilter {

    private static final Logger logger = LoggerFactory.getLogger(JwtAuthFilter.class);
    private static final String ACCESS_TOKEN_COOKIE_NAME = "access_token";

    private final JwtService jwtService;
    private final TokenBlocklist tokenBlocklist;
    private final AuthProperties authProperties;

    /**
     * Instantiates a new Jwt auth filter.
     *
     * @param jwtService     the jwt service
     * @param tokenBlocklist the token blocklist
     * @param authProperties the auth properties for cookie validation
     */
    public JwtAuthFilter(JwtService jwtService, TokenBlocklist tokenBlocklist, AuthProperties authProperties) {
        this.jwtService = jwtService;
        this.tokenBlocklist = tokenBlocklist;
        this.authProperties = authProperties;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {

        // Skip JWT parsing for configured public endpoints
        if (SecurityConfig.isPublicEndpoint(request.getRequestURI(), authProperties)) {
            filterChain.doFilter(request, response);
            return;
        }

        // Preserve any authentication already established earlier in the chain
        if (SecurityContextHolder.getContext().getAuthentication() != null) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = extractTokenFromCookie(request);
        if (token == null) {
            // Delegate to Spring Security AuthorizationFilter / AuthenticationEntryPoint
            filterChain.doFilter(request, response);
            return;
        }

        if (!validateCookieSecurity(request)) {
            logger.warn("Access token cookie security validation failed for request: {}",
                    LogSanitizer.sanitize(request.getRequestURI()));
            filterChain.doFilter(request, response);
            return;
        }

        if (!isValidTokenFormat(token)) {
            logger.debug("Invalid JWT format for request: {}", LogSanitizer.sanitize(request.getRequestURI()));
            filterChain.doFilter(request, response);
            return;
        }

        if (tokenBlocklist.isRevoked(token)) {
            logger.debug("Blocked revoked token for request: {}", LogSanitizer.sanitize(request.getRequestURI()));
            filterChain.doFilter(request, response);
            return;
        }

        try {
            Optional<ParsedJwt> parsedOpt = jwtService.parseAndValidate(token);
            if (parsedOpt.isEmpty()) {
                logger.debug("Invalid or expired JWT token for request: {}",
                        LogSanitizer.sanitize(request.getRequestURI()));
                filterChain.doFilter(request, response);
                return;
            }

            ParsedJwt parsed = parsedOpt.get();
            if (parsed.subject() == null || parsed.subject().trim().isEmpty()) {
                logger.debug("JWT token missing subject for request: {}",
                        LogSanitizer.sanitize(request.getRequestURI()));
                filterChain.doFilter(request, response);
                return;
            }

            setAuthentication(request, parsed.subject(), parsed.roles());
        } catch (Exception e) {
            logger.debug("JWT validation error for request: {}",
                    LogSanitizer.sanitize(request.getRequestURI()), e);
        }

        filterChain.doFilter(request, response);
    }

    /**
     * Extract JWT token from HTTP-only cookie.
     */
    private String extractTokenFromCookie(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return null;
        }

        for (Cookie cookie : cookies) {
            if (ACCESS_TOKEN_COOKIE_NAME.equals(cookie.getName())) {
                return cookie.getValue();
            }
        }
        return null;
    }

    /**
     * Validates transport security and path scope for the access token cookie.
     * Relies on {@link HttpServletRequest#isSecure()} (which should be populated via Spring's
     * {@code server.forward-headers-strategy} for trusted reverse proxies) rather than trusting
     * raw client-spoofable {@code X-Forwarded-Proto} headers.
     */
    private boolean validateCookieSecurity(HttpServletRequest request) {
        AuthProperties.Cookies.AccessCookie cookieConfig = authProperties.getCookies().getAccess();

        if (cookieConfig.isSecure() && !request.isSecure()) {
            logger.warn("Secure cookie expected but request is not HTTPS. Request: {}",
                    LogSanitizer.sanitize(request.getRequestURI()));
            return false;
        }

        String expectedPath = cookieConfig.getPath();
        if (expectedPath != null && !expectedPath.isBlank() && !"/".equals(expectedPath)) {
            String normalizedExpected = expectedPath.endsWith("/")
                    ? expectedPath.substring(0, expectedPath.length() - 1)
                    : expectedPath;
            String requestPath = request.getRequestURI();
            if (requestPath == null
                    || (!requestPath.equals(normalizedExpected)
                    && !requestPath.startsWith(normalizedExpected + "/"))) {
                logger.warn("Cookie path mismatch. Expected: {}, Request path: {}",
                        LogSanitizer.sanitize(normalizedExpected),
                        LogSanitizer.sanitize(requestPath));
                return false;
            }
        }

        return true;
    }

    /**
     * Validate basic JWT compact serialization format (header.payload.signature).
     */
    private boolean isValidTokenFormat(String token) {
        if (token == null || token.trim().isEmpty()) {
            return false;
        }

        String[] parts = token.split("\\.", -1);
        return parts.length == 3
                && !parts[0].isEmpty()
                && !parts[1].isEmpty()
                && !parts[2].isEmpty();
    }

    /**
     * Set Spring Security authentication context.
     */
    private void setAuthentication(HttpServletRequest request, String subject, List<String> roles) {
        List<SimpleGrantedAuthority> authorities = roles == null
                ? List.of()
                : roles.stream()
                .filter(role -> role != null && !role.isBlank())
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toList());

        UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                subject,
                null,
                authorities
        );

        authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
        SecurityContextHolder.getContext().setAuthentication(authToken);
    }
}
