package com.ricardo.auth.ratelimiter;

import com.ricardo.auth.core.IpResolver;
import com.ricardo.auth.core.RateLimiter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Servlet filter enforcing request rate limits keyed by authenticated principal ({@code user:<name>})
 * or resolved client IP ({@code ip:<addr>}) to avoid key namespace collisions.
 */
public class RateLimiterFilter extends OncePerRequestFilter {
    private static final String USER_KEY_PREFIX = "user:";
    private static final String IP_KEY_PREFIX = "ip:";

    private final RateLimiter rateLimiter;
    private final IpResolver ipResolver;

    /**
     * Instantiates a new Rate limiter filter.
     *
     * @param rateLimiter the rate limiter
     * @param ipResolver  the ip resolver
     */
    public RateLimiterFilter(RateLimiter rateLimiter, IpResolver ipResolver) {
        this.rateLimiter = rateLimiter;
        this.ipResolver = ipResolver;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        if (!rateLimiter.isEnabled()) {
            filterChain.doFilter(request, response);
            return;
        }

        String key = getClientIdentifier(request);

        if (!rateLimiter.allowRequest(key)) {
            response.sendError(HttpStatus.TOO_MANY_REQUESTS.value(), "Rate limit exceeded");
            return;
        }

        filterChain.doFilter(request, response);
    }

    private String getClientIdentifier(HttpServletRequest request) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null
                && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken)
                && authentication.getName() != null
                && !authentication.getName().isBlank()) {
            return USER_KEY_PREFIX + authentication.getName();
        }
        String ip = ipResolver.resolveIp(request);
        return IP_KEY_PREFIX + (ip != null && !ip.isBlank() ? ip : "unknown");
    }
}
