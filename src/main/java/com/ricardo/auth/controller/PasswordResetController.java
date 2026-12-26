package com.ricardo.auth.controller;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.IpResolver;
import com.ricardo.auth.core.PasswordResetService;
import com.ricardo.auth.core.RateLimiter;
import com.ricardo.auth.domain.domainevents.TooManyAuthRequestsEvent;
import com.ricardo.auth.dto.PasswordResetBodyCompleteRequest;
import com.ricardo.auth.dto.PasswordResetCompleteRequest;
import com.ricardo.auth.dto.PasswordResetRequest;
import com.ricardo.auth.dto.PasswordResetTokenValidateRequest;
import com.ricardo.auth.helper.LogSanitizer;
import com.ricardo.auth.service.EventPublisher;
import com.ricardo.auth.service.PasswordResetServiceImpl;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Password reset controller with rate limiting and security measures.
 */
@RestController
@RequestMapping("/api/auth")
@Validated
@Slf4j
@Tag(name = "Password Reset", description = "Secure password reset endpoints")
public class PasswordResetController {

    private static final String TOKEN_PATTERN = "^[a-zA-Z0-9\\-_]+$";

    private final PasswordResetService passwordResetService;
    private final RateLimiter rateLimiter;
    private final EventPublisher eventPublisher;
    private final IpResolver ipResolver;

    /**
     * Instantiates a new Password reset controller.
     *
     * @param passwordResetService the password reset service
     * @param rateLimiter          the rate limiter
     * @param eventPublisher       the event publisher
     * @param authProperties       the auth properties
     * @param ipResolver           the ip resolver
     */
    public PasswordResetController(PasswordResetService passwordResetService, @Qualifier("passwordResetRateLimiter") RateLimiter rateLimiter, EventPublisher eventPublisher, AuthProperties authProperties, IpResolver ipResolver) {
        this.passwordResetService = passwordResetService;
        this.rateLimiter = rateLimiter;
        this.eventPublisher = eventPublisher;
        this.ipResolver = ipResolver;
    }

    /**
     * Request a password reset for the given email address.
     * Implements rate limiting and timing attack prevention.
     *
     * @param request     the request
     * @param httpRequest the http request
     * @return the response entity
     */
    @Operation(
            summary = "Request password reset",
            description = "Request a password reset email. Always returns success to prevent user enumeration."
    )
    @ApiResponses(value = {
            @ApiResponse(
                    responseCode = "200",
                    description = "Request processed (always returns success)",
                    content = @Content(mediaType = "application/json")
            ),
            @ApiResponse(
                    responseCode = "429",
                    description = "Too many requests - rate limit exceeded",
                    content = @Content(mediaType = "application/json")
            ),
            @ApiResponse(
                    responseCode = "400",
                    description = "Invalid request format",
                    content = @Content(mediaType = "application/json")
            )
    })
    @PostMapping("/reset-request")
    public ResponseEntity<Map<String, String>> requestPasswordReset(
            @Parameter(description = "Password reset request with email", required = true)
            @Valid @RequestBody PasswordResetRequest request,
            @Parameter(hidden = true) HttpServletRequest httpRequest) {

        String clientIp = getClientIp(httpRequest);
        final String rateLimitKeyPrefix = PasswordResetServiceImpl.PASSWORD_RESET_KEY_PREFIX;

        if (rateLimiter.isEnabled() && !rateLimiter.allowRequest(rateLimitKeyPrefix + clientIp)) {
            log.warn("Rate limit exceeded for password reset request from IP: {}", LogSanitizer.sanitize(clientIp));

            eventPublisher.publishEvent(new TooManyAuthRequestsEvent(LogSanitizer.sanitize(request.getEmail())));

            return ResponseEntity.status(429)
                    .body(Map.of("message", "Too many requests. Please try again later."));
        }

        try {
            passwordResetService.requestPasswordReset(request.getEmail());

            return ResponseEntity.ok(Map.of(
                    "message", "If an account with that email exists, you will receive password reset instructions."
            ));

        } catch (Exception e) {
            log.error("Error processing password reset request", e);

            return ResponseEntity.ok(Map.of(
                    "message", "If an account with that email exists, you will receive password reset instructions."
            ));
        }
    }

    /**
     * Complete password reset with token in request body (preferred over URL path token).
     *
     * @param request     the body request containing token and new password
     * @param httpRequest the http request
     * @return the response entity
     */
    @Operation(
            summary = "Complete password reset (body token)",
            description = "Complete password reset using token and new password supplied in the request body"
    )
    @PostMapping("/reset/complete")
    public ResponseEntity<Map<String, String>> completePasswordResetByBody(
            @Parameter(description = "Password reset token, new password, and confirmation", required = true)
            @Valid @RequestBody PasswordResetBodyCompleteRequest request,
            @Parameter(hidden = true) HttpServletRequest httpRequest) {
        return handlePasswordResetCompletion(
                request.getToken(),
                request.getPassword(),
                request.isPasswordConfirmed(),
                httpRequest
        );
    }

    /**
     * Complete password reset using a valid token in URL path (retained for backward compatibility).
     *
     * @param token       the token
     * @param request     the request
     * @param httpRequest the http request
     * @return the response entity
     */
    @Operation(
            summary = "Complete password reset",
            description = "Complete password reset using a valid token and new password"
    )
    @ApiResponses(value = {
            @ApiResponse(
                    responseCode = "200",
                    description = "Password reset completed successfully",
                    content = @Content(mediaType = "application/json")
            ),
            @ApiResponse(
                    responseCode = "400",
                    description = "Invalid token, password, or request format",
                    content = @Content(mediaType = "application/json")
            ),
            @ApiResponse(
                    responseCode = "429",
                    description = "Too many requests - rate limit exceeded",
                    content = @Content(mediaType = "application/json")
            ),
            @ApiResponse(
                    responseCode = "500",
                    description = "Internal server error",
                    content = @Content(mediaType = "application/json")
            )
    })
    @PostMapping("/reset/{token}")
    public ResponseEntity<Map<String, String>> completePasswordReset(
            @Parameter(description = "Password reset token", required = true)
            @PathVariable String token,
            @Parameter(description = "New password and confirmation", required = true)
            @Valid @RequestBody PasswordResetCompleteRequest request,
            @Parameter(hidden = true) HttpServletRequest httpRequest) {
        return handlePasswordResetCompletion(
                token,
                request.getPassword(),
                request.isPasswordConfirmed(),
                httpRequest
        );
    }

    /**
     * Validate password reset token supplied in request body (preferred over URL path token).
     *
     * @param request     the token validation request
     * @param httpRequest the http request
     * @return the response entity
     */
    @Operation(
            summary = "Validate password reset token (body token)",
            description = "Check if a password reset token supplied in the request body is valid and not expired"
    )
    @PostMapping("/reset/validate")
    public ResponseEntity<Map<String, Object>> validateTokenByBody(
            @Parameter(description = "Password reset token to validate", required = true)
            @Valid @RequestBody PasswordResetTokenValidateRequest request,
            @Parameter(hidden = true) HttpServletRequest httpRequest) {
        return handleTokenValidation(request.getToken(), httpRequest);
    }

    /**
     * Validate a password reset token (optional endpoint for UI validation; retained for backward compatibility).
     *
     * @param token       the token
     * @param httpRequest the http request
     * @return the response entity
     */
    @Operation(
            summary = "Validate password reset token",
            description = "Check if a password reset token is valid and not expired"
    )
    @ApiResponses(value = {
            @ApiResponse(
                    responseCode = "200",
                    description = "Token validation result",
                    content = @Content(mediaType = "application/json")
            )
    })
    @GetMapping("/reset/{token}/validate")
    public ResponseEntity<Map<String, Object>> validateToken(
            @Parameter(description = "Password reset token to validate", required = true)
            @PathVariable String token,
            @Parameter(hidden = true) HttpServletRequest httpRequest) {
        return handleTokenValidation(token, httpRequest);
    }

    private ResponseEntity<Map<String, String>> handlePasswordResetCompletion(
            String token,
            String password,
            boolean passwordConfirmed,
            HttpServletRequest httpRequest) {

        String clientIp = getClientIp(httpRequest);
        String rateLimitKey = PasswordResetServiceImpl.PASSWORD_RESET_COMPLETE_KEY_PREFIX + clientIp;

        if (rateLimiter.isEnabled() && !rateLimiter.allowRequest(rateLimitKey)) {
            log.warn("Rate limit exceeded for password reset completion from IP: {}", LogSanitizer.sanitize(clientIp));
            return ResponseEntity.status(429)
                    .body(Map.of("error", "Too many requests. Please try again later."));
        }

        if (!isValidTokenFormat(token)) {
            return ResponseEntity.status(400)
                    .body(Map.of("error", "Invalid token format."));
        }

        if (!passwordConfirmed) {
            return ResponseEntity.status(400)
                    .body(Map.of("error", "Password confirmation does not match."));
        }

        try {
            passwordResetService.completePasswordReset(token, password);

            log.info("Password reset completed successfully");

            return ResponseEntity.ok(Map.of(
                    "message", "Password has been reset successfully."
            ));

        } catch (SecurityException e) {
            log.warn("Security error during password reset: {}", LogSanitizer.sanitize(e.getMessage()));
            return ResponseEntity.status(400)
                    .body(Map.of("error", "Invalid or expired token."));

        } catch (IllegalArgumentException e) {
            log.warn("Validation error during password reset: {}", LogSanitizer.sanitize(e.getMessage()));
            return ResponseEntity.status(400)
                    .body(Map.of("error", LogSanitizer.sanitize(e.getMessage())));

        } catch (Exception e) {
            log.error("Unexpected error during password reset", e);
            return ResponseEntity.status(500)
                    .body(Map.of("error", "An error occurred while resetting password."));
        }
    }

    private ResponseEntity<Map<String, Object>> handleTokenValidation(String token, HttpServletRequest httpRequest) {
        String clientIp = getClientIp(httpRequest);
        String rateLimitKey = PasswordResetServiceImpl.PASSWORD_RESET_VALIDATE_KEY_PREFIX + clientIp;

        if (rateLimiter.isEnabled() && !rateLimiter.allowRequest(rateLimitKey)) {
            log.warn("Rate limit exceeded for password reset token validation from IP: {}", LogSanitizer.sanitize(clientIp));
            return ResponseEntity.status(429).body(Map.of(
                    "valid", false,
                    "message", "Too many requests. Please try again later."
            ));
        }

        if (!isValidTokenFormat(token)) {
            return ResponseEntity.badRequest().body(Map.of(
                    "valid", false,
                    "message", "Token is invalid or expired."
            ));
        }

        try {
            boolean isValid = passwordResetService.validatePasswordResetToken(token);
            if (!isValid) {
                return ResponseEntity.badRequest().body(Map.of(
                        "valid", false,
                        "message", "Token is invalid or expired."
                ));
            }

            return ResponseEntity.ok(Map.of(
                    "valid", true,
                    "message", "Token is valid."
            ));

        } catch (SecurityException | IllegalArgumentException e) {
            log.warn("Invalid password reset token validation attempt: {}", LogSanitizer.sanitize(e.getMessage()));
            return ResponseEntity.badRequest().body(Map.of(
                    "valid", false,
                    "message", "Token is invalid or expired."
            ));
        } catch (Exception e) {
            log.error("Unexpected error during password reset token validation", e);
            return ResponseEntity.badRequest().body(Map.of(
                    "valid", false,
                    "message", "Token is invalid or expired."
            ));
        }
    }

    private static boolean isValidTokenFormat(String token) {
        return token != null
                && !token.trim().isEmpty()
                && token.length() <= 255
                && token.matches(TOKEN_PATTERN);
    }

    /**
     * Extract client IP address.
     * Delegate to IpResolver, to allow for bean customization (e.g. behind proxies).
     */
    private String getClientIp(HttpServletRequest request) {
        return ipResolver.resolveIp(request);
    }
}
