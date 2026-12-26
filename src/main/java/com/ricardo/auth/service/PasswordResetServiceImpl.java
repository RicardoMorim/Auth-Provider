package com.ricardo.auth.service;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.*;
import com.ricardo.auth.domain.domainevents.PasswordResetCompletedEvent;
import com.ricardo.auth.domain.domainevents.PasswordResetRequestedEvent;
import com.ricardo.auth.domain.exceptions.ResourceNotFoundException;
import com.ricardo.auth.domain.passwordresettoken.PasswordResetToken;
import com.ricardo.auth.domain.user.AuthUser;
import com.ricardo.auth.helper.IdConverter;
import com.ricardo.auth.helper.LogSanitizer;
import com.ricardo.auth.repository.PasswordResetToken.PasswordResetTokenRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import java.util.Optional;


/**
 * The type Password reset service.
 *
 * @param <U>  the type parameter
 * @param <R>  the type parameter
 * @param <ID> the type parameter
 */
@Slf4j
public class PasswordResetServiceImpl<U extends AuthUser<ID, R>, R extends Role, ID> implements PasswordResetService {

    /**
     * The constant PASSWORD_RESET_KEY_PREFIX.
     */
    public static final String PASSWORD_RESET_KEY_PREFIX = "password_reset:";
    /**
     * The constant PASSWORD_RESET_COMPLETE_KEY_PREFIX.
     */
    public static final String PASSWORD_RESET_COMPLETE_KEY_PREFIX = "password_reset_complete:";
    /**
     * The constant PASSWORD_RESET_VALIDATE_KEY_PREFIX.
     */
    public static final String PASSWORD_RESET_VALIDATE_KEY_PREFIX = "password_reset_validate:";
    private final EmailSenderService emailSenderService;
    private final UserService<U, R, ID> userService;
    private final PasswordResetTokenRepository tokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final PasswordPolicyService passwordPolicyService;
    private final AuthProperties authProperties;
    private final Publisher eventPublisher;
    private final SecureRandom secureRandom = new SecureRandom();
    private final IdConverter<ID> idConverter;
    private final CacheManager cacheManager;

    private ObjectProvider<RefreshTokenService<?, ?, ?>> refreshTokenServiceProvider;
    private RefreshTokenService<?, ?, ?> directRefreshTokenService;

    /**
     * Instantiates a new Password reset service.
     *
     * @param emailSenderService    the email sender service
     * @param userService           the user service
     * @param tokenRepository       the token repository
     * @param passwordEncoder       the password encoder
     * @param passwordPolicyService the password policy service
     * @param authProperties        the auth properties
     * @param eventPublisher        the event publisher
     * @param idConverter           the id converter
     * @param cacheManager          the cache manager
     */
    public PasswordResetServiceImpl(EmailSenderService emailSenderService,
                                    UserService<U, R, ID> userService,
                                    PasswordResetTokenRepository tokenRepository,
                                    PasswordEncoder passwordEncoder,
                                    PasswordPolicyService passwordPolicyService,
                                    AuthProperties authProperties,
                                    Publisher eventPublisher,
                                    IdConverter<ID> idConverter,
                                    CacheManager cacheManager) {
        this.emailSenderService = emailSenderService;
        this.userService = userService;
        this.tokenRepository = tokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.passwordPolicyService = passwordPolicyService;
        this.authProperties = authProperties;
        this.eventPublisher = eventPublisher;
        this.idConverter = idConverter;
        this.cacheManager = cacheManager;
    }

    @Autowired(required = false)
    public void setRefreshTokenServiceProvider(ObjectProvider<RefreshTokenService<?, ?, ?>> provider) {
        this.refreshTokenServiceProvider = provider;
    }

    public void setRefreshTokenService(RefreshTokenService<?, ?, ?> refreshTokenService) {
        this.directRefreshTokenService = refreshTokenService;
    }

    /**
     * Hash the raw reset token using SHA-256 and encode as Base64 URL-safe (no padding).
     * This ensures tokens are never stored in plaintext at rest.
     *
     * @param rawToken the raw token
     * @return the string
     */
    public static String hashToken(String rawToken) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
    }

    @Override
    @Transactional
    public void requestPasswordReset(String email) {
        if (email == null || email.isBlank()) {
            log.warn("Password reset requested with null or empty email");
            return;
        }
        long startTime = System.currentTimeMillis();
        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);

        try {
            if (!isValidEmail(normalizedEmail)) {
                log.warn("Invalid email format for password reset: {}", maskEmail(normalizedEmail));
                return;
            }

            // Per-email throttling to prevent distributed email bombing without revealing account existence
            int maxAttempts = authProperties.getPasswordReset().getMaxAttempts();
            long windowMs = authProperties.getPasswordReset().getTimeWindowMs();
            if (maxAttempts > 0 && windowMs > 0) {
                Instant since = Instant.now().minusMillis(windowMs);
                int recentAttempts = tokenRepository.countResetAttemptsForEmailSince(normalizedEmail, since);
                if (recentAttempts >= maxAttempts) {
                    log.warn("Per-email password reset throttle reached for {}", maskEmail(normalizedEmail));
                    return;
                }
            }

            U user = userService.getUserByEmail(normalizedEmail);

            if (user == null) {
                log.info("Password reset requested for non-existent email: {}", maskEmail(normalizedEmail));
                return;
            }

            processPasswordResetRequest(user);

            log.info("Password reset requested for email: {}", maskEmail(normalizedEmail));

        } catch (ResourceNotFoundException e) {
            log.info("Password reset requested for non-existent email: {}", maskEmail(normalizedEmail));
            return;
        } finally {
            ensureMinimumProcessingTime(startTime, 500);
        }
    }

    @Override
    @Transactional
    public void completePasswordReset(String token, String newPassword) {
        if (token == null || token.trim().isEmpty()) {
            throw new IllegalArgumentException("Token is required");
        }

        if (!passwordPolicyService.validatePassword(newPassword)) {
            throw new IllegalArgumentException("Password does not meet security requirements");
        }

        String hashedToken = hashToken(token);
        Instant now = Instant.now();
        long findTokenStartTime = System.currentTimeMillis();
        log.debug("Attempting to find password reset token");
        Optional<PasswordResetToken> tokenOpt = tokenRepository.findByTokenAndNotUsed(hashedToken);
        log.info("Password reset token lookup completed in {}ms", System.currentTimeMillis() - findTokenStartTime);

        if (tokenOpt.isEmpty()) {
            log.warn("Invalid or expired password reset token used");
            throw new SecurityException("Invalid or expired token");
        }

        PasswordResetToken resetToken = tokenOpt.get();

        if (resetToken.isExpired()) {
            log.warn("Expired password reset token used: {}", LogSanitizer.sanitizeId(resetToken.getId()));
            throw new SecurityException("Token has expired");
        }

        // Atomic single-use token consumption before modifying password to prevent TOCTOU replay
        int consumed = tokenRepository.consumeTokenIfValid(hashedToken, now);
        if (consumed != 1) {
            log.warn("Password reset token already consumed or expired during atomic check");
            throw new SecurityException("Invalid or expired token");
        }

        U user = userService.getUserByEmail(resetToken.getEmail());
        if (user == null) {
            log.warn("Password reset token used for non-existent user: {}", maskEmail(resetToken.getEmail()));
            throw new SecurityException("Invalid token");
        }

        String encodedPassword = passwordEncoder.encode(newPassword);
        user.setPassword(encodedPassword);
        userService.updatePassword(user.getId(), encodedPassword);

        long invalidateStartTime = System.currentTimeMillis();
        log.debug("Attempting to invalidate other password reset tokens for user: {}", maskEmail(user.getEmail()));
        tokenRepository.invalidateTokensForUser(user.getEmail(), now);
        log.info("Other password reset tokens invalidated in {}ms", System.currentTimeMillis() - invalidateStartTime);

        // Revoke all active refresh tokens so compromised sessions cannot persist after password reset
        revokeAllUserRefreshTokens(user.getEmail());

        log.info("Password reset completed for user: {}", maskEmail(user.getEmail()));

        eventPublisher.publishEvent(new PasswordResetCompletedEvent(
                LogSanitizer.sanitize(user.getUsername()),
                LogSanitizer.sanitize(user.getEmail())
        ));

        evictCache("userById", user.getId());
        evictCache("userByEmail", user.getEmail());
        evictCache("userByUsername", user.getUsername());
        evictCache("userExists", user.getEmail());
        clearCache("users");
        clearCache("allUsersList");
        clearCache("adminCount");
    }

    @Override
    public boolean validatePasswordResetToken(String token) {
        if (token == null || token.trim().isEmpty()) {
            return false;
        }

        String hashedToken = hashToken(token);
        long startTime = System.currentTimeMillis();
        log.debug("Attempting to validate password reset token");
        Optional<PasswordResetToken> tokenOpt = tokenRepository.findByTokenAndNotUsed(hashedToken);
        boolean isValid = tokenOpt.isPresent() && !tokenOpt.get().isExpired();
        log.info("Password reset token validation completed in {}ms. Is valid: {}", System.currentTimeMillis() - startTime, isValid);
        return isValid;
    }

    private void processPasswordResetRequest(U user) {
        long invalidateStartTime = System.currentTimeMillis();
        log.debug("Attempting to invalidate existing password reset tokens for user: {}", maskEmail(user.getEmail()));
        tokenRepository.invalidateTokensForUser(user.getEmail(), Instant.now());
        log.info("Existing password reset tokens invalidated in {}ms", System.currentTimeMillis() - invalidateStartTime);

        String token = generateSecureToken();
        String hashedToken = hashToken(token);

        PasswordResetToken resetToken = new PasswordResetToken(
                hashedToken,
                user.getEmail(),
                Instant.now().plusSeconds(authProperties.getPasswordReset().getTokenExpiryHours() * 3600L)
        );

        long saveTokenStartTime = System.currentTimeMillis();
        log.debug("Attempting to save new password reset token for user: {}", maskEmail(user.getEmail()));
        tokenRepository.saveToken(resetToken);
        log.info("New password reset token saved in {}ms", System.currentTimeMillis() - saveTokenStartTime);

        sendPasswordResetEmail(user, token);

        eventPublisher.publishEvent(new PasswordResetRequestedEvent(
                LogSanitizer.sanitize(user.getUsername()),
                LogSanitizer.sanitize(user.getEmail())
        ));
    }

    private String generateSecureToken() {
        int tokenLength = Math.max(authProperties.getPasswordReset().getTokenLength(), 32);
        byte[] tokenBytes = new byte[tokenLength];
        secureRandom.nextBytes(tokenBytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes);
    }

    private boolean isValidEmail(String email) {
        return email != null &&
                !email.trim().isEmpty() &&
                email.length() <= 254 &&
                email.matches("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\z");
    }

    private void sendPasswordResetEmail(U user, String token) {
        String resetUrl = buildResetUrl(token);
        String subject = authProperties.getEmail().getResetSubject();
        String body = buildEmailBody(user.getUsername(), resetUrl);

        boolean sent = emailSenderService.sendEmail(user.getEmail(), subject, body);

        if (!sent) {
            log.error("Failed to send password reset email to: {}", maskEmail(user.getEmail()));
            throw new RuntimeException("Failed to send password reset email");
        }
    }

    private String buildResetUrl(String token) {
        String baseUrl = authProperties.getBaseUrl();
        if (!StringUtils.hasText(baseUrl)) {
            throw new IllegalStateException("Password reset base URL is not configured");
        }

        String normalizedBaseUrl = baseUrl.trim();
        if (authProperties.getPasswordReset().isRequireHttps()) {
            if (normalizedBaseUrl.startsWith("http://")) {
                normalizedBaseUrl = "https://" + normalizedBaseUrl.substring("http://".length());
            } else if (!normalizedBaseUrl.startsWith("https://")) {
                throw new IllegalStateException("Password reset base URL must use HTTPS when requireHttps is enabled");
            }
        }

        URI uri;
        try {
            uri = URI.create(normalizedBaseUrl);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("Password reset base URL is malformed", e);
        }

        String scheme = uri.getScheme();
        if (scheme == null || (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme))) {
            throw new IllegalStateException("Password reset base URL must use http or https scheme");
        }
        if (authProperties.getPasswordReset().isRequireHttps() && !"https".equalsIgnoreCase(scheme)) {
            throw new IllegalStateException("Password reset base URL must use HTTPS when requireHttps is enabled");
        }
        if (!StringUtils.hasText(uri.getHost())) {
            throw new IllegalStateException("Password reset base URL must include a valid host");
        }
        if (uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalStateException("Password reset base URL must not contain userinfo, query, or fragment");
        }
        if ("localhost".equalsIgnoreCase(uri.getHost()) || "127.0.0.1".equals(uri.getHost())) {
            log.warn("Password reset base URL points to localhost ({}); ensure ricardo.auth.base-url is configured for production", uri.getHost());
        }

        return normalizedBaseUrl + (normalizedBaseUrl.endsWith("/") ? ("api/auth/reset/" + token) : ("/api/auth/reset/" + token));
    }

    private String buildEmailBody(String username, String resetUrl) {
        return String.format("""
                        Hello %s,
                        
                        We received a request to reset your password. If you made this request,
                        please click the link below to create a new password:
                        
                        %s
                        
                        This link will expire in %d hour(s). If you did not request a password reset,
                        please ignore this email and your password will remain unchanged.
                        
                        For security reasons, never share this link with anyone.
                        
                        Best regards,
                        %s
                        """,
                LogSanitizer.sanitize(username),
                LogSanitizer.sanitize(resetUrl),
                authProperties.getPasswordReset().getTokenExpiryHours(),
                LogSanitizer.sanitize(authProperties.getEmail().getFromName())
        );
    }

    private void revokeAllUserRefreshTokens(String email) {
        if (email == null || email.isBlank()) {
            return;
        }
        RefreshTokenService<?, ?, ?> service = directRefreshTokenService != null
                ? directRefreshTokenService
                : (refreshTokenServiceProvider != null ? refreshTokenServiceProvider.getIfAvailable() : null);
        if (service != null) {
            service.revokeAllTokensByEmail(email);
        }
    }

    private static String maskEmail(String email) {
        if (email == null) {
            return "null";
        }
        String sanitized = LogSanitizer.sanitize(email);
        int at = sanitized.indexOf('@');
        if (at <= 1) {
            return "***";
        }
        return sanitized.charAt(0) + "***" + sanitized.substring(at);
    }

    private void ensureMinimumProcessingTime(long startTime, long minimumMs) {
        long elapsed = System.currentTimeMillis() - startTime;
        if (elapsed < minimumMs) {
            try {
                Thread.sleep(minimumMs - elapsed);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void evictCache(String cacheName, Object key) {
        if (cacheManager == null || key == null) {
            return;
        }
        Cache cache = cacheManager.getCache(cacheName);
        if (cache != null) {
            cache.evict(key);
        }
    }

    private void clearCache(String cacheName) {
        if (cacheManager == null) {
            return;
        }
        Cache cache = cacheManager.getCache(cacheName);
        if (cache != null) {
            cache.clear();
        }
    }
}
