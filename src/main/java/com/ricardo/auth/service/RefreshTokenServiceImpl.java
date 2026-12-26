package com.ricardo.auth.service;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.RefreshTokenService;
import com.ricardo.auth.core.Role;
import com.ricardo.auth.core.UserService;
import com.ricardo.auth.domain.exceptions.ResourceNotFoundException;
import com.ricardo.auth.domain.exceptions.TokenExpiredException;
import com.ricardo.auth.domain.refreshtoken.RefreshToken;
import com.ricardo.auth.domain.user.AuthUser;
import com.ricardo.auth.helper.LogSanitizer;
import com.ricardo.auth.repository.refreshToken.RefreshTokenRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import java.util.Optional;

/**
 * Implementation of RefreshTokenService for managing refresh tokens.
 * Bean Creation is handled in the {@link com.ricardo.auth.autoconfig.AuthAutoConfiguration}
 *
 * @param <U>  the AuthUser type parameter
 * @param <R>  the type parameter
 * @param <ID> the ID type parameter
 */
public class RefreshTokenServiceImpl<U extends AuthUser<ID, R>, R extends Role, ID>
        implements RefreshTokenService<U, R, ID> {

    private static final Logger log = LoggerFactory.getLogger(RefreshTokenServiceImpl.class);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private final RefreshTokenRepository refreshTokenRepository;
    private final UserService<U, R, ID> userService;
    private final AuthProperties authProperties;

    /**
     * Instantiates a new Refresh token service.
     *
     * @param refreshTokenRepository the refresh token repository
     * @param userService            the user service
     * @param authProperties         the auth properties
     */
    public RefreshTokenServiceImpl(RefreshTokenRepository refreshTokenRepository,
                                   UserService<U, R, ID> userService,
                                   AuthProperties authProperties) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.userService = userService;
        this.authProperties = authProperties;
    }

    @Override
    @Transactional
    public RefreshToken createRefreshToken(U user) {
        String rawToken = generateSecureToken();
        RefreshToken token = new RefreshToken(
                hashToken(rawToken),
                user.getEmail(),
                calculateExpiry()
        );
        token.setRawToken(rawToken);

        long startTime = System.currentTimeMillis();
        log.debug("Attempting to save refresh token");
        RefreshToken savedToken = refreshTokenRepository.saveToken(token);
        savedToken.setRawToken(rawToken);
        log.info("Refresh token saved successfully in {}ms", System.currentTimeMillis() - startTime);
        log.debug("Starting cleanup of oldest refresh tokens");
        startTime = System.currentTimeMillis();
        cleanupOldestTokensForUser(user.getEmail());
        log.debug("Cleanup of oldest refresh tokens completed in {}ms", System.currentTimeMillis() - startTime);
        return savedToken;
    }

    @Override
    @Transactional(noRollbackFor = SecurityException.class)
    public RefreshToken rotateRefreshToken(String rawRefreshToken) {
        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            throw new ResourceNotFoundException("Token not found");
        }

        String tokenHash = hashToken(rawRefreshToken);
        Instant now = Instant.now();

        Optional<RefreshToken> rawOpt = refreshTokenRepository.findByTokenRaw(tokenHash);
        if (rawOpt.isEmpty()) {
            throw new ResourceNotFoundException("Token not found");
        }

        RefreshToken existing = rawOpt.get();
        if (existing.isRevoked()) {
            // Replay/reuse of an already-revoked refresh token: revoke entire token family for this user
            log.warn("Refresh token reuse detected; revoking all refresh tokens for user");
            refreshTokenRepository.revokeAllUserTokens(existing.getUserEmail());
            throw new SecurityException("Refresh token reuse detected");
        }

        if (existing.getExpiryDate().isBefore(now)) {
            throw new TokenExpiredException("Refresh token has expired");
        }

        int updated = refreshTokenRepository.revokeTokenIfActive(tokenHash, now);
        if (updated != 1) {
            // Concurrent rotation race or already revoked between SELECT and UPDATE
            log.warn("Concurrent refresh token reuse detected; revoking all refresh tokens for user");
            refreshTokenRepository.revokeAllUserTokens(existing.getUserEmail());
            throw new SecurityException("Refresh token reuse detected");
        }

        U user = getUserFromRefreshToken(existing);
        if (!user.isEnabled() || !user.isAccountNonLocked()
                || !user.isAccountNonExpired() || !user.isCredentialsNonExpired()) {
            refreshTokenRepository.revokeAllUserTokens(existing.getUserEmail());
            throw new SecurityException("User account is not active");
        }

        return createRefreshToken(user);
    }

    @Override
    public U getUserFromRefreshToken(RefreshToken refreshToken) {
        String userEmail = refreshToken.getUserEmail();
        return userService.getUserByEmail(userEmail);
    }

    @Override
    public RefreshToken verifyExpiration(RefreshToken token) {
        if (token.getExpiryDate().isBefore(Instant.now())) {
            throw new TokenExpiredException("Refresh token has expired");
        }
        return token;
    }

    @Override
    @Transactional
    public void revokeToken(String tokenValue) {
        if (tokenValue == null || tokenValue.isBlank()) {
            throw new ResourceNotFoundException("Token not found");
        }
        String tokenHash = hashToken(tokenValue);
        long startTime = System.currentTimeMillis();
        log.debug("Attempting to revoke refresh token");
        int updated = refreshTokenRepository.revokeTokenIfActive(tokenHash, Instant.now());
        if (updated == 0) {
            RefreshToken token = findByToken(tokenValue);
            token.setRevoked(true);
            refreshTokenRepository.saveToken(token);
        }
        log.info("Refresh token revoked successfully in {}ms", System.currentTimeMillis() - startTime);
    }

    @Override
    @Transactional
    public void revokeAllUserTokens(U user) {
        if (user == null || user.getEmail() == null) {
            return;
        }
        revokeAllTokensByEmail(user.getEmail());
    }

    @Override
    @Transactional
    public void revokeAllTokensByEmail(String email) {
        if (email == null || email.isBlank()) {
            return;
        }
        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);
        long startTime = System.currentTimeMillis();
        log.debug("Attempting to revoke all refresh tokens for user");
        refreshTokenRepository.revokeAllUserTokens(normalizedEmail);
        log.info("All refresh tokens revoked successfully in {}ms", System.currentTimeMillis() - startTime);
    }

    @Override
    public RefreshToken findByToken(String tokenValue) {
        if (tokenValue == null || tokenValue.isBlank()) {
            throw new ResourceNotFoundException("Token not found");
        }

        String tokenHash = hashToken(tokenValue);
        long startTime = System.currentTimeMillis();
        log.debug("Attempting to find refresh token by value");
        try {
            RefreshToken token = refreshTokenRepository.findByToken(tokenHash)
                    .orElseThrow(() -> new ResourceNotFoundException("Token not found"));
            token.setRawToken(tokenValue);
            log.info("Refresh token found successfully in {}ms", System.currentTimeMillis() - startTime);
            return token;
        } catch (Exception e) {
            log.error("Failed to find refresh token after {}ms. Error: {}", System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    @Override
    @Transactional
    public void cleanupExpiredTokens() {
        Instant now = Instant.now();
        long startTime = System.currentTimeMillis();
        log.debug("Attempting to clean up expired refresh tokens");
        refreshTokenRepository.deleteExpiredTokens(now);
        log.info("Expired refresh tokens cleaned up successfully in {}ms", System.currentTimeMillis() - startTime);
    }

    /**
     * Generates a secure random token for use as a refresh token.
     *
     * @return a securely generated random token string
     */
    private String generateSecureToken() {
        byte[] bytes = new byte[64];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String hashToken(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashedBytes = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hashedBytes);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 algorithm is not available", exception);
        }
    }

    private Instant calculateExpiry() {
        return Instant.now().plusMillis(authProperties.getJwt().getRefreshTokenExpiration());
    }

    /**
     * Cleanup old tokens when user exceeds max token limit
     *
     * @param userEmail the user email
     */
    @Transactional
    public void cleanupOldestTokensForUser(String userEmail) {
        int maxTokens = authProperties.getRefreshTokens().getMaxTokensPerUser();

        if (maxTokens <= 0) {
            return; // No limit configured
        }

        try {
            long startTime = System.currentTimeMillis();
            log.debug("Starting cleanup of oldest tokens for user");
            int deletedCount = refreshTokenRepository.deleteOldestTokensForUser(userEmail, maxTokens);
            log.info("Cleanup of oldest tokens completed in {}ms", System.currentTimeMillis() - startTime);

            if (deletedCount > 0) {
                log.info("Cleaned up {} oldest tokens (limit: {})", deletedCount, maxTokens);
            }
        } catch (Exception e) {
            log.error("Error cleaning up oldest tokens", e);
        }
    }

    @Override
    @Transactional
    public void deleteAllTokens() {
        log.info("Deleting all refresh tokens");
        long startTime = System.currentTimeMillis();
        refreshTokenRepository.deleteAll();
        log.info("All refresh tokens deleted successfully in {}ms", System.currentTimeMillis() - startTime);
    }
}