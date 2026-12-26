package com.ricardo.auth.service;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.repository.PasswordResetToken.PasswordResetTokenRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

/**
 * Scheduled cleanup service for expired and used password reset tokens.
 */
@Service
@ConditionalOnProperty(prefix = "ricardo.auth.password-reset", name = "enabled", havingValue = "true", matchIfMissing = true)
public class PasswordResetCleanupService {

    private static final Logger logger = LoggerFactory.getLogger(PasswordResetCleanupService.class);

    private final PasswordResetTokenRepository tokenRepository;
    private final AuthProperties authProperties;

    public PasswordResetCleanupService(PasswordResetTokenRepository tokenRepository,
                                       AuthProperties authProperties) {
        this.tokenRepository = tokenRepository;
        this.authProperties = authProperties;
    }

    /**
     * Scheduled cleanup of expired or already-used password reset tokens.
     */
    @Scheduled(fixedRateString = "#{${ricardo.auth.password-reset.cleanup-interval-hours:24} * 3600000}")
    @Transactional
    public void cleanupExpiredTokens() {
        if (!authProperties.getPasswordReset().isEnableCleanup()) {
            return;
        }
        logger.debug("Starting scheduled cleanup of expired password reset tokens");
        try {
            tokenRepository.deleteExpiredTokens(Instant.now());
            logger.debug("Completed scheduled cleanup of expired password reset tokens");
        } catch (Exception e) {
            logger.error("Error during password reset token cleanup", e);
        }
    }
}
