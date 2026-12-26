package com.ricardo.auth.blocklist;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.TokenBlocklist;
import org.springframework.scheduling.annotation.Scheduled;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Base64;
import java.util.Comparator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Bounded, thread-safe in-memory {@link TokenBlocklist} implementation.
 * Stores SHA-256 hashes of revoked tokens with per-entry expiration and hard capacity bounds
 * to prevent heap exhaustion even when Spring scheduling is not enabled.
 */
public class InMemoryTokenBlocklist implements TokenBlocklist {
    private final Map<String, Long> revokedTokens = new ConcurrentHashMap<>();
    private final long defaultTtlMillis;
    private final int maxEntries;

    /**
     * Instantiates a new In memory token blocklist.
     *
     * @param authProperties the auth properties
     */
    public InMemoryTokenBlocklist(AuthProperties authProperties) {
        this.defaultTtlMillis = authProperties.getJwt().getAccessTokenExpiration();
        int configuredMax = authProperties.getTokenBlocklist() != null
                ? authProperties.getTokenBlocklist().getMaxEntries()
                : 100_000;
        this.maxEntries = Math.max(100, configuredMax);
    }

    @Override
    public void revoke(String token) {
        if (token == null || token.isEmpty()) {
            throw new IllegalArgumentException("Token cannot be null or empty");
        }
        revokeWithTtlMillis(token, defaultTtlMillis);
    }

    @Override
    public void revoke(String token, Duration ttl) {
        if (token == null || token.isEmpty()) {
            throw new IllegalArgumentException("Token cannot be null or empty");
        }
        long ttlMs = (ttl != null) ? ttl.toMillis() : defaultTtlMillis;
        if (ttlMs <= 0) {
            throw new IllegalArgumentException("TTL must be positive");
        }
        revokeWithTtlMillis(token, ttlMs);
    }

    private void revokeWithTtlMillis(String token, long ttlMs) {
        long now = System.currentTimeMillis();
        evictIfNeeded(now);
        revokedTokens.put(toBlocklistKey(token), now + ttlMs);
    }

    @Override
    public boolean isRevoked(String token) {
        if (token == null || token.isEmpty()) {
            throw new IllegalArgumentException("Token cannot be null or empty");
        }
        String tokenKey = toBlocklistKey(token);
        Long expiration = revokedTokens.get(tokenKey);
        if (expiration == null) {
            return false;
        }
        if (expiration < System.currentTimeMillis()) {
            revokedTokens.remove(tokenKey, expiration);
            return false;
        }
        return true;
    }

    private void evictIfNeeded(long now) {
        if (revokedTokens.size() < maxEntries) {
            return;
        }
        revokedTokens.entrySet().removeIf(entry -> entry.getValue() < now);
        if (revokedTokens.size() >= maxEntries) {
            int toRemove = Math.max(1, revokedTokens.size() - maxEntries + (maxEntries / 10));
            revokedTokens.entrySet().stream()
                    .sorted(Comparator.comparingLong(Map.Entry::getValue))
                    .limit(toRemove)
                    .map(Map.Entry::getKey)
                    .forEach(revokedTokens::remove);
        }
    }

    private String toBlocklistKey(String token) {
        return hashToken(token);
    }

    private String hashToken(String token) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(token.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 algorithm is not available", exception);
        }
    }

    /**
     * Cleanup expired tokens.
     */
    @Scheduled(fixedRate = 60000)
    public void cleanupExpiredTokens() {
        long now = System.currentTimeMillis();
        revokedTokens.entrySet().removeIf(entry -> entry.getValue() < now);
    }
}
