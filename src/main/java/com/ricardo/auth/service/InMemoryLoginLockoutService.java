package com.ricardo.auth.service;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.LoginLockoutService;

import java.util.Comparator;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Bounded, thread-safe in-memory implementation of {@link LoginLockoutService}.
 * <p>
 * Uses immutable state records inside a {@link ConcurrentHashMap} with lazy expired-entry pruning
 * and a hard {@code maxEntries} cap to prevent heap exhaustion (OOM DoS) even without scheduled cleanup.
 */
public class InMemoryLoginLockoutService implements LoginLockoutService {

    private final AuthProperties authProperties;
    private final ConcurrentHashMap<String, LockoutState> attempts = new ConcurrentHashMap<>();

    public InMemoryLoginLockoutService(AuthProperties authProperties) {
        this.authProperties = authProperties;
    }

    @Override
    public boolean isLockedOut(String key) {
        return getRemainingLockoutSeconds(key) > 0;
    }

    @Override
    public void recordFailedAttempt(String key) {
        AuthProperties.LoginLockout cfg = getLockoutConfig();
        if (cfg == null || !cfg.isEnabled()) {
            return;
        }

        String normalizedKey = normalizeKey(key);
        long now = System.currentTimeMillis();
        evictIfNeeded(now, cfg);

        attempts.compute(normalizedKey, (k, current) -> {
            if (current != null && current.lockUntilMs() > now) {
                return current;
            }
            if (current == null || now - current.windowStartMs() > cfg.getAttemptWindowMs()) {
                int nextAttempts = 1;
                long lockUntil = nextAttempts >= cfg.getMaxFailedAttempts()
                        ? now + cfg.getLockDurationMs()
                        : 0L;
                return new LockoutState(nextAttempts, now, lockUntil, now);
            }
            int nextAttempts = current.failedAttempts() + 1;
            long lockUntil = nextAttempts >= cfg.getMaxFailedAttempts()
                    ? now + cfg.getLockDurationMs()
                    : 0L;
            return new LockoutState(nextAttempts, current.windowStartMs(), lockUntil, now);
        });
    }

    @Override
    public void resetAttempts(String key) {
        if (key == null || key.isBlank()) {
            return;
        }
        attempts.remove(normalizeKey(key));
    }

    @Override
    public long getRemainingLockoutSeconds(String key) {
        AuthProperties.LoginLockout cfg = getLockoutConfig();
        if (cfg == null || !cfg.isEnabled() || key == null || key.isBlank()) {
            return 0L;
        }

        String normalizedKey = normalizeKey(key);
        LockoutState state = attempts.get(normalizedKey);
        if (state == null) {
            return 0L;
        }

        long now = System.currentTimeMillis();
        if (state.lockUntilMs() > now) {
            return (long) Math.ceil((state.lockUntilMs() - now) / 1000.0);
        }

        if (isExpired(state, now, cfg.getAttemptWindowMs())) {
            attempts.remove(normalizedKey, state);
        }
        return 0L;
    }

    private void evictIfNeeded(long now, AuthProperties.LoginLockout cfg) {
        int maxEntries = Math.max(100, cfg.getMaxEntries());
        if (attempts.size() < maxEntries) {
            return;
        }

        long attemptWindowMs = cfg.getAttemptWindowMs();
        attempts.entrySet().removeIf(entry -> isExpired(entry.getValue(), now, attemptWindowMs));

        if (attempts.size() >= maxEntries) {
            int toRemove = Math.max(1, attempts.size() - maxEntries + (maxEntries / 10));
            attempts.entrySet().stream()
                    .sorted(Comparator.comparingLong(e -> e.getValue().lastAccessMs()))
                    .limit(toRemove)
                    .map(Map.Entry::getKey)
                    .forEach(attempts::remove);
        }
    }

    private static boolean isExpired(LockoutState state, long now, long attemptWindowMs) {
        if (state.lockUntilMs() > now) {
            return false;
        }
        if (state.lockUntilMs() > 0 && state.lockUntilMs() <= now) {
            return true;
        }
        return now - state.windowStartMs() > attemptWindowMs;
    }

    private AuthProperties.LoginLockout getLockoutConfig() {
        return authProperties != null ? authProperties.getLoginLockout() : null;
    }

    private static String normalizeKey(String key) {
        if (key == null || key.isBlank()) {
            return "unknown";
        }
        return key.trim().toLowerCase(Locale.ROOT);
    }

    private record LockoutState(
            int failedAttempts,
            long windowStartMs,
            long lockUntilMs,
            long lastAccessMs
    ) {
    }
}
