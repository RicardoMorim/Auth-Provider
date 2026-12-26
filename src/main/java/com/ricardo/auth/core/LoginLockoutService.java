package com.ricardo.auth.core;

/**
 * Pluggable service for tracking failed login attempts and enforcing temporary account/key lockouts.
 * <p>
 * Consumers can provide a custom implementation (e.g., Redis-backed for multi-instance deployments)
 * by declaring a bean of this type.
 */
public interface LoginLockoutService {

    /**
     * Checks whether the given login key (e.g., normalized email) is currently locked out.
     *
     * @param key the normalized lockout key
     * @return {@code true} if locked out, {@code false} otherwise
     */
    boolean isLockedOut(String key);

    /**
     * Records a failed authentication attempt for the given key.
     *
     * @param key the normalized lockout key
     */
    void recordFailedAttempt(String key);

    /**
     * Clears recorded failed attempts and any active lockout for the given key.
     *
     * @param key the normalized lockout key
     */
    void resetAttempts(String key);

    /**
     * Returns the remaining lockout duration in seconds for the given key, or {@code 0} if not locked.
     *
     * @param key the normalized lockout key
     * @return remaining lockout duration in seconds (non-negative)
     */
    long getRemainingLockoutSeconds(String key);
}
