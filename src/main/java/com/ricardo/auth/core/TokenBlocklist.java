package com.ricardo.auth.core;

import java.time.Duration;

/**
 * The interface Token blocklist.
 */
public interface TokenBlocklist {
    /**
     * Revoke a token using the blocklist's default TTL.
     *
     * @param token the token
     */
    void revoke(String token);

    /**
     * Revoke a token for an explicit TTL duration.
     * Defaults to {@link #revoke(String)} for backward compatibility with custom implementations.
     *
     * @param token the token
     * @param ttl   how long the token should remain blocklisted
     */
    default void revoke(String token, Duration ttl) {
        revoke(token);
    }

    /**
     * Is revoked boolean.
     *
     * @param token the token
     * @return the boolean
     */
    boolean isRevoked(String token);
}
