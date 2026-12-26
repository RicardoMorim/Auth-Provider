package com.ricardo.auth.core;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Collections;
import java.util.Map;

/**
 * Provides the RSA key pair (or public verification key(s) in verifier-only mode)
 * used for JWT signing and verification.
 * <p>
 * Applications consuming this library can provide their own implementation
 * (e.g. loading keys from a secrets manager, keystore, or PEM files)
 * by declaring a bean of this type. If none is provided, a PEM-backed provider
 * (when configured) or transient in-memory key pair is used.
 */
public interface RsaKeyProvider {

    /**
     * Returns the RSA private key used for signing tokens, or {@code null} in verifier-only mode.
     *
     * @return the private key, or {@code null} if signing is disabled
     */
    PrivateKey getPrivateKey();

    /**
     * Returns the active RSA public key used for verifying tokens and publishing JWKS.
     *
     * @return the public key
     */
    PublicKey getPublicKey();

    /**
     * Indicates whether this provider holds a private key capable of signing new tokens.
     *
     * @return {@code true} if signing is supported, {@code false} in verifier-only mode
     */
    default boolean canSign() {
        return getPrivateKey() != null;
    }

    /**
     * Optional key identifier ({@code kid}) for the active signing/verification key.
     * When {@code null} or blank, callers derive a deterministic thumbprint from {@link #getPublicKey()}.
     *
     * @return the active key ID, or {@code null}
     */
    default String getKeyId() {
        return null;
    }

    /**
     * Returns all valid public keys keyed by {@code kid} to support zero-downtime key rotation.
     * Defaults to the single active key from {@link #getPublicKey()}.
     *
     * @return map of {@code kid} to {@link PublicKey}
     */
    default Map<String, PublicKey> getVerificationKeys() {
        PublicKey publicKey = getPublicKey();
        if (publicKey == null) {
            return Collections.emptyMap();
        }
        String kid = getKeyId();
        String effectiveKid = (kid != null && !kid.isBlank()) ? kid : "default";
        return Collections.singletonMap(effectiveKid, publicKey);
    }
}
