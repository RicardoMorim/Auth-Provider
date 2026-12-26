package com.ricardo.auth.service;

import com.ricardo.auth.core.RsaKeyProvider;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import java.util.Collections;
import java.util.Map;

/**
 * Default RSA key provider that generates a transient 2048-bit key pair on startup.
 * Tokens will NOT survive application restarts or verify across multiple replicas.
 * <p>
 * Configure {@code ricardo.auth.jwt.rsa.public-key-pem} / {@code private-key-pem}
 * or provide a custom {@link RsaKeyProvider} bean in production.
 */
public class InMemoryRsaKeyProvider implements RsaKeyProvider {

    private static final Logger logger = LoggerFactory.getLogger(InMemoryRsaKeyProvider.class);

    private PrivateKey privateKey;
    private PublicKey publicKey;
    private String keyId;

    @PostConstruct
    public void init() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);

            KeyPair pair = generator.generateKeyPair();
            this.privateKey = pair.getPrivate();
            this.publicKey = pair.getPublic();
            this.keyId = computeKeyId(this.publicKey);

            logger.warn(
                    "Using transient InMemoryRsaKeyProvider (kid={}). Generated RSA keys are ephemeral and " +
                    "will not persist across restarts or verify across multiple instances. Configure " +
                    "'ricardo.auth.jwt.rsa.*' or declare a custom RsaKeyProvider bean for production.",
                    this.keyId
            );
        } catch (Exception e) {
            throw new IllegalStateException("Failed generating RSA key pair", e);
        }
    }

    @Override
    public PrivateKey getPrivateKey() {
        return privateKey;
    }

    @Override
    public PublicKey getPublicKey() {
        return publicKey;
    }

    @Override
    public String getKeyId() {
        return keyId;
    }

    @Override
    public Map<String, PublicKey> getVerificationKeys() {
        if (publicKey == null) {
            return Collections.emptyMap();
        }
        String effectiveKid = (keyId != null && !keyId.isBlank()) ? keyId : "default";
        return Collections.singletonMap(effectiveKid, publicKey);
    }

    private static String computeKeyId(PublicKey key) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(key.getEncoded());
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
        } catch (Exception e) {
            return "in-memory-rsa-key";
        }
    }
}
