package com.ricardo.auth.service;

import com.ricardo.auth.core.RsaKeyProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Collections;
import java.util.Map;

/**
 * {@link RsaKeyProvider} that loads RSA public and optional private keys from PEM strings or {@code file:} paths.
 * <p>
 * Supports both full issuer mode (public + private key) and verifier-only / resource-server mode
 * (public key only, where {@link #canSign()} returns {@code false}).
 */
public class PemRsaKeyProvider implements RsaKeyProvider {

    private static final Logger logger = LoggerFactory.getLogger(PemRsaKeyProvider.class);
    private static final int MIN_RSA_KEY_BITS = 2048;
    private static final String FILE_PREFIX = "file:";

    private final PublicKey publicKey;
    private final PrivateKey privateKey;
    private final String keyId;

    /**
     * Creates a PEM-backed RSA key provider.
     *
     * @param publicKeyPem  required X.509 PEM string (or {@code file:/path/to/public.pem})
     * @param privateKeyPem optional PKCS#8 PEM string (or {@code file:/path/to/private.pem}); null/blank for verifier-only mode
     * @param configuredKid optional explicit key ID; when null/blank a SHA-256 thumbprint of the public key is used
     */
    public PemRsaKeyProvider(String publicKeyPem, String privateKeyPem, String configuredKid) {
        if (publicKeyPem == null || publicKeyPem.isBlank()) {
            throw new IllegalArgumentException("RSA public key PEM must be provided");
        }

        RSAPublicKey parsedPublic = parsePublicKey(resolvePemContent(publicKeyPem));
        if (parsedPublic.getModulus().bitLength() < MIN_RSA_KEY_BITS) {
            throw new IllegalArgumentException(
                    "RSA public key size must be at least " + MIN_RSA_KEY_BITS + " bits"
            );
        }
        this.publicKey = parsedPublic;

        if (privateKeyPem != null && !privateKeyPem.isBlank()) {
            PrivateKey parsedPrivate = parsePrivateKey(resolvePemContent(privateKeyPem));
            if (parsedPrivate instanceof RSAPrivateKey rsaPrivate
                    && !rsaPrivate.getModulus().equals(parsedPublic.getModulus())) {
                throw new IllegalArgumentException("Configured RSA private key does not match the public key");
            }
            this.privateKey = parsedPrivate;
        } else {
            this.privateKey = null;
            logger.info("PemRsaKeyProvider initialized in verifier-only mode (no private key configured)");
        }

        this.keyId = (configuredKid != null && !configuredKid.isBlank())
                ? configuredKid.trim()
                : computeKeyId(parsedPublic);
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
    public boolean canSign() {
        return privateKey != null;
    }

    @Override
    public String getKeyId() {
        return keyId;
    }

    @Override
    public Map<String, PublicKey> getVerificationKeys() {
        return Collections.singletonMap(keyId, publicKey);
    }

    private static String resolvePemContent(String source) {
        String trimmed = source.trim();
        if (trimmed.startsWith(FILE_PREFIX)) {
            String pathStr = trimmed.substring(FILE_PREFIX.length()).trim();
            try {
                return Files.readString(Path.of(pathStr), StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new IllegalStateException("Failed to read RSA PEM key file: " + pathStr, e);
            }
        }
        // Normalize literal "\n" sequences often used in environment variables
        return trimmed.replace("\\n", "\n");
    }

    private static RSAPublicKey parsePublicKey(String pem) {
        try {
            byte[] der = decodePemBody(pem, "PUBLIC KEY");
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            PublicKey key = keyFactory.generatePublic(new X509EncodedKeySpec(der));
            if (!(key instanceof RSAPublicKey rsaKey)) {
                throw new IllegalArgumentException("Provided PEM does not contain an RSA public key");
            }
            return rsaKey;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid RSA public key PEM", e);
        }
    }

    private static PrivateKey parsePrivateKey(String pem) {
        try {
            byte[] der = decodePemBody(pem, "PRIVATE KEY");
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            return keyFactory.generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid RSA PKCS#8 private key PEM", e);
        }
    }

    private static byte[] decodePemBody(String pem, String expectedType) {
        String cleaned = pem
                .replace("-----BEGIN " + expectedType + "-----", "")
                .replace("-----END " + expectedType + "-----", "")
                .replaceAll("\\s+", "");
        if (cleaned.isEmpty()) {
            throw new IllegalArgumentException("Empty PEM content for " + expectedType);
        }
        return Base64.getDecoder().decode(cleaned);
    }

    private static String computeKeyId(PublicKey key) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(key.getEncoded());
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to compute key ID for RSA public key", e);
        }
    }
}
