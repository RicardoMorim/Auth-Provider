package com.ricardo.auth.core;

import org.springframework.security.core.GrantedAuthority;

import java.security.PublicKey;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

/**
 * The interface Jwt service.
 * Bean Creation is handled in the {@link com.ricardo.auth.autoconfig.AuthAutoConfiguration}
 */
public interface JwtService {
    /**
     * Generate access token string.
     *
     * @param subject     the subject
     * @param authorities the authorities
     * @return the string
     */
    String generateAccessToken(String subject, Collection<? extends GrantedAuthority> authorities);

    /**
     * Generate access token string with an optional stable user identifier ({@code uid} claim).
     * Defaults to {@link #generateAccessToken(String, Collection)} for backward compatibility
     * with custom implementations.
     *
     * @param subject     the subject
     * @param authorities the authorities
     * @param userId      optional stable user identifier
     * @return the signed JWT access token
     */
    default String generateAccessToken(
            String subject,
            Collection<? extends GrantedAuthority> authorities,
            String userId
    ) {
        return generateAccessToken(subject, authorities);
    }

    /**
     * Extract subject string.
     *
     * @param token the token
     * @return the string
     */
    String extractSubject(String token);

    /**
     * Extract optional stable user identifier ({@code uid} claim).
     *
     * @param token the token
     * @return the user ID claim, or {@code null} if absent
     */
    default String extractUserId(String token) {
        return null;
    }

    /**
     * Is token valid boolean.
     *
     * @param token the token
     * @return the boolean
     */
    boolean isTokenValid(String token);

    /**
     * Is token valid boolean.
     *
     * @param token the token
     * @param email the email
     * @return the boolean
     */
    boolean isTokenValid(String token, String email);

    /**
     * Extract roles list.
     *
     * @param token the token
     * @return the list
     */
    List<String> extractRoles(String token);

    /**
     * Parses, verifies, and validates an access token in a single pass.
     * Defaults to delegating to legacy methods for backward compatibility with custom implementations.
     *
     * @param token the raw JWT string
     * @return an {@link Optional} containing the parsed token claims if valid, or empty otherwise
     */
    default Optional<ParsedJwt> parseAndValidate(String token) {
        try {
            if (!isTokenValid(token)) {
                return Optional.empty();
            }
            String subject = extractSubject(token);
            List<String> roles = extractRoles(token);
            if (subject == null || subject.trim().isEmpty() || roles == null) {
                return Optional.empty();
            }
            return Optional.of(new ParsedJwt(subject, extractUserId(token), roles, null));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    /**
     * Gets public key.
     *
     * @return the public key
     */
    PublicKey getPublicKey();

    /**
     * Returns the active key identifier ({@code kid}) emitted in signed JWT headers and published in JWKS.
     * Defaults to {@code null} for backward compatibility with custom implementations.
     *
     * @return the active key ID, or {@code null}
     */
    default String getKeyId() {
        return null;
    }
}
