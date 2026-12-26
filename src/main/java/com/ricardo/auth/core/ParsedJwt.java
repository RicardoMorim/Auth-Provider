package com.ricardo.auth.core;

import java.util.Date;
import java.util.List;

/**
 * Immutable representation of a verified and parsed JWT access token.
 *
 * @param subject    the token subject (typically user email)
 * @param userId     optional stable user identifier ({@code uid} claim), may be null
 * @param roles      immutable list of granted authority names
 * @param expiration token expiration timestamp, may be null for legacy custom implementations
 */
public record ParsedJwt(
        String subject,
        String userId,
        List<String> roles,
        Date expiration
) {
    public ParsedJwt {
        roles = roles == null ? List.of() : List.copyOf(roles);
        expiration = expiration == null ? null : new Date(expiration.getTime());
    }

    @Override
    public Date expiration() {
        return expiration == null ? null : new Date(expiration.getTime());
    }
}
