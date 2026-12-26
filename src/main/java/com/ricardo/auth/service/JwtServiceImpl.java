package com.ricardo.auth.service;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.JwtService;
import com.ricardo.auth.core.ParsedJwt;
import com.ricardo.auth.core.RsaKeyProvider;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwsHeader;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.LocatorAdapter;
import io.jsonwebtoken.security.SignatureException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.GrantedAuthority;

import java.security.Key;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * RS256 implementation of {@link JwtService}.
 * Enforces strict algorithm pinning ({@code RS256}), configurable {@code iss}/{@code aud}/{@code clockSkewSeconds},
 * {@code kid} JWS headers, optional {@code uid} claims, and single-pass parsing via {@link #parseAndValidate(String)}.
 */
public class JwtServiceImpl implements JwtService {

    private static final Logger logger = LoggerFactory.getLogger(JwtServiceImpl.class);
    private static final String REQUIRED_ALGORITHM = "RS256";
    private static final String DEFAULT_ISSUER = "ricardo-auth";
    private static final String DEFAULT_AUDIENCE = "ricardo-auth-client";

    private final AuthProperties authProperties;
    private final long accessTokenExpiration;
    private final String issuer;
    private final String audience;
    private final long clockSkewSeconds;
    private final boolean includeUserIdClaim;
    private final RsaKeyProvider keyProvider;

    public JwtServiceImpl(AuthProperties authProperties, RsaKeyProvider keyProvider) {
        this.authProperties = authProperties;
        AuthProperties.Jwt jwtCfg = authProperties.getJwt();
        this.accessTokenExpiration = jwtCfg.getAccessTokenExpiration();
        this.issuer = (jwtCfg.getIssuer() != null && !jwtCfg.getIssuer().isBlank())
                ? jwtCfg.getIssuer().trim()
                : DEFAULT_ISSUER;
        this.audience = (jwtCfg.getAudience() != null && !jwtCfg.getAudience().isBlank())
                ? jwtCfg.getAudience().trim()
                : DEFAULT_AUDIENCE;
        this.clockSkewSeconds = Math.max(0L, jwtCfg.getClockSkewSeconds());
        this.includeUserIdClaim = jwtCfg.isIncludeUserIdClaim();
        this.keyProvider = keyProvider;

        if (jwtCfg.getSecret() != null && !jwtCfg.getSecret().isBlank()) {
            logger.warn("Property 'ricardo.auth.jwt.secret' is set but ignored. JWT signing uses RS256 via RsaKeyProvider.");
        }
    }

    @Override
    public String generateAccessToken(
            String subject,
            Collection<? extends GrantedAuthority> authorities
    ) {
        return generateAccessToken(subject, authorities, null);
    }

    @Override
    public String generateAccessToken(
            String subject,
            Collection<? extends GrantedAuthority> authorities,
            String userId
    ) {
        if (!keyProvider.canSign() || keyProvider.getPrivateKey() == null) {
            throw new IllegalStateException("RSA private key is not configured; cannot sign JWT in verifier-only mode");
        }

        PrivateKey signingKey = keyProvider.getPrivateKey();
        List<String> roles = authorities == null
                ? List.of()
                : authorities.stream()
                .filter(Objects::nonNull)
                .map(GrantedAuthority::getAuthority)
                .filter(a -> a != null && !a.isBlank())
                .collect(Collectors.toList());

        Map<String, Object> claims = new HashMap<>();
        claims.put("roles", roles);
        claims.put("jti", UUID.randomUUID().toString());
        claims.put("token_type", "access");
        claims.put("iss", issuer);
        claims.put("aud", audience);
        if (includeUserIdClaim && userId != null && !userId.isBlank()) {
            claims.put("uid", userId);
        }

        Date now = new Date();
        var builder = Jwts.builder()
                .header()
                .type("JWT");

        String kid = resolveSigningKeyId();
        if (kid != null && !kid.isBlank()) {
            builder.keyId(kid);
        }

        return builder
                .and()
                .claims(claims)
                .subject(subject)
                .issuedAt(now)
                .expiration(new Date(now.getTime() + accessTokenExpiration))
                .signWith(signingKey, Jwts.SIG.RS256)
                .compact();
    }

    @Override
    public String extractSubject(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    @Override
    public String extractUserId(String token) {
        return extractClaim(token, claims -> {
            Object uid = claims.get("uid");
            return uid instanceof String s && !s.isBlank() ? s : null;
        });
    }

    @Override
    public List<String> extractRoles(String token) {
        return extractClaim(token, this::extractValidatedRoles);
    }

    @Override
    public boolean isTokenValid(String token, String email) {
        if (email == null || email.isBlank()) {
            return false;
        }
        return parseAndValidate(token)
                .map(parsed -> email.equals(parsed.subject()))
                .orElse(false);
    }

    @Override
    public boolean isTokenValid(String token) {
        return parseAndValidate(token).isPresent();
    }

    @Override
    public Optional<ParsedJwt> parseAndValidate(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        try {
            Jws<Claims> jws = parseSignedJws(token);
            Claims claims = jws.getPayload();

            if (!"access".equals(claims.get("token_type"))) {
                return Optional.empty();
            }

            String subject = claims.getSubject();
            if (subject == null || subject.trim().isEmpty()) {
                return Optional.empty();
            }

            Date expiration = claims.getExpiration();
            if (expiration == null) {
                return Optional.empty();
            }

            if (!issuer.equals(claims.getIssuer())) {
                return Optional.empty();
            }

            Set<String> aud = claims.getAudience();
            if (aud == null || aud.stream().noneMatch(audience::equals)) {
                return Optional.empty();
            }

            List<String> roles = extractValidatedRoles(claims);
            if (roles == null) {
                return Optional.empty();
            }

            Object uidObj = claims.get("uid");
            String userId = (uidObj instanceof String s && !s.isBlank()) ? s : null;

            return Optional.of(new ParsedJwt(subject, userId, roles, expiration));
        } catch (io.jsonwebtoken.ExpiredJwtException | SignatureException | io.jsonwebtoken.MalformedJwtException e) {
            return Optional.empty();
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    @Override
    public PublicKey getPublicKey() {
        return keyProvider.getPublicKey();
    }

    @Override
    public String getKeyId() {
        return resolveSigningKeyId();
    }

    private <T> T extractClaim(String token, Function<Claims, T> resolver) {
        Claims claims = parseSignedJws(token).getPayload();
        return resolver.apply(claims);
    }

    private Jws<Claims> parseSignedJws(String token) {
        Jws<Claims> jws = Jwts.parser()
                .clockSkewSeconds(clockSkewSeconds)
                .keyLocator(new LocatorAdapter<Key>() {
                    @Override
                    protected Key locate(JwsHeader header) {
                        return resolveVerificationKey(header);
                    }
                })
                .build()
                .parseSignedClaims(token);

        String alg = jws.getHeader().getAlgorithm();
        if (!REQUIRED_ALGORITHM.equals(alg)) {
            throw new SignatureException("Unsupported JWT signing algorithm: " + alg);
        }
        return jws;
    }

    private Key resolveVerificationKey(JwsHeader header) {
        String alg = header.getAlgorithm();
        if (!REQUIRED_ALGORITHM.equals(alg)) {
            throw new SignatureException("Unsupported JWT signing algorithm: " + alg);
        }

        String kid = header.getKeyId();
        Map<String, PublicKey> verificationKeys = keyProvider.getVerificationKeys();

        if (kid != null && !kid.isBlank()) {
            if (verificationKeys != null && verificationKeys.containsKey(kid)) {
                return verificationKeys.get(kid);
            }
            // Compatibility with legacy single-key providers whose getKeyId() is null ("default")
            // or whose configured authProperties.jwt.kid matches the incoming kid
            String configuredKid = resolveSigningKeyId();
            if (kid.equals(configuredKid) || (verificationKeys != null && verificationKeys.containsKey("default"))) {
                return keyProvider.getPublicKey();
            }
            return null;
        }

        return keyProvider.getPublicKey();
    }

    private List<String> extractValidatedRoles(Claims claims) {
        Object rawRoles = claims.get("roles");
        if (!(rawRoles instanceof Collection<?> collection)) {
            return null;
        }
        List<String> result = new ArrayList<>(collection.size());
        for (Object item : collection) {
            if (!(item instanceof String role) || role.isBlank()) {
                return null;
            }
            result.add(role);
        }
        return result;
    }

    private String resolveSigningKeyId() {
        String propKid = authProperties.getJwt().getKid();
        if (propKid != null && !propKid.isBlank()) {
            return propKid.trim();
        }
        String rsaKid = authProperties.getJwt().getRsa() != null ? authProperties.getJwt().getRsa().getKeyId() : null;
        if (rsaKid != null && !rsaKid.isBlank()) {
            return rsaKid.trim();
        }
        String providerKid = keyProvider.getKeyId();
        if (providerKid != null && !providerKid.isBlank()) {
            return providerKid.trim();
        }
        PublicKey publicKey = keyProvider.getPublicKey();
        if (publicKey == null) {
            return null;
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(publicKey.getEncoded());
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
        } catch (Exception e) {
            return null;
        }
    }
}
