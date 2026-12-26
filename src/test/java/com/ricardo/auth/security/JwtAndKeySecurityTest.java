package com.ricardo.auth.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.blocklist.InMemoryTokenBlocklist;
import com.ricardo.auth.config.RedisCacheConfig;
import com.ricardo.auth.config.SecurityConfig;
import com.ricardo.auth.controller.AuthController;
import com.ricardo.auth.core.ParsedJwt;
import com.ricardo.auth.core.Publisher;
import com.ricardo.auth.core.RefreshTokenService;
import com.ricardo.auth.core.TokenBlocklist;
import com.ricardo.auth.core.UserService;
import com.ricardo.auth.domain.refreshtoken.RefreshToken;
import com.ricardo.auth.domain.user.AppRole;
import com.ricardo.auth.domain.user.Email;
import com.ricardo.auth.domain.user.Password;
import com.ricardo.auth.domain.user.User;
import com.ricardo.auth.domain.user.Username;
import com.ricardo.auth.ratelimiter.InMemoryRateLimiter;
import com.ricardo.auth.service.EmailSenderServiceImpl;
import com.ricardo.auth.service.InMemoryLoginLockoutService;
import com.ricardo.auth.service.InMemoryRsaKeyProvider;
import com.ricardo.auth.service.JwtServiceImpl;
import com.ricardo.auth.service.PemRsaKeyProvider;
import com.ricardo.auth.service.SimpleIpResolver;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.cache.RedisCacheConfiguration;
import org.springframework.data.redis.cache.RedisCacheManager;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.RedisSerializationContext;
import org.springframework.http.ResponseEntity;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.*;

/**
 * Defensive unit/component security tests covering JWT algorithm pinning, PemRsaKeyProvider,
 * CORS fail-fast, bounded memory caps, IP spoofing protection, email CRLF blocking,
 * RefreshToken JSON serialization safety, and RedisCacheConfig deserialization hardening.
 */
class JwtAndKeySecurityTest {

    // ========== 1. JWT / RS256 / PEM RSA KEY PROVIDER ==========

    @Test
    void jwtService_shouldRejectAlgNoneHs256WrongKeyTamperedAndExpiredTokens() throws Exception {
        AuthProperties props = new AuthProperties();
        props.getJwt().setIssuer("issuer-a");
        props.getJwt().setAudience("aud-a");
        props.getJwt().setAccessTokenExpiration(60_000L);

        InMemoryRsaKeyProvider provider = new InMemoryRsaKeyProvider();
        provider.init();
        JwtServiceImpl jwtService = new JwtServiceImpl(props, provider);

        String valid = jwtService.generateAccessToken(
                "alice@example.com",
                List.of(new SimpleGrantedAuthority("ROLE_USER")),
                "user-uuid-123"
        );
        Optional<ParsedJwt> parsed = jwtService.parseAndValidate(valid);
        assertThat(parsed).isPresent();
        assertThat(parsed.get().subject()).isEqualTo("alice@example.com");
        assertThat(parsed.get().userId()).isEqualTo("user-uuid-123");
        assertThat(parsed.get().roles()).containsExactly("ROLE_USER");

        // alg:none forged token
        String headerNone = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String payload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"sub\":\"admin@example.com\",\"iss\":\"issuer-a\",\"aud\":\"aud-a\",\"roles\":[\"ROLE_ADMIN\"]}".getBytes(StandardCharsets.UTF_8));
        String algNoneToken = headerNone + "." + payload + ".";
        assertThat(jwtService.parseAndValidate(algNoneToken)).isEmpty();
        assertThat(jwtService.isTokenValid(algNoneToken)).isFalse();

        // HS256 signed with public key bytes (algorithm confusion attack)
        byte[] pubBytes = provider.getPublicKey().getEncoded();
        String hs256Token = Jwts.builder()
                .subject("admin@example.com")
                .issuer("issuer-a")
                .audience().add("aud-a").and()
                .claim("roles", List.of("ROLE_ADMIN"))
                .signWith(Keys.hmacShaKeyFor(pubBytes))
                .compact();
        assertThat(jwtService.parseAndValidate(hs256Token)).isEmpty();
        assertThat(jwtService.isTokenValid(hs256Token)).isFalse();

        // Wrong RSA key
        InMemoryRsaKeyProvider otherProvider = new InMemoryRsaKeyProvider();
        otherProvider.init();
        JwtServiceImpl otherJwtService = new JwtServiceImpl(props, otherProvider);
        String wrongKeyToken = otherJwtService.generateAccessToken("alice@example.com", List.of(new SimpleGrantedAuthority("ROLE_USER")));
        assertThat(jwtService.parseAndValidate(wrongKeyToken)).isEmpty();

        // Tampered payload
        String[] parts = valid.split("\\.");
        String tampered = parts[0] + "." + payload + "." + parts[2];
        assertThat(jwtService.parseAndValidate(tampered)).isEmpty();

        // Expired token
        String expired = Jwts.builder()
                .header().keyId(provider.getKeyId()).type("JWT").and()
                .subject("alice@example.com")
                .issuer("issuer-a")
                .audience().add("aud-a").and()
                .claim("roles", List.of("ROLE_USER"))
                .issuedAt(new Date(System.currentTimeMillis() - 120_000))
                .expiration(new Date(System.currentTimeMillis() - 60_000))
                .signWith(provider.getPrivateKey(), Jwts.SIG.RS256)
                .compact();
        assertThat(jwtService.parseAndValidate(expired)).isEmpty();

        // Wrong issuer / audience
        String wrongIss = Jwts.builder()
                .header().keyId(provider.getKeyId()).type("JWT").and()
                .subject("alice@example.com")
                .issuer("evil-issuer")
                .audience().add("aud-a").and()
                .claim("roles", List.of("ROLE_USER"))
                .expiration(new Date(System.currentTimeMillis() + 60_000))
                .signWith(provider.getPrivateKey(), Jwts.SIG.RS256)
                .compact();
        assertThat(jwtService.parseAndValidate(wrongIss)).isEmpty();
    }

    @Test
    void pemRsaKeyProvider_shouldSupportVerifierOnlyModeAndRejectWeakOrMismatchedKeys() throws Exception {
        KeyPair pair1 = generateRsaKeyPair(2048);
        KeyPair pair2 = generateRsaKeyPair(2048);
        KeyPair weakPair = generateRsaKeyPair(1024);

        String pub1Pem = toPem("PUBLIC KEY", pair1.getPublic().getEncoded());
        String priv1Pem = toPem("PRIVATE KEY", pair1.getPrivate().getEncoded());
        String priv2Pem = toPem("PRIVATE KEY", pair2.getPrivate().getEncoded());
        String weakPubPem = toPem("PUBLIC KEY", weakPair.getPublic().getEncoded());

        // Issuer mode (public + private)
        PemRsaKeyProvider issuerProvider = new PemRsaKeyProvider(pub1Pem, priv1Pem, "kid-1");
        assertThat(issuerProvider.canSign()).isTrue();
        assertThat(issuerProvider.getKeyId()).isEqualTo("kid-1");

        // Verifier-only mode (public key only)
        PemRsaKeyProvider verifierProvider = new PemRsaKeyProvider(pub1Pem, null, "kid-1");
        assertThat(verifierProvider.canSign()).isFalse();
        assertThat(verifierProvider.getPrivateKey()).isNull();

        AuthProperties props = new AuthProperties();
        JwtServiceImpl issuerJwt = new JwtServiceImpl(props, issuerProvider);
        JwtServiceImpl verifierJwt = new JwtServiceImpl(props, verifierProvider);

        String token = issuerJwt.generateAccessToken("bob@example.com", List.of(new SimpleGrantedAuthority("ROLE_USER")), "uid-42");
        Optional<ParsedJwt> verified = verifierJwt.parseAndValidate(token);
        assertThat(verified).isPresent();
        assertThat(verified.get().subject()).isEqualTo("bob@example.com");
        assertThat(verified.get().userId()).isEqualTo("uid-42");

        // Verifier-only provider cannot sign tokens
        assertThatThrownBy(() -> verifierJwt.generateAccessToken("bob@example.com", List.of()))
                .isInstanceOf(IllegalStateException.class);

        // Weak (<2048-bit) key rejected
        assertThatThrownBy(() -> new PemRsaKeyProvider(weakPubPem, null, "weak"))
                .isInstanceOf(IllegalArgumentException.class);

        // Mismatched public/private key rejected
        assertThatThrownBy(() -> new PemRsaKeyProvider(pub1Pem, priv2Pem, "mismatch"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    // ========== 2. CORS WILDCARD + CREDENTIALS FAIL-FAST ==========

    @Test
    void securityConfig_shouldFailFastOnWildcardCorsWithCredentials_unlessExplicitlyOptedIn() {
        AuthProperties props = new AuthProperties();
        props.getCors().setAllowedOrigins(List.of("*"));
        props.getCors().setAllowCredentials(true);
        props.getCors().setAllowUnsafeWildcardCredentials(false);

        SecurityConfig config = new SecurityConfig(mock(JwtAuthFilter.class), props);
        assertThatThrownBy(config::corsConfigurationSource)
                .isInstanceOf(IllegalStateException.class);

        props.getCors().setAllowedOrigins(List.of("https://*"));
        assertThatThrownBy(config::corsConfigurationSource)
                .isInstanceOf(IllegalStateException.class);

        props.getCors().setAllowUnsafeWildcardCredentials(true);
        assertThat(config.corsConfigurationSource()).isNotNull();
    }

    // ========== 3. REFRESH TOKEN RAW VALUE JSON IGNORED ==========

    @Test
    void refreshToken_shouldNotSerializeRawTokenToJson() throws Exception {
        RefreshToken token = RefreshToken.builder()
                .token("hashed-token-value")
                .rawToken("SUPER_SECRET_RAW_REFRESH_TOKEN")
                .userEmail("alice@example.com")
                .expiryDate(Instant.now().plusSeconds(3600))
                .revoked(false)
                .build();

        ObjectMapper mapper = new ObjectMapper();
        mapper.findAndRegisterModules();
        String json = mapper.writeValueAsString(token);

        assertThat(json).doesNotContain("SUPER_SECRET_RAW_REFRESH_TOKEN");
        assertThat(json).doesNotContain("rawToken");
    }

    // ========== 4. EMAIL CRLF / NUL HEADER INJECTION ==========

    @Test
    void emailSender_shouldRejectCrlfAndNulHeaderInjection() {
        JavaMailSender mailSender = mock(JavaMailSender.class);
        AuthProperties props = new AuthProperties();
        props.getEmail().setFromAddress("noreply@example.com");
        EmailSenderServiceImpl sender = new EmailSenderServiceImpl(mailSender, props);

        assertThat(sender.sendEmail("victim@example.com\r\nBcc: attacker@evil.com", "Reset", "Body")).isFalse();
        assertThat(sender.sendEmail("victim@example.com", "Reset\nBcc: attacker@evil.com", "Body")).isFalse();
        assertThat(sender.sendEmail("victim@example.com\0", "Reset", "Body")).isFalse();

        props.getEmail().setFromAddress("noreply@example.com\r\nX-Injected: yes");
        assertThat(sender.sendEmail("victim@example.com", "Reset", "Body")).isFalse();

        verifyNoInteractions(mailSender);
    }

    // ========== 5. IP SPOOFING & TRUSTED PROXIES ==========

    @Test
    void simpleIpResolver_shouldIgnoreSpoofedXffWithoutTrustedProxies_andWalkRightToLeftWithTrustedProxies() {
        SimpleIpResolver defaultResolver = new SimpleIpResolver();
        HttpServletRequest directReq = mock(HttpServletRequest.class);
        when(directReq.getRemoteAddr()).thenReturn("203.0.113.50");
        when(directReq.getHeader("X-Forwarded-For")).thenReturn("1.2.3.4");
        assertThat(defaultResolver.resolveIp(directReq)).isEqualTo("203.0.113.50");

        AuthProperties props = new AuthProperties();
        props.getIpResolver().setTrustedProxies(List.of("10.0.0.0/8"));
        SimpleIpResolver proxyResolver = new SimpleIpResolver(props);

        // Request from trusted proxy: attacker prepended 1.1.1.1, real client is 198.51.100.7, inner proxy is 10.0.0.2
        HttpServletRequest proxiedReq = mock(HttpServletRequest.class);
        when(proxiedReq.getRemoteAddr()).thenReturn("10.0.0.1");
        when(proxiedReq.getHeader("X-Forwarded-For")).thenReturn("1.1.1.1, 198.51.100.7, 10.0.0.2");
        assertThat(proxyResolver.resolveIp(proxiedReq)).isEqualTo("198.51.100.7");

        // Request from untrusted remoteAddr cannot spoof X-Forwarded-For even when trustedProxies configured
        HttpServletRequest untrustedReq = mock(HttpServletRequest.class);
        when(untrustedReq.getRemoteAddr()).thenReturn("203.0.113.99");
        when(untrustedReq.getHeader("X-Forwarded-For")).thenReturn("198.51.100.7");
        assertThat(proxyResolver.resolveIp(untrustedReq)).isEqualTo("203.0.113.99");
    }

    // ========== 6. BOUNDED MEMORY ON IN-MEMORY SECURITY STORES ==========

    @Test
    void inMemoryStores_shouldEnforceBoundedMaxEntries() {
        AuthProperties props = new AuthProperties();
        props.getRateLimiter().setEnabled(true);
        props.getRateLimiter().setMaxRequests(5);
        props.getRateLimiter().setTimeWindowMs(60_000L);
        props.getRateLimiter().setMaxEntries(100);

        InMemoryRateLimiter limiter = new InMemoryRateLimiter(props);
        for (int i = 0; i < 300; i++) {
            limiter.allowRequest("ip:10.0." + (i / 256) + "." + (i % 256));
        }
        Map<?, ?> limiterMap = (Map<?, ?>) ReflectionTestUtils.getField(limiter, "counters");
        assertThat(limiterMap).isNotNull();
        assertThat(limiterMap.size()).isLessThanOrEqualTo(100);

        props.getTokenBlocklist().setMaxEntries(100);
        InMemoryTokenBlocklist blocklist = new InMemoryTokenBlocklist(props);
        for (int i = 0; i < 300; i++) {
            blocklist.revoke("jwt-token-" + i);
        }
        Map<?, ?> blocklistMap = (Map<?, ?>) ReflectionTestUtils.getField(blocklist, "revokedTokens");
        assertThat(blocklistMap).isNotNull();
        assertThat(blocklistMap.size()).isLessThanOrEqualTo(100);

        props.getLoginLockout().setMaxEntries(100);
        InMemoryLoginLockoutService lockout = new InMemoryLoginLockoutService(props);
        for (int i = 0; i < 300; i++) {
            lockout.recordFailedAttempt("user" + i + "@example.com");
        }
        Map<?, ?> attemptsMap = (Map<?, ?>) ReflectionTestUtils.getField(lockout, "attempts");
        assertThat(attemptsMap).isNotNull();
        assertThat(attemptsMap.size()).isLessThanOrEqualTo(100);
    }

    // ========== 7. REDIS CACHE SAFE OBJECT MAPPER (NO CWE-502 DEFAULT TYPING) ==========

    @Test
    void redisCacheConfig_shouldNotEnablePolymorphicDefaultTyping() throws Exception {
        RedisCacheConfig config = new RedisCacheConfig(new AuthProperties());
        ObjectMapper mapper = ReflectionTestUtils.invokeMethod(config, "safeRedisObjectMapper");
        assertThat(mapper).isNotNull();
        assertThat(mapper.getDeserializationConfig().getDefaultTyper(null)).isNull();

        // Attempting to deserialize a JSON payload containing @class must NOT instantiate arbitrary gadget classes
        String gadgetJson = "{\"@class\":\"java.lang.ProcessBuilder\",\"command\":[\"calc\"]}";
        Object deserialized = mapper.readValue(gadgetJson, Object.class);
        assertThat(deserialized).isInstanceOf(Map.class);
        assertThat(deserialized).isNotInstanceOf(ProcessBuilder.class);

        RedisTemplate<String, Object> template = config.redisTemplate(mock(RedisConnectionFactory.class));
        assertThat(template.getKeySerializer()).isNotNull();
    }

    @Test
    @SuppressWarnings("unchecked")
    void redisCacheConfig_shouldRoundTripTypedCachesWithoutClassCastException() {
        RedisCacheConfig config = new RedisCacheConfig(new AuthProperties());
        RedisCacheManager manager = config.cacheManager(mock(RedisConnectionFactory.class));
        manager.initializeCaches();
        Map<String, RedisCacheConfiguration> cacheConfigs = manager.getCacheConfigurations();

        // adminCount -> Integer
        RedisSerializationContext.SerializationPair<Object> adminCountPair =
                (RedisSerializationContext.SerializationPair<Object>) cacheConfigs.get("adminCount").getValueSerializationPair();
        Object adminCount = roundTrip(adminCountPair, 3);
        assertThat(adminCount).isInstanceOf(Integer.class).isEqualTo(3);

        // userHasRoleCache -> Boolean
        RedisSerializationContext.SerializationPair<Object> hasRolePair =
                (RedisSerializationContext.SerializationPair<Object>) cacheConfigs.get("userHasRoleCache").getValueSerializationPair();
        assertThat(roundTrip(hasRolePair, Boolean.TRUE)).isInstanceOf(Boolean.class).isEqualTo(true);

        // users & allUsersList -> List<User>
        User sampleUser = new User(Username.valueOf("cacheuser"), Email.valueOf("cache@example.com"), Password.fromHash("$2a$10$hash"));
        sampleUser.setId(java.util.UUID.randomUUID());
        sampleUser.addRole(AppRole.USER);
        for (String cacheName : List.of("users", "allUsersList")) {
            RedisSerializationContext.SerializationPair<Object> listPair =
                    (RedisSerializationContext.SerializationPair<Object>) cacheConfigs.get(cacheName).getValueSerializationPair();
            Object restoredList = roundTrip(listPair, List.of(sampleUser));
            assertThat(restoredList).isInstanceOf(List.class);
            List<?> list = (List<?>) restoredList;
            assertThat(list).hasSize(1);
            assertThat(list.get(0)).isInstanceOf(User.class);
            assertThat(((User) list.get(0)).getEmail()).isEqualTo("cache@example.com");
        }

        // userRoleSetCache -> Set<AppRole>
        RedisSerializationContext.SerializationPair<Object> roleSetPair =
                (RedisSerializationContext.SerializationPair<Object>) cacheConfigs.get("userRoleSetCache").getValueSerializationPair();
        Object restoredRoles = roundTrip(roleSetPair, Set.of(AppRole.USER, AppRole.ADMIN));
        assertThat(restoredRoles).isInstanceOf(Set.class);
        assertThat((Set<AppRole>) restoredRoles).containsExactlyInAnyOrder(AppRole.USER, AppRole.ADMIN);
    }

    @Test
    @SuppressWarnings({"unchecked", "rawtypes"})
    void jwksEndpoint_shouldEmitKidMatchingJwtRsaKeyIdAndSignedJwtHeader() throws Exception {
        KeyPair pair = generateRsaKeyPair(2048);
        String pubPem = toPem("PUBLIC KEY", pair.getPublic().getEncoded());
        String privPem = toPem("PRIVATE KEY", pair.getPrivate().getEncoded());

        AuthProperties props = new AuthProperties();
        props.getJwt().setKid(null);
        props.getJwt().getRsa().setKeyId("rsa-pem-kid-99");
        PemRsaKeyProvider keyProvider = new PemRsaKeyProvider(pubPem, privPem, "rsa-pem-kid-99");
        JwtServiceImpl jwtService = new JwtServiceImpl(props, keyProvider);

        assertThat(jwtService.getKeyId()).isEqualTo("rsa-pem-kid-99");

        String token = jwtService.generateAccessToken("alice@example.com", List.of(new SimpleGrantedAuthority("ROLE_USER")));
        String headerJson = new String(Base64.getUrlDecoder().decode(token.split("\\.")[0]), StandardCharsets.UTF_8);
        Map<String, Object> header = new ObjectMapper().readValue(headerJson, Map.class);
        assertThat(header.get("kid")).isEqualTo("rsa-pem-kid-99");

        AuthController<?, ?, ?> controller = new AuthController(
                jwtService,
                mock(AuthenticationManager.class),
                mock(RefreshTokenService.class),
                props,
                mock(TokenBlocklist.class),
                mock(Publisher.class),
                mock(UserService.class),
                null
        );
        ResponseEntity<Map<String, Object>> jwksResponse = controller.jwks();
        assertThat(jwksResponse.getStatusCode().value()).isEqualTo(200);
        List<Map<String, Object>> keys = (List<Map<String, Object>>) jwksResponse.getBody().get("keys");
        assertThat(keys).hasSize(1);
        assertThat(keys.get(0).get("kid")).isEqualTo("rsa-pem-kid-99");
    }

    private static Object roundTrip(RedisSerializationContext.SerializationPair<Object> pair, Object value) {
        ByteBuffer serialized = pair.write(value);
        return pair.read(serialized);
    }

    private static KeyPair generateRsaKeyPair(int bits) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(bits);
        return gen.generateKeyPair();
    }

    private static String toPem(String type, byte[] der) {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8)).encodeToString(der);
        return "-----BEGIN " + type + "-----\n" + b64 + "\n-----END " + type + "-----";
    }
}
