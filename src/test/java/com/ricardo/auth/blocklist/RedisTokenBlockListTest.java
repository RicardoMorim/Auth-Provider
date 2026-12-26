package com.ricardo.auth.blocklist;

import com.ricardo.auth.core.TokenBlocklist;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.RedisSystemException;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The type Redis token block list test.
 */
@SpringBootTest
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = {
        "ricardo.auth.rate-limiter.type=redis",
        "ricardo.auth.token-blocklist.type=redis",
        "ricardo.auth.token-blocklist.enabled=true",
        "ricardo.auth.jwt.access-token-expiration=1000"
})
@ActiveProfiles("test")
class RedisTokenBlockListTest {

    @Container
    static final GenericContainer<?> redis = new GenericContainer<>("redis:7-alpine")
            .withExposedPorts(6379);

    @DynamicPropertySource
    static void configureRedis(DynamicPropertyRegistry registry) {
        registry.add("ricardo.auth.redis.host", redis::getHost);
        registry.add("ricardo.auth.redis.port", () -> redis.getMappedPort(6379));
        registry.add("spring.data.redis.host", redis::getHost);
        registry.add("spring.data.redis.port", () -> redis.getMappedPort(6379));
    }
    private final long ttlMillis = 1000L;
    @Autowired
    private RedisTemplate<String, String> redisTemplate;

    @Autowired
    @Qualifier("RedisTokenBlocklist")
    private TokenBlocklist blockList;

    /**
     * Clean redis.
     */
    @BeforeEach
    void cleanRedis() {
        assertNotNull(redisTemplate.getConnectionFactory());
        redisTemplate.getConnectionFactory().getConnection().flushDb();
    }

    /**
     * Test block list initialization.
     */
    @Test
    void testBlockListInitialization() {
        assertNotNull(blockList);
        assertInstanceOf(RedisTokenBlockList.class, blockList);
    }

    /**
     * Test revoke calls redis set.
     */
    @Test
    void testRevokeCallsRedisSet() {
        String token = "token1";
        blockList.revoke(token);
        String redisKey = buildKey(token);
        assertTrue(redisTemplate.hasKey(redisKey));
    }

    /**
     * Test is revoked returns true if key exists.
     */
    @Test
    void testIsRevokedReturnsTrueIfKeyExists() {
        String token = "token2";
        blockList.revoke(token);
        assertTrue(blockList.isRevoked(token));
    }

    /**
     * Test is revoked returns false if key not exists.
     */
    @Test
    void testIsRevokedReturnsFalseIfKeyNotExists() {
        assertFalse(blockList.isRevoked("token3"));
    }

    /**
     * Test null and empty token.
     */
    @Test
    void testNullAndEmptyToken() {
        assertThrows(IllegalArgumentException.class, () -> blockList.revoke(null));
        assertThrows(IllegalArgumentException.class, () -> blockList.revoke(""));
        assertThrows(IllegalArgumentException.class, () -> blockList.isRevoked(null));
        assertThrows(IllegalArgumentException.class, () -> blockList.isRevoked(""));
    }

    /**
     * Test revoke same token multiple times.
     */
    @Test
    void testRevokeSameTokenMultipleTimes() {
        String token = "dupToken";
        blockList.revoke(token);
        blockList.revoke(token);
        String redisKey = buildKey(token);
        assertTrue(redisTemplate.hasKey(redisKey));
    }

    /**
     * Test zero and negative ttl.
     */
    @Test
    void testZeroAndNegativeTTL() {
        RedisTokenBlockList zeroTtlBlockList = new RedisTokenBlockList(redisTemplate, 0L);
        RedisTokenBlockList negTtlBlockList = new RedisTokenBlockList(redisTemplate, -100L);
        assertThrows(RedisSystemException.class, () -> zeroTtlBlockList.revoke("tokenZero"));
        assertThrows(RedisSystemException.class, () -> negTtlBlockList.revoke("tokenNeg"));
    }

    /**
     * Test token expires after ttl.
     *
     * @throws InterruptedException the interrupted exception
     */
    @Test
    void testTokenExpiresAfterTTL() throws InterruptedException {
        String token = "expireToken";

        // First revoke the token (add it to the blocklist)
        blockList.revoke(token);

        // Verify it's revoked
        assertTrue(blockList.isRevoked(token));

        // Wait for expiration
        Thread.sleep(ttlMillis + 1000);

        // After TTL expires, the token should no longer be in the blocklist
        assertFalse(blockList.isRevoked(token));
    }

    /**
     * Test very long token.
     */
    @Test
    void testVeryLongToken() {
        String token = "t".repeat(200);
        blockList.revoke(token);
        String redisKey = buildKey(token);
        assertTrue(redisTemplate.hasKey(redisKey));
        assertTrue(blockList.isRevoked(token));
    }

    /**
     * Test special char token.
     */
    @Test
    void testSpecialCharToken() {
        String token = "tok:!@#$_-çãõ";
        blockList.revoke(token);
        String redisKey = buildKey(token);
        assertTrue(redisTemplate.hasKey(redisKey));
        assertTrue(blockList.isRevoked(token));
    }

    /**
     * Test concurrency.
     *
     * @throws InterruptedException the interrupted exception
     */
    @Test
    void testConcurrency() throws InterruptedException {
        String token = "concurrentToken";
        int threads = 10;
        boolean[] results = new boolean[threads];
        Thread[] arr = new Thread[threads];
        for (int i = 0; i < threads; i++) {
            int idx = i;
            arr[i] = new Thread(() -> {
                blockList.revoke(token + idx);
                results[idx] = blockList.isRevoked(token + idx);
            });
        }
        for (Thread t : arr) t.start();
        for (Thread t : arr) t.join();
        for (boolean b : results) assertTrue(b);
    }

    private String buildKey(String token) {
        return "revoked:" + hashToken(token);
    }

    private String hashToken(String token) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(token.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 algorithm is not available", exception);
        }
    }
}
