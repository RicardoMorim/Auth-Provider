package com.ricardo.auth.blocklist;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for InMemoryTokenBlocklist.
 */
@SpringBootTest
@ActiveProfiles("test")
@TestPropertySource(properties = {
        "ricardo.auth.token-blocklist.type=memory",
        "ricardo.auth.jwt.access-token-expiration=1000"
})
class InMemoryTokenBlocklistTest {

    @Autowired
    private InMemoryTokenBlocklist blocklist;

    @Test
    void testBlocklistInitialization() {
        assertNotNull(blocklist);
        assertInstanceOf(InMemoryTokenBlocklist.class, blocklist);
    }

    @Test
    void testRevokeAndIsRevoked() {
        String token = "unique-revoke-token-" + java.util.UUID.randomUUID();
        assertFalse(blocklist.isRevoked(token));
        blocklist.revoke(token);
        assertTrue(blocklist.isRevoked(token));
    }

    @Test
    void testIsRevokedReturnsFalseForNonRevokedToken() {
        assertFalse(blocklist.isRevoked("notRevoked"));
    }

    @Test
    void testTokenExpires() throws InterruptedException {
        String token = "tokenExpire";
        blocklist.revoke(token, Duration.ofMillis(100));
        assertTrue(blocklist.isRevoked(token));
        Thread.sleep(150);
        assertFalse(blocklist.isRevoked(token));
    }

    @Test
    void testCleanupExpiredTokensRemovesExpired() throws InterruptedException {
        String token = "tokenCleanup";
        blocklist.revoke(token, Duration.ofMillis(100));
        Thread.sleep(150);
        blocklist.cleanupExpiredTokens();
        assertFalse(blocklist.isRevoked(token));
    }

    @Test
    void testNullAndEmptyToken() {
        assertThrows(IllegalArgumentException.class, () -> blocklist.revoke(null));
        assertThrows(IllegalArgumentException.class, () -> blocklist.revoke(""));
        assertThrows(IllegalArgumentException.class, () -> blocklist.isRevoked(null));
        assertThrows(IllegalArgumentException.class, () -> blocklist.isRevoked(""));
    }

    @Test
    void testRevokeSameTokenMultipleTimes() {
        String token = "dupToken";
        blocklist.revoke(token);
        blocklist.revoke(token);
        assertTrue(blocklist.isRevoked(token));
    }

    @Test
    void testIsRevokedWithExpiredToken() throws InterruptedException {
        String token = "expiredToken";
        blocklist.revoke(token, Duration.ofMillis(100));
        Thread.sleep(150);
        assertFalse(blocklist.isRevoked(token));
        assertFalse(blocklist.isRevoked(token));
    }

    @Test
    void testStressManyTokens() {
        for (int i = 0; i < 1000; i++) {
            String token = "token" + i;
            blocklist.revoke(token);
            assertTrue(blocklist.isRevoked(token));
        }
    }
}
