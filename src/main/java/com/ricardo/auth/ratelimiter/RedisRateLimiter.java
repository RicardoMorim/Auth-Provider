package com.ricardo.auth.ratelimiter;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.RateLimiter;
import com.ricardo.auth.helper.LogSanitizer;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.Cursor;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.ScanOptions;
import org.springframework.data.redis.core.script.DefaultRedisScript;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Redis-backed {@link RateLimiter} using an atomic Lua {@code INCR}/{@code PEXPIRE} script,
 * per-instance key prefixes, non-blocking cursor {@code SCAN} cleanup, sanitized logging,
 * and configurable fail-open vs fail-closed error handling.
 * Bean creation is managed in {@link com.ricardo.auth.autoconfig.AuthAutoConfiguration}.
 */
@Slf4j
public class RedisRateLimiter implements RateLimiter {

    private static final String DEFAULT_RATE_LIMIT_KEY_PREFIX = "ricardo:auth:rate-limit:";
    private static final int SCAN_BATCH_SIZE = 500;

    private static final DefaultRedisScript<Long> ATOMIC_INCR_SCRIPT = createAtomicIncrScript();

    private final RedisTemplate<String, String> redisTemplate;
    private final String keyPrefix;
    @Getter
    private final AtomicInteger maxRequests;
    @Getter
    private final AtomicLong windowMillis;
    private final boolean enabled;
    private final boolean failClosed;

    /**
     * Instantiates a new Redis rate limiter with the default key prefix.
     *
     * @param redisTemplate the redis template
     * @param properties    the properties
     */
    public RedisRateLimiter(RedisTemplate<String, String> redisTemplate,
                            AuthProperties properties) {
        this(redisTemplate, properties, DEFAULT_RATE_LIMIT_KEY_PREFIX);
    }

    /**
     * Instantiates a new Redis rate limiter with an explicit per-instance key prefix.
     *
     * @param redisTemplate the redis template
     * @param properties    the properties
     * @param keyPrefix     the Redis key prefix isolating this limiter's namespace
     */
    public RedisRateLimiter(RedisTemplate<String, String> redisTemplate,
                            AuthProperties properties,
                            String keyPrefix) {
        this.redisTemplate = redisTemplate;
        this.keyPrefix = (keyPrefix != null && !keyPrefix.isBlank()) ? keyPrefix : DEFAULT_RATE_LIMIT_KEY_PREFIX;
        this.maxRequests = new AtomicInteger(properties.getRateLimiter().getMaxRequests());
        this.windowMillis = new AtomicLong(properties.getRateLimiter().getTimeWindowMs());
        this.enabled = properties.getRateLimiter().isEnabled();
        this.failClosed = properties.getRateLimiter().isFailClosed();
    }

    private static DefaultRedisScript<Long> createAtomicIncrScript() {
        DefaultRedisScript<Long> script = new DefaultRedisScript<>();
        script.setResultType(Long.class);
        script.setScriptText("""
                local current = redis.call('INCR', KEYS[1])
                if current == 1 then
                    redis.call('PEXPIRE', KEYS[1], ARGV[1])
                elseif redis.call('PTTL', KEYS[1]) == -1 then
                    redis.call('PEXPIRE', KEYS[1], ARGV[1])
                end
                return current
                """);
        return script;
    }

    @Override
    public void changeSettings(int maxRequests, long windowMillis) {
        if (maxRequests <= 0) {
            throw new IllegalArgumentException("maxRequests must be positive");
        }
        if (windowMillis <= 0) {
            throw new IllegalArgumentException("windowMillis must be positive");
        }
        this.maxRequests.set(maxRequests);
        this.windowMillis.set(windowMillis);
    }

    private String createRedisKey(String key) {
        return keyPrefix + key;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    @Override
    public boolean allowRequest(String key) {
        if (key == null || key.isEmpty()) {
            throw new IllegalArgumentException("Key cannot be null or empty");
        }

        if (!enabled) {
            return true;
        }

        try {
            String redisKey = createRedisKey(key);
            Long currentCount = redisTemplate.execute(
                    ATOMIC_INCR_SCRIPT,
                    Collections.singletonList(redisKey),
                    String.valueOf(windowMillis.get())
            );

            return currentCount != null && currentCount <= maxRequests.get();

        } catch (Exception e) {
            log.error("Redis rate limiter error for key '{}': {}", LogSanitizer.sanitize(key), LogSanitizer.sanitize(e.getMessage()));
            if (failClosed) {
                log.warn("Redis unavailable at {}; denying request (fail-closed mode)", Instant.now());
                return false;
            }
            log.warn("Redis unavailable at {}; allowing request (fail-open mode)", Instant.now());
            return true;
        }
    }

    @Override
    public void clearAll() {
        try {
            redisTemplate.execute((RedisCallback<Void>) connection -> {
                ScanOptions options = ScanOptions.scanOptions()
                        .match(keyPrefix + "*")
                        .count(SCAN_BATCH_SIZE)
                        .build();

                long totalDeleted = 0;
                List<byte[]> batch = new ArrayList<>(SCAN_BATCH_SIZE);
                try (Cursor<byte[]> cursor = connection.keyCommands().scan(options)) {
                    while (cursor.hasNext()) {
                        batch.add(cursor.next());
                        if (batch.size() >= SCAN_BATCH_SIZE) {
                            connection.keyCommands().del(batch.toArray(new byte[0][]));
                            totalDeleted += batch.size();
                            batch.clear();
                        }
                    }
                    if (!batch.isEmpty()) {
                        connection.keyCommands().del(batch.toArray(new byte[0][]));
                        totalDeleted += batch.size();
                    }
                }
                log.info("Cleared {} rate limit keys from Redis with prefix '{}'", totalDeleted, keyPrefix);
                return null;
            });
        } catch (Exception e) {
            log.error("Error clearing rate limiting data from Redis: {}", LogSanitizer.sanitize(e.getMessage()));
        }
    }
}
