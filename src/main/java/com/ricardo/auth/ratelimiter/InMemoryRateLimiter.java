package com.ricardo.auth.ratelimiter;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.RateLimiter;
import org.springframework.scheduling.annotation.Scheduled;

import java.util.Comparator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Bounded, lock-striped in-memory sliding-window {@link RateLimiter}.
 * <p>
 * Uses per-key atomic {@link ConcurrentHashMap#compute} operations (avoiding any global write-lock stall)
 * and enforces a {@code maxEntries} bound with lazy expiration eviction so heap exhaustion cannot occur
 * even if Spring scheduling is disabled.
 * Bean creation is managed in {@link com.ricardo.auth.autoconfig.AuthAutoConfiguration}.
 */
public class InMemoryRateLimiter implements RateLimiter {

    private final AtomicInteger maxRequests;
    private final AtomicLong windowMillis;
    private final ConcurrentHashMap<String, RequestCounter> counters = new ConcurrentHashMap<>();
    private final boolean enabled;
    private final int maxEntries;

    /**
     * Instantiates a new In memory rate limiter.
     *
     * @param properties the properties
     */
    public InMemoryRateLimiter(AuthProperties properties) {
        this.maxRequests = new AtomicInteger();
        this.windowMillis = new AtomicLong();
        this.maxRequests.set(properties.getRateLimiter().getMaxRequests());
        this.windowMillis.set(properties.getRateLimiter().getTimeWindowMs());
        if (maxRequests.get() <= 0) {
            throw new IllegalArgumentException("maxRequests must be positive");
        }
        if (windowMillis.get() <= 0) {
            throw new IllegalArgumentException("windowMillis must be positive");
        }
        this.enabled = properties.getRateLimiter().isEnabled();
        this.maxEntries = Math.max(100, properties.getRateLimiter().getMaxEntries());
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

        long currentTime = System.currentTimeMillis();
        evictIfNeeded(currentTime);

        AtomicBoolean allowed = new AtomicBoolean(false);
        counters.compute(key, (k, counter) -> {
            RequestCounter active = (counter != null) ? counter : new RequestCounter();
            active.cleanup(currentTime);
            if (active.getCount() < maxRequests.get()) {
                active.increment(currentTime);
                allowed.set(true);
            }
            return active;
        });

        return allowed.get();
    }

    /**
     * Cleanup old entries without taking a global lock.
     */
    @Scheduled(fixedRateString = "${ricardo.auth.rate-limiter.cleanup-interval:60000}")
    public void cleanupOldEntries() {
        long cutoff = System.currentTimeMillis() - windowMillis.get();
        counters.entrySet().removeIf(entry -> entry.getValue().getLastAccess() < cutoff);
    }

    @Override
    public void clearAll() {
        counters.clear();
    }

    private void evictIfNeeded(long currentTime) {
        if (counters.size() < maxEntries) {
            return;
        }
        long cutoff = currentTime - windowMillis.get();
        counters.entrySet().removeIf(entry -> entry.getValue().getLastAccess() < cutoff);

        if (counters.size() >= maxEntries) {
            int toRemove = Math.max(1, counters.size() - maxEntries + (maxEntries / 10));
            counters.entrySet().stream()
                    .sorted(Comparator.comparingLong(entry -> entry.getValue().getLastAccess()))
                    .limit(toRemove)
                    .map(Map.Entry::getKey)
                    .forEach(counters::remove);
        }
    }

    private class RequestCounter {
        private final ConcurrentHashMap<Long, AtomicInteger> timestamps = new ConcurrentHashMap<>();
        private volatile long lastAccess = System.currentTimeMillis();

        void cleanup(long currentTime) {
            long cutoff = currentTime - windowMillis.get();
            timestamps.keySet().removeIf(timestamp -> timestamp < cutoff);
        }

        int getCount() {
            return timestamps.values().stream()
                    .mapToInt(AtomicInteger::get)
                    .sum();
        }

        void increment(long currentTime) {
            long bucket = (currentTime / 1000) * 1000;
            timestamps.computeIfAbsent(bucket, k -> new AtomicInteger())
                    .incrementAndGet();
            lastAccess = currentTime;
        }

        long getLastAccess() {
            return lastAccess;
        }
    }
}
