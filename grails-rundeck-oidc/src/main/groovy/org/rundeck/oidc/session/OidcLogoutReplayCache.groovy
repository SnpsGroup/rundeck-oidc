/*
 * Copyright 2026 SnpsGroup
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.rundeck.oidc.session

import groovy.transform.CompileStatic
import org.rundeck.oidc.config.OidcConfiguration

import java.time.Clock
import java.util.concurrent.locks.ReentrantLock

/**
 * Bounded replay protection for back-channel logout tokens.
 *
 * <p>Every accepted logout token must carry a unique {@code jti}; the cache records consumed
 * identifiers atomically <em>before</em> any session is invalidated, so a captured or
 * re-delivered token cannot repeat the invalidation. Entries expire after
 * {@code logout.replayCacheTtlSeconds}, which only needs to cover the logout token validity
 * window plus IdP retry behaviour.</p>
 *
 * <p>The cache is bounded by TTL and by {@code logout.replayCacheMaximumEntries}. When it is
 * saturated and nothing expired can be evicted, {@link #tryConsume(String)} fails closed: the
 * token is rejected instead of admitting an unbounded identifier.</p>
 */
@CompileStatic
final class OidcLogoutReplayCache {

    private final Clock clock
    private final long ttlMillis
    private final int maximumEntries
    private final ReentrantLock lock = new ReentrantLock()
    private final LinkedHashMap<String, Long> consumedJtis = new LinkedHashMap<>()

    OidcLogoutReplayCache(final OidcConfiguration configuration) {
        this(Clock.systemUTC(), configuration.logoutReplayCacheTtlSeconds, configuration.logoutReplayCacheMaximumEntries)
    }

    OidcLogoutReplayCache(final Clock clock, final int ttlSeconds, final int maximumEntries) {
        this.clock = Objects.requireNonNull(clock, 'clock')
        if (ttlSeconds <= 0) {
            throw new IllegalArgumentException('ttlSeconds must be positive')
        }
        if (maximumEntries <= 0) {
            throw new IllegalArgumentException('maximumEntries must be positive')
        }
        this.ttlMillis = ttlSeconds * 1000L
        this.maximumEntries = maximumEntries
    }

    /**
     * Consumes a logout token identifier atomically.
     *
     * @param jti the unique token identifier, must not be null or empty
     * @return {@code true} only for the first presentation of the identifier within the TTL;
     *         {@code false} for replays and when the cache is saturated (fail closed)
     */
    boolean tryConsume(final String jti) {
        if (jti == null || jti.isEmpty()) {
            return false
        }
        lock.lock()
        try {
            final long now = clock.millis()
            final Long existingExpiry = consumedJtis.get(jti)
            if (existingExpiry != null && now < existingExpiry) {
                return false
            }
            evictExpired(now)
            if (!consumedJtis.containsKey(jti) && consumedJtis.size() >= maximumEntries) {
                // Saturated and nothing expired: fail closed rather than evicting a live entry,
                // because evicting live entries would reopen the replay window.
                return false
            }
            consumedJtis.put(jti, now + ttlMillis)
            return true
        } finally {
            lock.unlock()
        }
    }

    /**
     * The number of identifiers currently retained (including expired entries not yet evicted).
     *
     * @return retained identifier count
     */
    int size() {
        lock.lock()
        try {
            return consumedJtis.size()
        } finally {
            lock.unlock()
        }
    }

    private void evictExpired(final long now) {
        final Iterator<Map.Entry<String, Long>> iterator = consumedJtis.entrySet().iterator()
        while (iterator.hasNext()) {
            if (now >= iterator.next().value) {
                iterator.remove()
            }
        }
    }
}
