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

import spock.lang.Specification
import spock.lang.Subject

import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset

@Subject(OidcLogoutReplayCache)
class OidcLogoutReplayCacheSpec extends Specification {

    private Instant now = Instant.ofEpochMilli(1_000_000L)
    private MutableClock clock = new MutableClock(now)

    def "consumes a fresh jti exactly once"() {
        given:
        OidcLogoutReplayCache cache = new OidcLogoutReplayCache(clock, 600, 10)

        expect:
        cache.tryConsume('jti-1')
        !cache.tryConsume('jti-1')
        cache.tryConsume('jti-2')
        cache.size() == 2
    }

    def "rejects null and empty jti values"() {
        given:
        OidcLogoutReplayCache cache = new OidcLogoutReplayCache(clock, 600, 10)

        expect:
        !cache.tryConsume(null)
        !cache.tryConsume('')
        cache.size() == 0
    }

    def "allows reuse of a jti only after its TTL expired"() {
        given:
        OidcLogoutReplayCache cache = new OidcLogoutReplayCache(clock, 600, 10)

        when:
        boolean first = cache.tryConsume('jti-1')
        clock.advance(Duration.ofSeconds(599))
        boolean withinTtl = cache.tryConsume('jti-1')

        then:
        first
        !withinTtl

        when: 'the TTL elapses'
        clock.advance(Duration.ofSeconds(2))

        then: 'the identifier is treated as new again (the token itself would be rejected by iat policy)'
        cache.tryConsume('jti-1')
    }

    def "fails closed when saturated with live entries"() {
        given:
        OidcLogoutReplayCache cache = new OidcLogoutReplayCache(clock, 600, 3)
        cache.tryConsume('jti-1')
        cache.tryConsume('jti-2')
        cache.tryConsume('jti-3')

        expect: 'a new jti is rejected while the cache is full of live entries'
        !cache.tryConsume('jti-4')
        cache.size() == 3

        and: 'known entries stay protected against replay'
        !cache.tryConsume('jti-1')
    }

    def "evicts expired entries and admits new ones again"() {
        given:
        OidcLogoutReplayCache cache = new OidcLogoutReplayCache(clock, 600, 3)
        cache.tryConsume('jti-1')
        cache.tryConsume('jti-2')
        cache.tryConsume('jti-3')

        when: 'all entries expire'
        clock.advance(Duration.ofSeconds(601))

        then:
        cache.tryConsume('jti-4')
        cache.size() == 1
    }

    def "repeated consumption stays atomic across interleaved identifiers"() {
        given:
        OidcLogoutReplayCache cache = new OidcLogoutReplayCache(clock, 600, 500)
        List<Boolean> results = Collections.synchronizedList(new ArrayList<Boolean>())

        when:
        List<Thread> threads = (1..8).collect { int thread ->
            Thread.start {
                for (int i = 0; i < 50; i++) {
                    results.add(cache.tryConsume("shared-jti"))
                    results.add(cache.tryConsume("jti-${thread}-${i}".toString()))
                }
            }
        }
        threads*.join()

        then: 'exactly one thread consumes the shared identifier'
        results.count { it } == 8 * 50 + 1
    }

    def "rejects invalid constructor arguments"() {
        when:
        new OidcLogoutReplayCache(clock, ttlSeconds, maximumEntries)

        then:
        thrown(IllegalArgumentException)

        where:
        ttlSeconds | maximumEntries
        0          | 10
        -5         | 10
        600        | 0
        600        | -1
    }

    private static final class MutableClock extends Clock {
        private Instant current

        MutableClock(final Instant initial) {
            this.current = initial
        }

        void advance(final Duration duration) {
            current = current.plus(duration)
        }

        @Override
        ZoneOffset getZone() {
            ZoneOffset.UTC
        }

        @Override
        Clock withZone(final java.time.ZoneId zone) {
            this
        }

        @Override
        Instant instant() {
            current
        }
    }
}
