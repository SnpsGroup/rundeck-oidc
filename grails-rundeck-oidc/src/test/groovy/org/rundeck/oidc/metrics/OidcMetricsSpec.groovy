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

package org.rundeck.oidc.metrics

import io.micrometer.core.instrument.Counter
import io.micrometer.core.instrument.Timer
import io.micrometer.core.instrument.simple.SimpleMeterRegistry
import org.rundeck.oidc.session.OidcSessionIndex
import spock.lang.Specification
import spock.lang.Subject

import java.time.Duration
import java.util.concurrent.TimeUnit

@Subject(OidcMetrics)
class OidcMetricsSpec extends Specification {

    private SimpleMeterRegistry registry = new SimpleMeterRegistry()
    private OidcSessionIndex sessionIndex = new OidcSessionIndex()
    private OidcMetrics metrics = new OidcMetrics(registry, sessionIndex)

    def "the active session gauge follows the session index"() {
        when:
        sessionIndex.register('session-1', 'oidc:one', null, 'keycloak')
        sessionIndex.register('session-2', 'oidc:two', null, 'keycloak')

        then:
        registry.get(OidcMetrics.ACTIVE_SESSIONS_METRIC).gauge().value() == 2.0d

        when:
        sessionIndex.remove('session-1')

        then:
        registry.get(OidcMetrics.ACTIVE_SESSIONS_METRIC).gauge().value() == 1.0d
    }

    def "login attempts are counted by outcome and bounded reason"() {
        when:
        metrics.recordLogin('success', OidcMetrics.REASON_NONE)
        metrics.recordLogin('failure', 'no_mapped_role')
        metrics.recordLogin('failure', 'no_mapped_role')

        then:
        counter(OidcMetrics.LOGIN_METRIC, 'outcome', 'success', 'reason', 'none') == 1.0d
        counter(OidcMetrics.LOGIN_METRIC, 'outcome', 'failure', 'reason', 'no_mapped_role') == 2.0d
    }

    def "out-of-vocabulary tag values are coerced to unknown"() {
        when: 'a hostile or unknown reason/outcome reaches the metrics boundary'
        metrics.recordLogin('failure', '"><script>alert(1)</script>')
        metrics.recordLogin('exploded', OidcMetrics.REASON_NONE)
        metrics.recordLogout('frontend', 'success')
        metrics.recordJwksRefresh('sometimes')

        then: 'the label space stays bounded'
        counter(OidcMetrics.LOGIN_METRIC, 'outcome', 'failure', 'reason', 'unknown') == 1.0d
        counter(OidcMetrics.LOGIN_METRIC, 'outcome', 'unknown', 'reason', 'none') == 1.0d
        counter(OidcMetrics.LOGOUT_METRIC, 'mode', 'unknown', 'outcome', 'success') == 1.0d
        counter(OidcMetrics.JWKS_REFRESH_METRIC, 'outcome', 'unknown') == 1.0d
    }

    def "mapping denials are counted by reason"() {
        when:
        metrics.recordMappingDenied('too_many_groups')
        metrics.recordMappingDenied('no_mapped_role')
        metrics.recordMappingDenied('too_many_groups')

        then:
        counter(OidcMetrics.MAPPING_DENIED_METRIC, 'reason', 'too_many_groups') == 2.0d
        counter(OidcMetrics.MAPPING_DENIED_METRIC, 'reason', 'no_mapped_role') == 1.0d
    }

    def "logouts are counted by mode and outcome"() {
        when:
        metrics.recordLogout('local', 'success')
        metrics.recordLogout('rp', 'success')
        metrics.recordLogout('backchannel', 'success')
        metrics.recordLogout('backchannel', 'rejected')

        then:
        counter(OidcMetrics.LOGOUT_METRIC, 'mode', 'local', 'outcome', 'success') == 1.0d
        counter(OidcMetrics.LOGOUT_METRIC, 'mode', 'rp', 'outcome', 'success') == 1.0d
        counter(OidcMetrics.LOGOUT_METRIC, 'mode', 'backchannel', 'outcome', 'success') == 1.0d
        counter(OidcMetrics.LOGOUT_METRIC, 'mode', 'backchannel', 'outcome', 'rejected') == 1.0d
    }

    def "JWK refresh outcomes are counted"() {
        when:
        metrics.recordJwksRefresh('success')
        metrics.recordJwksRefresh('error')

        then:
        counter(OidcMetrics.JWKS_REFRESH_METRIC, 'outcome', 'success') == 1.0d
        counter(OidcMetrics.JWKS_REFRESH_METRIC, 'outcome', 'error') == 1.0d
    }

    def "token exchange latency is timed regardless of outcome"() {
        when:
        metrics.recordTokenExchange(Duration.ofMillis(150))
        metrics.recordTokenExchange(Duration.ofMillis(50))

        then:
        Timer timer = registry.get(OidcMetrics.TOKEN_EXCHANGE_LATENCY_METRIC).timer()
        timer.count() == 2L
        timer.totalTime(TimeUnit.SECONDS) >= 0.2d
    }

    def "the no-op instance discards every observation without touching a registry"() {
        given:
        OidcMetrics noop = OidcMetrics.noop()

        when:
        noop.recordLogin('success', OidcMetrics.REASON_NONE)
        noop.recordMappingDenied('no_mapped_role')
        noop.recordLogout('rp', 'success')
        noop.recordJwksRefresh('error')
        noop.recordTokenExchange(Duration.ofMillis(10))

        then:
        noExceptionThrown()
        noop.noop
        !metrics.noop
    }

    def "a null duration is ignored"() {
        when:
        metrics.recordTokenExchange(null)

        then:
        noExceptionThrown()
        registry.find(OidcMetrics.TOKEN_EXCHANGE_LATENCY_METRIC).timer() == null
    }

    def "null tag values are coerced to unknown"() {
        when:
        metrics.recordLogin(null, null)
        metrics.recordLogout(null, null)
        metrics.recordMappingDenied(null)
        metrics.recordJwksRefresh(null)

        then:
        counter(OidcMetrics.LOGIN_METRIC, 'outcome', 'unknown', 'reason', 'unknown') == 1.0d
        counter(OidcMetrics.LOGOUT_METRIC, 'mode', 'unknown', 'outcome', 'unknown') == 1.0d
        counter(OidcMetrics.MAPPING_DENIED_METRIC, 'reason', 'unknown') == 1.0d
        counter(OidcMetrics.JWKS_REFRESH_METRIC, 'outcome', 'unknown') == 1.0d
    }

    private double counter(final String name, final String... tags) {
        Counter counter = registry.find(name).tags(tags).counter()
        counter == null ? 0.0d : counter.count()
    }
}
