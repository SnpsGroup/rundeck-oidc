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

import groovy.transform.CompileStatic
import groovy.util.logging.Slf4j
import io.micrometer.core.instrument.Counter
import io.micrometer.core.instrument.Gauge
import io.micrometer.core.instrument.MeterRegistry
import io.micrometer.core.instrument.Timer
import org.rundeck.oidc.session.OidcSessionIndex

import java.time.Duration

/**
 * Low-cardinality Micrometer instrumentation of the native OIDC module.
 *
 * <p>Metric names follow the plan contract exactly:</p>
 * <ul>
 *   <li>{@code rundeck.oidc.login} — counter tagged {@code outcome} (success|failure) and
 *       {@code reason} ({@code none} on success, a bounded failure code otherwise);</li>
 *   <li>{@code rundeck.oidc.mapping.denied} — counter tagged {@code reason};</li>
 *   <li>{@code rundeck.oidc.logout} — counter tagged {@code mode} (local|rp|backchannel) and
 *       {@code outcome} (success|rejected);</li>
 *   <li>{@code rundeck.oidc.jwks_refresh} — counter tagged {@code outcome} (success|error) for
 *       JWK source resolutions; the remote JWK set is fetched inside a resolution when the
 *       requested key id is not cached or the cache is stale;</li>
 *   <li>{@code rundeck.oidc.token.exchange.latency} — timer over the authorization-code token
 *       exchange round-trip;</li>
 *   <li>{@code rundeck.oidc.active.sessions} — gauge backed by the OIDC session index.</li>
 * </ul>
 *
 * <p>Users, subjects and groups are never used as tags. Every tag value is validated against a
 * bounded allow-list and coerced to {@code unknown} when it does not match, so no caller — even
 * a compromised one — can grow the label space.</p>
 */
@Slf4j
@CompileStatic
class OidcMetrics {

    static final String LOGIN_METRIC = 'rundeck.oidc.login'
    static final String MAPPING_DENIED_METRIC = 'rundeck.oidc.mapping.denied'
    static final String LOGOUT_METRIC = 'rundeck.oidc.logout'
    static final String JWKS_REFRESH_METRIC = 'rundeck.oidc.jwks_refresh'
    static final String TOKEN_EXCHANGE_LATENCY_METRIC = 'rundeck.oidc.token.exchange.latency'
    static final String ACTIVE_SESSIONS_METRIC = 'rundeck.oidc.active.sessions'

    static final String REASON_NONE = 'none'
    static final String UNKNOWN = 'unknown'

    private static final Set<String> LOGIN_OUTCOMES = bounded('success', 'failure')
    private static final Set<String> LOGIN_REASONS = bounded(
            REASON_NONE,
            'invalid_state',
            'authorization_request_not_found',
            'invalid_nonce',
            'invalid_id_token',
            'invalid_token_response',
            'invalid_request',
            'unknown_registration',
            'access_denied',
            'no_mapped_role',
            'invalid_groups',
            'too_many_groups',
            'invalid_group_name',
            'missing_subject',
            'missing_issuer'
    )
    private static final Set<String> LOGOUT_MODES = bounded('local', 'rp', 'backchannel')
    private static final Set<String> LOGOUT_OUTCOMES = bounded('success', 'rejected')
    private static final Set<String> JWKS_OUTCOMES = bounded('success', 'error')

    private final MeterRegistry registry
    private final boolean noop

    /**
     * Instruments the module against the application meter registry and binds the active OIDC
     * session gauge to the session index.
     *
     * @param registry the application meter registry
     * @param sessionIndex the OIDC session index backing the active-session gauge
     */
    OidcMetrics(final MeterRegistry registry, final OidcSessionIndex sessionIndex) {
        this.registry = Objects.requireNonNull(registry, 'registry')
        this.noop = false
        if (sessionIndex != null) {
            Gauge.builder(ACTIVE_SESSIONS_METRIC, sessionIndex) { OidcSessionIndex index ->
                (double) index.size()
            }.description('Active OIDC sessions tracked by this node')
                    .register(registry)
        }
    }

    private OidcMetrics() {
        this.registry = null
        this.noop = true
    }

    /**
     * A metrics sink that discards every observation; used when no meter registry is available
     * or by components constructed outside the enabled OIDC wiring.
     *
     * @return the no-op metrics instance
     */
    static OidcMetrics noop() {
        return new OidcMetrics()
    }

    /**
     * @return {@code true} when this instance discards every observation
     */
    boolean isNoop() {
        return noop
    }

    /**
     * Counts a completed login attempt.
     *
     * @param outcome {@code success} or {@code failure}
     * @param reason {@code none} on success, otherwise a bounded failure reason code
     */
    void recordLogin(final String outcome, final String reason) {
        if (noop) {
            return
        }
        Counter.builder(LOGIN_METRIC)
                .tag('outcome', allow(LOGIN_OUTCOMES, outcome))
                .tag('reason', allow(LOGIN_REASONS, reason))
                .description('OIDC login attempts by outcome and bounded reason')
                .register(registry)
                .increment()
    }

    /**
     * Counts a role-mapping denial (hostile group claim or no mapped role).
     *
     * @param reason the bounded denial reason code
     */
    void recordMappingDenied(final String reason) {
        if (noop) {
            return
        }
        Counter.builder(MAPPING_DENIED_METRIC)
                .tag('reason', allow(LOGIN_REASONS, reason))
                .description('OIDC role-mapping denials by bounded reason')
                .register(registry)
                .increment()
    }

    /**
     * Counts a logout decision.
     *
     * @param mode {@code local}, {@code rp} or {@code backchannel}
     * @param outcome {@code success} or {@code rejected}
     */
    void recordLogout(final String mode, final String outcome) {
        if (noop) {
            return
        }
        Counter.builder(LOGOUT_METRIC)
                .tag('mode', allow(LOGOUT_MODES, mode))
                .tag('outcome', allow(LOGOUT_OUTCOMES, outcome))
                .description('OIDC logouts by mode and outcome')
                .register(registry)
                .increment()
    }

    /**
     * Counts a JWK source resolution (remote fetch or cached lookup of the provider key set).
     *
     * @param outcome {@code success} or {@code error}
     */
    void recordJwksRefresh(final String outcome) {
        if (noop) {
            return
        }
        Counter.builder(JWKS_REFRESH_METRIC)
                .tag('outcome', allow(JWKS_OUTCOMES, outcome))
                .description('OIDC JWK set resolutions by outcome')
                .register(registry)
                .increment()
    }

    /**
     * Records the duration of an authorization-code token exchange round-trip, regardless of
     * its outcome; failures additionally surface in the login counter.
     *
     * @param duration the observed round-trip duration
     */
    void recordTokenExchange(final Duration duration) {
        if (noop || duration == null) {
            return
        }
        Timer.builder(TOKEN_EXCHANGE_LATENCY_METRIC)
                .description('OIDC authorization-code token exchange latency')
                .register(registry)
                .record(duration)
    }

    private static String allow(final Set<String> allowed, final String value) {
        return value != null && allowed.contains(value) ? value : UNKNOWN
    }

    private static Set<String> bounded(final String... values) {
        final Set<String> set = new LinkedHashSet<>()
        set.add(UNKNOWN)
        for (String value : values) {
            set.add(value)
        }
        Collections.unmodifiableSet(set)
    }
}
