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

package org.rundeck.oidc.health

import groovy.transform.CompileStatic
import groovy.util.logging.Slf4j
import org.rundeck.oidc.config.OidcConfiguration
import org.springframework.boot.actuate.health.Health
import org.springframework.boot.actuate.health.HealthIndicator
import org.springframework.boot.actuate.health.Status
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository

import java.time.Clock
import java.util.function.Function

/**
 * Reports reachability of the configured OpenID Providers without ever endangering Rundeck's own
 * availability.
 *
 * <p>Each configured provider is probed on its JWKS endpoint (known from the startup discovery
 * metadata) with short timeouts; results are cached for a bounded interval so health polling
 * cannot pressure the IdP. The indicator reports {@code UP} when every provider is reachable
 * and {@code DEGRADED} otherwise: a temporarily unavailable IdP denies <em>new</em> logins by
 * itself (the authorization redirect and token exchange fail closed at the provider), while
 * existing valid sessions keep working.</p>
 *
 * <p><strong>Liveness/readiness isolation.</strong> The indicator never reports {@code DOWN} or
 * {@code OUT_OF_SERVICE}, and the custom {@code DEGRADED} status is deliberately outside the
 * default status order, so an IdP-only outage cannot flip the aggregate application health,
 * trigger restart loops, or take Rundeck out of a load balancer. Operators must not add this
 * indicator to {@code management.endpoint.health.group.liveness} or {@code ...readiness}.</p>
 */
@Slf4j
@CompileStatic
class OidcHealthIndicator implements HealthIndicator {

    /** Custom status for a reachable-Rundeck/unreachable-IdP state; never DOWN. */
    static final Status DEGRADED = new Status('DEGRADED')

    static final int DEFAULT_PROBE_TIMEOUT_MILLIS = 2000
    static final long DEFAULT_CACHE_TTL_MILLIS = 30_000L
    private static final int MAXIMUM_RESPONSE_BYTES = 1024

    private final OidcConfiguration configuration
    private final ClientRegistrationRepository clientRegistrationRepository
    private final Function<String, Boolean> probe
    private final Clock clock
    private final long cacheTtlMillis
    private final Map<String, CachedProbe> probeCache = new HashMap<>()

    /**
     * The default probing indicator: JWKS endpoints over plain HTTP(S) GET with short timeouts.
     *
     * @param configuration validated OIDC configuration listing the providers
     * @param clientRegistrationRepository the registrations carrying the discovered JWKS URIs
     */
    OidcHealthIndicator(
            final OidcConfiguration configuration,
            final ClientRegistrationRepository clientRegistrationRepository
    ) {
        this(configuration, clientRegistrationRepository,
                OidcHealthIndicator.&defaultProbe as Function<String, Boolean>,
                Clock.systemUTC(), DEFAULT_CACHE_TTL_MILLIS)
    }

    OidcHealthIndicator(
            final OidcConfiguration configuration,
            final ClientRegistrationRepository clientRegistrationRepository,
            final Function<String, Boolean> probe,
            final Clock clock,
            final long cacheTtlMillis
    ) {
        this.configuration = Objects.requireNonNull(configuration, 'configuration')
        this.clientRegistrationRepository = Objects.requireNonNull(
                clientRegistrationRepository, 'clientRegistrationRepository')
        this.probe = Objects.requireNonNull(probe, 'probe')
        this.clock = Objects.requireNonNull(clock, 'clock')
        if (cacheTtlMillis < 0) {
            throw new IllegalArgumentException('cacheTtlMillis must not be negative')
        }
        this.cacheTtlMillis = cacheTtlMillis
    }

    @Override
    Health health() {
        final Map<String, String> providerStates = new LinkedHashMap<>()
        boolean allReachable = true
        for (String registrationId : configuration.providers.keySet()) {
            final boolean reachable = probeProvider(registrationId)
            providerStates.put(registrationId, reachable ? 'up' : 'down')
            allReachable = allReachable && reachable
        }
        final Health.Builder builder = allReachable ? Health.up() : Health.status(DEGRADED)
        return builder.withDetail('providers', providerStates).build()
    }

    private boolean probeProvider(final String registrationId) {
        final ClientRegistration registration =
                clientRegistrationRepository.findByRegistrationId(registrationId)
        if (registration == null) {
            return false
        }
        final String jwksUri = registration.providerDetails.jwkSetUri
        if (jwksUri == null || jwksUri.trim().isEmpty()) {
            return false
        }
        synchronized (probeCache) {
            final CachedProbe cached = probeCache.get(registrationId)
            final long now = clock.millis()
            if (cached != null && cached.expiresAt > now) {
                return cached.reachable
            }
            final boolean reachable = probeSafely(jwksUri)
            probeCache.put(registrationId, new CachedProbe(reachable, now + cacheTtlMillis))
            return reachable
        }
    }

    private boolean probeSafely(final String jwksUri) {
        try {
            return Boolean.TRUE == probe.apply(jwksUri)
        } catch (RuntimeException exception) {
            log.debug('OIDC health probe failed for JWKS endpoint: {}', exception.toString())
            return false
        }
    }

    /**
     * Default reachability probe: a GET with short connect/read timeouts, no redirect following
     * and a bounded response read; any 2xx/3xx status counts as reachable.
     *
     * @param url the absolute JWKS endpoint URL
     * @return {@code true} when the endpoint answered within the timeouts
     */
    static boolean defaultProbe(final String url) {
        HttpURLConnection connection = null
        try {
            connection = (HttpURLConnection) new URI(url).toURL().openConnection()
            connection.setConnectTimeout(DEFAULT_PROBE_TIMEOUT_MILLIS)
            connection.setReadTimeout(DEFAULT_PROBE_TIMEOUT_MILLIS)
            connection.setRequestMethod('GET')
            connection.setInstanceFollowRedirects(false)
            final int status = connection.getResponseCode()
            drainBounded(connection)
            return status >= 200 && status < 400
        } catch (IOException | URISyntaxException | IllegalArgumentException ignored) {
            return false
        } finally {
            connection?.disconnect()
        }
    }

    private static void drainBounded(final HttpURLConnection connection) {
        try {
            final InputStream stream = connection.responseCode < 400
                    ? connection.inputStream
                    : connection.errorStream
            if (stream == null) {
                return
            }
            final byte[] buffer = new byte[512]
            int total = 0
            int read
            while (total < MAXIMUM_RESPONSE_BYTES && (read = stream.read(buffer)) != -1) {
                total += read
            }
            stream.close()
        } catch (IOException ignored) {
            // The probe only needs the status code; draining failures are irrelevant.
        }
    }

    @CompileStatic
    private static final class CachedProbe {
        private final boolean reachable
        private final long expiresAt

        CachedProbe(final boolean reachable, final long expiresAt) {
            this.reachable = reachable
            this.expiresAt = expiresAt
        }
    }
}
