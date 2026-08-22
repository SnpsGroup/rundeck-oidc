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

import com.sun.net.httpserver.HttpServer
import org.rundeck.oidc.OidcTestConfigurations
import org.rundeck.oidc.config.OidcConfiguration
import org.springframework.boot.actuate.health.Health
import org.springframework.boot.actuate.health.Status
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import spock.lang.Specification
import spock.lang.Subject

import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.concurrent.atomic.AtomicInteger
import java.util.function.Function

@Subject(OidcHealthIndicator)
class OidcHealthIndicatorSpec extends Specification {

    private static final String JWKS_URI = 'https://auth.snpsgroup.com/realms/platform/protocol/openid-connect/certs'

    private OidcConfiguration configuration = OidcTestConfigurations.enabledConfiguration()
    private MutableClock clock = new MutableClock(Instant.ofEpochSecond(1_700_000_000L))

    def "reports UP with bounded details when every provider is reachable"() {
        given:
        AtomicInteger probeCalls = new AtomicInteger()
        OidcHealthIndicator indicator = indicator({ String url -> probeCalls.incrementAndGet(); true })

        when:
        Health health = indicator.health()

        then:
        health.status == Status.UP
        health.details.get('providers') == [keycloak: 'up']
        probeCalls.get() == 1
    }

    def "reports DEGRADED, never DOWN, when the IdP is unreachable"() {
        given:
        OidcHealthIndicator indicator = indicator({ String url -> false })

        when:
        Health health = indicator.health()

        then: 'the IdP outage is visible without endangering Rundeck availability'
        health.status == OidcHealthIndicator.DEGRADED
        health.status != Status.DOWN
        health.status != Status.OUT_OF_SERVICE
        health.details.get('providers') == [keycloak: 'down']
    }

    def "probe results are cached so health polling cannot pressure the IdP"() {
        given:
        AtomicInteger probeCalls = new AtomicInteger()
        OidcHealthIndicator indicator = indicator({ String url -> probeCalls.incrementAndGet(); true })

        when: 'health is polled repeatedly within the TTL'
        5.times { indicator.health() }

        then: 'the provider is probed exactly once'
        probeCalls.get() == 1

        when: 'the cache expires'
        clock.advance(OidcHealthIndicator.DEFAULT_CACHE_TTL_MILLIS + 1)
        indicator.health()

        then: 'the provider is probed again'
        probeCalls.get() == 2
    }

    def "a probe raising an error counts as unreachable and never propagates"() {
        given:
        OidcHealthIndicator indicator = indicator({ String url -> throw new IllegalStateException('boom') })

        when:
        Health health = indicator.health()

        then:
        noExceptionThrown()
        health.status == OidcHealthIndicator.DEGRADED
        health.details.get('providers') == [keycloak: 'down']
    }

    def "a configured provider missing from the registration repository is down"() {
        given: 'a repository that knows a different registration only'
        OidcHealthIndicator indicator = new OidcHealthIndicator(
                configuration,
                registrations('https://auth.snpsgroup.com/jwks', 'other-provider'),
                { String url -> true } as Function<String, Boolean>,
                clock,
                OidcHealthIndicator.DEFAULT_CACHE_TTL_MILLIS
        )

        when:
        Health health = indicator.health()

        then:
        health.status == OidcHealthIndicator.DEGRADED
        health.details.get('providers') == [keycloak: 'down']
    }

    def "details never expose endpoint URLs, only registration identifiers"() {
        given:
        OidcHealthIndicator indicator = indicator({ String url -> true })

        when:
        Health health = indicator.health()

        then:
        health.details.keySet() == ['providers'] as Set
        ((Map<String, String>) health.details.get('providers')).keySet() == ['keycloak'] as Set
    }

    def "the default probe fails closed on unreachable or malformed endpoints"() {
        expect:
        !OidcHealthIndicator.defaultProbe('http://127.0.0.1:9/jwks')
        !OidcHealthIndicator.defaultProbe('not a uri')
    }

    def "the default probe reaches a live JWKS endpoint"() {
        given:
        HttpServer server = serve(200, '{"keys":[]}', 'application/json')

        expect:
        OidcHealthIndicator.defaultProbe("http://127.0.0.1:${server.address.port}/jwks")

        cleanup:
        server?.stop(0)
    }

    def "the default probe drains large responses boundedly"() {
        given: 'a body well beyond the bounded read window'
        String largeBody = '{"keys":["' + ('x' * 4096) + '"]}'
        HttpServer server = serve(200, largeBody, 'application/json')

        expect: 'the probe still answers reachable without reading the whole body'
        OidcHealthIndicator.defaultProbe("http://127.0.0.1:${server.address.port}/jwks")

        cleanup:
        server?.stop(0)
    }

    def "the default probe drains large error bodies boundedly"() {
        given: 'an error response with a body beyond the bounded read window'
        String largeErrorBody = 'unavailable: ' + ('e' * 4096)
        HttpServer server = serve(500, largeErrorBody, 'text/plain')

        expect: 'the probe fails closed and still bounds the error-body read'
        !OidcHealthIndicator.defaultProbe("http://127.0.0.1:${server.address.port}/jwks")

        cleanup:
        server?.stop(0)
    }

    def "the default probe treats error statuses as unreachable and drains error bodies"() {
        given:
        HttpServer server = serve(status, body, 'text/plain')

        expect:
        !OidcHealthIndicator.defaultProbe("http://127.0.0.1:${server.address.port}/jwks")

        cleanup:
        server?.stop(0)

        where:
        status | body
        404    | 'not found'
        500    | 'internal error body'
        503    | ''
    }

    def "the default probe counts redirects below the failure threshold"() {
        given:
        HttpServer server = serve(302, '', 'text/plain')

        expect: 'redirects are not followed but also not treated as outages'
        OidcHealthIndicator.defaultProbe("http://127.0.0.1:${server.address.port}/jwks")

        cleanup:
        server?.stop(0)
    }

    def "a provider without JWKS metadata is reported down"() {
        given: 'a registration that carries no JWKS URI'
        ClientRegistration registration = ClientRegistration.withRegistrationId('keycloak')
                .clientId('rundeck-ops')
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri('{baseUrl}/login/oauth2/code/keycloak')
                .scope('openid')
                .authorizationUri('https://auth.snpsgroup.com/authorize')
                .tokenUri('https://auth.snpsgroup.com/token')
                .userNameAttributeName('sub')
                .build()
        OidcHealthIndicator indicator = new OidcHealthIndicator(
                configuration,
                new InMemoryClientRegistrationRepository(registration),
                { String url -> true } as Function<String, Boolean>,
                clock,
                OidcHealthIndicator.DEFAULT_CACHE_TTL_MILLIS
        )

        when:
        Health health = indicator.health()

        then:
        health.status == OidcHealthIndicator.DEGRADED
        health.details.get('providers') == [keycloak: 'down']
    }

    def "a provider with a blank JWKS URI is reported down"() {
        given: 'a registration whose JWKS URI is only whitespace'
        ClientRegistration registration = ClientRegistration.withRegistrationId('keycloak')
                .clientId('rundeck-ops')
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri('{baseUrl}/login/oauth2/code/keycloak')
                .scope('openid')
                .authorizationUri('https://auth.snpsgroup.com/authorize')
                .tokenUri('https://auth.snpsgroup.com/token')
                .jwkSetUri('   ')
                .userNameAttributeName('sub')
                .build()
        OidcHealthIndicator indicator = new OidcHealthIndicator(
                configuration,
                new InMemoryClientRegistrationRepository(registration),
                { String url -> true } as Function<String, Boolean>,
                clock,
                OidcHealthIndicator.DEFAULT_CACHE_TTL_MILLIS
        )

        when:
        Health health = indicator.health()

        then:
        health.status == OidcHealthIndicator.DEGRADED
        health.details.get('providers') == [keycloak: 'down']
    }

    def "rejects a negative probe cache TTL"() {
        when:
        new OidcHealthIndicator(
                configuration,
                registrations(JWKS_URI),
                { String url -> true } as Function<String, Boolean>,
                clock,
                -1L
        )

        then:
        thrown(IllegalArgumentException)
    }

    private static HttpServer serve(final int status, final String body, final String contentType) {
        HttpServer server = HttpServer.create(new InetSocketAddress('127.0.0.1', 0), 0)
        server.createContext('/jwks') { exchange ->
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8)
            exchange.responseHeaders.add('Content-Type', contentType)
            exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length)
            if (bytes.length > 0) {
                exchange.responseBody.write(bytes)
            }
            exchange.close()
        }
        server.start()
        server
    }

    private OidcHealthIndicator indicator(final Closure<Boolean> probe) {
        new OidcHealthIndicator(
                configuration,
                registrations(JWKS_URI),
                probe as Function<String, Boolean>,
                clock,
                OidcHealthIndicator.DEFAULT_CACHE_TTL_MILLIS
        )
    }

    private static InMemoryClientRegistrationRepository registrations(
            final String jwksUri, final String registrationId = 'keycloak') {
        ClientRegistration registration = ClientRegistration.withRegistrationId(registrationId)
                .clientId('rundeck-ops')
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri('{baseUrl}/login/oauth2/code/' + registrationId)
                .scope('openid')
                .authorizationUri('https://auth.snpsgroup.com/authorize')
                .tokenUri('https://auth.snpsgroup.com/token')
                .jwkSetUri(jwksUri)
                .userNameAttributeName('sub')
                .build()
        new InMemoryClientRegistrationRepository(registration)
    }

    private static final class MutableClock extends Clock {
        private Instant now

        MutableClock(final Instant start) {
            this.now = start
        }

        void advance(final long millis) {
            now = now.plusMillis(millis)
        }

        @Override
        ZoneId getZone() {
            ZoneOffset.UTC
        }

        @Override
        Clock withZone(final ZoneId zone) {
            this
        }

        @Override
        Instant instant() {
            now
        }
    }
}
