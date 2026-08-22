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

package org.rundeck.oidc.security

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpServer
import io.micrometer.core.instrument.simple.SimpleMeterRegistry
import jakarta.servlet.FilterChain
import org.rundeck.oidc.CapturingOidcAuditPublisher
import org.rundeck.oidc.OidcTestConfigurations
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.metrics.OidcMetrics
import org.rundeck.oidc.session.OidcLogoutReplayCache
import org.rundeck.oidc.session.OidcSessionIndex
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.core.session.SessionRegistryImpl
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder
import spock.lang.Shared
import spock.lang.Specification
import spock.lang.Subject

import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.function.Function

@Subject(OidcBackChannelLogoutFilter)
class OidcBackChannelLogoutFilterSpec extends Specification {

    private static final String ISSUER = 'https://auth.snpsgroup.com/realms/platform'
    private static final String CLIENT_ID = 'rundeck-ops'
    private static final Instant NOW = Instant.ofEpochSecond(1_700_000_000L)

    @Shared
    private RSAKey signingKey = new RSAKeyGenerator(2048).keyID('signing-key').generate()

    @Shared
    private RSAKey foreignKey = new RSAKeyGenerator(2048).keyID('foreign-key').generate()

    private OidcConfiguration configuration = OidcTestConfigurations.enabledConfiguration(
            [logout: [backChannelEnabled: true, maximumLogoutTokenAgeSeconds: 300]])
    private OidcSessionIndex sessionIndex = new OidcSessionIndex()
    private OidcLogoutReplayCache replayCache = new OidcLogoutReplayCache(
            Clock.fixed(NOW, ZoneOffset.UTC), 600, 100)
    private SessionRegistryImpl sessionRegistry = new SessionRegistryImpl()
    private Clock clock = Clock.fixed(NOW, ZoneOffset.UTC)
    private FilterChain chain = Mock(FilterChain)

    private OidcBackChannelLogoutFilter filterWithPublicKeyDecoder(final RSAKey key) {
        // Mirrors the production decoder policy: RS256 plus the logout-token JOSE type set.
        final com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier<com.nimbusds.jose.proc.SecurityContext> typeVerifier =
                new com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier<com.nimbusds.jose.proc.SecurityContext>(
                        null, com.nimbusds.jose.JOSEObjectType.JWT, new JOSEObjectType('logout+jwt'))
        new OidcBackChannelLogoutFilter(
                configuration,
                registrations('https://auth.snpsgroup.com/jwks'),
                sessionIndex,
                replayCache,
                sessionRegistry,
                clock,
                { ClientRegistration registration ->
                    NimbusJwtDecoder.withPublicKey(key.toRSAPublicKey())
                            .jwtProcessorCustomizer(
                                    { com.nimbusds.jwt.proc.ConfigurableJWTProcessor<com.nimbusds.jose.proc.SecurityContext> processor ->
                                        processor.setJWSTypeVerifier(typeVerifier)
                                    } as java.util.function.Consumer)
                            .build()
                } as Function<ClientRegistration, JwtDecoder>
        )
    }

    def "expires every local session of the identity for a valid logout token"() {
        given:
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)
        sessionIndex.register('session-1', canonicalPrincipal(), 'op-session-9', 'keycloak')
        sessionIndex.register('session-2', canonicalPrincipal(), null, 'keycloak')
        sessionRegistry.registerNewSession('session-1', 'oidc:principal')
        sessionRegistry.registerNewSession('session-2', 'oidc:principal')

        when:
        MockHttpServletResponse response = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-1', subject: 'user-123', sid: 'op-session-9']))

        then: 'HTTP 200 and both sessions expired, so the next request is denied'
        response.status == 200
        sessionRegistry.getSessionInformation('session-1').expired
        sessionRegistry.getSessionInformation('session-2').expired
        sessionIndex.sessionIdsForPrincipal(canonicalPrincipal()).isEmpty()
        response.getHeader('Cache-Control') == 'no-store'
    }

    def "resolves sessions by sid alone when the token carries no sub"() {
        given:
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)
        sessionIndex.register('session-1', canonicalPrincipal(), 'op-session-9', 'keycloak')
        sessionRegistry.registerNewSession('session-1', 'oidc:principal')

        when:
        MockHttpServletResponse response = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-sid', subject: null, sid: 'op-session-9']))

        then:
        response.status == 200
        sessionRegistry.getSessionInformation('session-1').expired
    }

    def "answers 200 when the identity has no live session"() {
        given:
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)

        when:
        MockHttpServletResponse response = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-none', subject: 'ghost', sid: null]))

        then:
        response.status == 200
    }

    def "rejects a token signed by an unknown key"() {
        given:
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)

        when:
        MockHttpServletResponse response = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-forged'], foreignKey))

        then:
        response.status == 400
        response.contentAsString == 'invalid_token'
    }

    def "rejects malformed tokens"() {
        given:
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)

        when:
        MockHttpServletResponse response = post(filter, '/oidc/backchannel-logout/keycloak', token)

        then:
        response.status == 400
        response.contentAsString == 'invalid_token'

        where:
        token << ['not-a-jwt', 'a.b.c.d.e']
    }

    def "rejects a replayed jti"() {
        given:
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)
        String token = logoutToken([jti: 'jti-replay'])

        expect:
        post(filter, '/oidc/backchannel-logout/keycloak', token).status == 200

        when:
        MockHttpServletResponse replayed = post(filter, '/oidc/backchannel-logout/keycloak', token)

        then:
        replayed.status == 400
        replayed.contentAsString == 'replayed_token'
    }

    def "rejects tokens outside the iat window"() {
        given:
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)

        when:
        MockHttpServletResponse tooOld = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-old', iat: NOW.minus(Duration.ofSeconds(361))]))
        MockHttpServletResponse future = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-future', iat: NOW.plus(Duration.ofSeconds(61))]))
        MockHttpServletResponse missing = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-no-iat', iat: null]))

        then:
        tooOld.status == 400
        tooOld.contentAsString == 'iat_too_old'
        future.status == 400
        future.contentAsString == 'iat_in_future'
        missing.status == 400
        missing.contentAsString == 'missing_iat'
    }

    def "accepts iat within the configured age window and skew"() {
        given:
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)

        when:
        MockHttpServletResponse response = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-window', iat: NOW.minus(Duration.ofSeconds(300))]))

        then:
        response.status == 200
    }

    def "rejects wrong audience, issuer and missing protocol claims"() {
        given:
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)

        when:
        MockHttpServletResponse wrongAudience = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-aud', audience: 'other-client']))
        MockHttpServletResponse wrongIssuer = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-iss', issuer: 'https://evil.example.com']))
        MockHttpServletResponse noEvents = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-events', events: null]))
        MockHttpServletResponse foreignEvent = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-events-2', events: ['http://example.com/other': [:]]]))
        MockHttpServletResponse withNonce = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-nonce', nonce: 'n-123']))
        MockHttpServletResponse noIdentity = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-noid', subject: null, sid: null]))
        MockHttpServletResponse noJti = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: null]))

        then:
        wrongAudience.status == 400
        wrongAudience.contentAsString == 'invalid_audience'
        wrongIssuer.status == 400
        wrongIssuer.contentAsString == 'invalid_issuer'
        noEvents.status == 400
        noEvents.contentAsString == 'missing_events'
        foreignEvent.status == 400
        foreignEvent.contentAsString == 'missing_events'
        withNonce.status == 400
        withNonce.contentAsString == 'nonce_not_allowed'
        noIdentity.status == 400
        noIdentity.contentAsString == 'missing_subject_and_session'
        noJti.status == 400
        noJti.contentAsString == 'missing_jti'
    }

    def "answers 404 for unknown or malformed registrations and when disabled"() {
        given:
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)
        OidcConfiguration disabled = OidcTestConfigurations.enabledConfiguration(
                [logout: [backChannelEnabled: false]])
        OidcBackChannelLogoutFilter disabledFilter = new OidcBackChannelLogoutFilter(
                disabled, registrations('https://auth.snpsgroup.com/jwks'),
                sessionIndex, replayCache, sessionRegistry, clock, null)
        String token = logoutToken([jti: 'jti-x'])

        expect:
        post(filter, '/oidc/backchannel-logout/unknown-idp', token).status == 404
        post(filter, '/oidc/backchannel-logout/BAD_ID', token).status == 404
        post(filter, '/oidc/backchannel-logout/keycloak/extra', token).status == 404
        post(disabledFilter, '/oidc/backchannel-logout/keycloak', token).status == 404
    }

    def "answers 405 for non-POST requests and 400 for a missing token"() {
        given:
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)

        when:
        MockHttpServletRequest get = request('GET', '/oidc/backchannel-logout/keycloak', null)
        MockHttpServletResponse getResponse = new MockHttpServletResponse()
        filter.doFilter(get, getResponse, chain)

        MockHttpServletRequest noToken = request('POST', '/oidc/backchannel-logout/keycloak', null)
        MockHttpServletResponse noTokenResponse = new MockHttpServletResponse()
        filter.doFilter(noToken, noTokenResponse, chain)

        then:
        getResponse.status == 405
        noTokenResponse.status == 400
        noTokenResponse.contentAsString == 'missing_token'
    }

    def "passes through requests outside the back-channel path"() {
        given:
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)
        MockHttpServletRequest request = request('POST', '/menu/home', null)
        MockHttpServletResponse response = new MockHttpServletResponse()

        when:
        filter.doFilter(request, response, chain)

        then:
        1 * chain.doFilter(request, response)
    }

    def "the default decoder verifies signatures against the JWKS endpoint and accepts logout+jwt tokens"() {
        given: 'a live JWKS endpoint serving the signing key'
        HttpServer server = HttpServer.create(new InetSocketAddress('127.0.0.1', 0), 0)
        server.createContext('/jwks') { exchange ->
            byte[] body = new JWKSet(signingKey.toPublicJWK()).toString(false).getBytes('UTF-8')
            exchange.responseHeaders.add('Content-Type', 'application/json')
            exchange.sendResponseHeaders(200, body.length)
            exchange.responseBody.write(body)
            exchange.close()
        }
        server.start()
        String jwksUri = "http://127.0.0.1:${server.address.port}/jwks"

        and: 'a filter using the production decoder factory'
        OidcBackChannelLogoutFilter filter = new OidcBackChannelLogoutFilter(
                configuration, registrations(jwksUri), sessionIndex, replayCache, sessionRegistry, clock, null)
        sessionIndex.register('session-1', canonicalPrincipal(), 'op-session-9', 'keycloak')
        sessionRegistry.registerNewSession('session-1', 'oidc:principal')

        when: 'a Keycloak-style token with typ logout+jwt is delivered'
        MockHttpServletResponse accepted = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-prod', sid: 'op-session-9'], signingKey, new JOSEObjectType('logout+jwt')))

        then:
        accepted.status == 200
        sessionRegistry.getSessionInformation('session-1').expired

        when: 'a token with an unexpected typ is delivered'
        MockHttpServletResponse rejected = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-prod-2'], signingKey, new JOSEObjectType('at+jwt')))

        then:
        rejected.status == 400
        rejected.contentAsString == 'invalid_token'

        cleanup:
        server?.stop(0)
    }

    def "publishes audit and metrics for accepted and rejected logout tokens"() {
        given:
        CapturingOidcAuditPublisher audit = new CapturingOidcAuditPublisher()
        SimpleMeterRegistry registry = new SimpleMeterRegistry()
        OidcMetrics metrics = new OidcMetrics(registry, sessionIndex)
        OidcBackChannelLogoutFilter filter = new OidcBackChannelLogoutFilter(
                configuration,
                registrations('https://auth.snpsgroup.com/jwks'),
                sessionIndex,
                replayCache,
                sessionRegistry,
                clock,
                { ClientRegistration registration -> publicKeyDecoder() } as Function<ClientRegistration, JwtDecoder>,
                audit,
                metrics)
        sessionIndex.register('session-1', canonicalPrincipal(), 'op-session-9', 'keycloak')
        sessionRegistry.registerNewSession('session-1', 'oidc:principal')

        when: 'a valid token is accepted'
        MockHttpServletResponse accepted = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-audit-1', subject: 'user-123', sid: 'op-session-9']))

        then:
        accepted.status == 200
        audit.events.size() == 1
        audit.events[0].event == 'backchannel_logout'
        audit.events[0].provider == 'keycloak'
        audit.events[0].issuer == ISSUER
        audit.events[0].subject == 'user-123'
        audit.events[0].outcome == 'accepted'
        audit.events[0].reason == null
        registry.find(OidcMetrics.LOGOUT_METRIC)
                .tags('mode', 'backchannel', 'outcome', 'success').counter().count() == 1.0d

        when: 'a replayed token is rejected'
        MockHttpServletResponse replayed = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-audit-1', subject: 'user-123', sid: 'op-session-9']))

        then:
        replayed.status == 400
        audit.events.size() == 2
        audit.events[1].outcome == 'rejected'
        audit.events[1].reason == 'replayed_token'
        registry.find(OidcMetrics.LOGOUT_METRIC)
                .tags('mode', 'backchannel', 'outcome', 'rejected').counter().count() == 1.0d

        when: 'a token with a wrong audience is rejected'
        MockHttpServletResponse badAudience = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-audit-2', audience: 'other-client']))

        then:
        badAudience.status == 400
        audit.events.size() == 3
        audit.events[2].outcome == 'rejected'
        audit.events[2].reason == 'invalid_audience'

        when: 'a request without a token is rejected'
        MockHttpServletResponse missing = post(filter, '/oidc/backchannel-logout/keycloak', null)

        then:
        missing.status == 400
        audit.events.size() == 4
        audit.events[3].outcome == 'rejected'
        audit.events[3].reason == 'missing_token'
        audit.events[3].subject == null
    }

    def "instruments the JWK source of the default decoder when metrics are enabled"() {
        given: 'a live JWKS endpoint and a filter with real metrics and no injected factory'
        CapturingOidcAuditPublisher audit = new CapturingOidcAuditPublisher()
        SimpleMeterRegistry registry = new SimpleMeterRegistry()
        OidcMetrics metrics = new OidcMetrics(registry, sessionIndex)
        HttpServer server = HttpServer.create(new InetSocketAddress('127.0.0.1', 0), 0)
        server.createContext('/jwks') { exchange ->
            byte[] body = new JWKSet(signingKey.toPublicJWK()).toString(false).getBytes('UTF-8')
            exchange.responseHeaders.add('Content-Type', 'application/json')
            exchange.sendResponseHeaders(200, body.length)
            exchange.responseBody.write(body)
            exchange.close()
        }
        server.start()
        String jwksUri = "http://127.0.0.1:${server.address.port}/jwks"
        OidcBackChannelLogoutFilter filter = new OidcBackChannelLogoutFilter(
                configuration, registrations(jwksUri), sessionIndex, replayCache, sessionRegistry,
                clock, null, audit, metrics)
        sessionIndex.register('session-1', canonicalPrincipal(), 'op-session-9', 'keycloak')
        sessionRegistry.registerNewSession('session-1', 'oidc:principal')

        when:
        MockHttpServletResponse response = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-instrumented', sid: 'op-session-9'], signingKey, new JOSEObjectType('logout+jwt')))

        then: 'the token verifies through the instrumented key source'
        response.status == 200
        sessionRegistry.getSessionInformation('session-1').expired
        registry.find(OidcMetrics.JWKS_REFRESH_METRIC)
                .tags('outcome', 'success').counter().count() >= 1.0d

        cleanup:
        server?.stop(0)
    }

    def "removes indexed sessions that are unknown to the shared session registry"() {
        given: 'a session present only in the OIDC index, not in the shared registry'
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)
        sessionIndex.register('session-orphan', canonicalPrincipal(), null, 'keycloak')

        when:
        MockHttpServletResponse response = post(filter, '/oidc/backchannel-logout/keycloak',
                logoutToken([jti: 'jti-orphan', subject: 'user-123']))

        then: 'the token is accepted and the orphaned index entry is cleaned up'
        response.status == 200
        sessionIndex.sessionIdsForPrincipal(canonicalPrincipal()).isEmpty()
    }

    def "passes requests through when servlet path metadata is absent"() {
        given:
        OidcBackChannelLogoutFilter filter = filterWithPublicKeyDecoder(signingKey)
        jakarta.servlet.http.HttpServletRequest rawRequest = Mock(jakarta.servlet.http.HttpServletRequest)
        rawRequest.getServletPath() >> null
        rawRequest.getPathInfo() >> null
        MockHttpServletResponse response = new MockHttpServletResponse()

        when:
        filter.doFilter(rawRequest, response, chain)

        then: 'the request is delegated untouched'
        1 * chain.doFilter(rawRequest, response)
    }

    // ------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------

    private JwtDecoder publicKeyDecoder() {
        final com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier<com.nimbusds.jose.proc.SecurityContext> typeVerifier =
                new com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier<com.nimbusds.jose.proc.SecurityContext>(
                        null, com.nimbusds.jose.JOSEObjectType.JWT, new JOSEObjectType('logout+jwt'))
        NimbusJwtDecoder.withPublicKey(signingKey.toRSAPublicKey())
                .jwtProcessorCustomizer(
                        { com.nimbusds.jwt.proc.ConfigurableJWTProcessor<com.nimbusds.jose.proc.SecurityContext> processor ->
                            processor.setJWSTypeVerifier(typeVerifier)
                        } as java.util.function.Consumer)
                .build()
    }

    private MockHttpServletResponse post(
            final OidcBackChannelLogoutFilter filter,
            final String path,
            final String token
    ) {
        MockHttpServletRequest request = request('POST', path, token)
        MockHttpServletResponse response = new MockHttpServletResponse()
        filter.doFilter(request, response, chain)
        response
    }

    private static MockHttpServletRequest request(final String method, final String path, final String token) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, path)
        request.servletPath = path
        if (token != null) {
            request.setParameter(OidcBackChannelLogoutFilter.LOGOUT_TOKEN_PARAMETER, token)
        }
        request
    }

    private static String canonicalPrincipal() {
        OidcCanonicalPrincipalNames.of(ISSUER, 'user-123')
    }

    private static InMemoryClientRegistrationRepository registrations(final String jwksUri) {
        ClientRegistration registration = ClientRegistration.withRegistrationId('keycloak')
                .clientId(CLIENT_ID)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri('{baseUrl}/login/oauth2/code/keycloak')
                .scope('openid')
                .authorizationUri('https://auth.snpsgroup.com/authorize')
                .tokenUri('https://auth.snpsgroup.com/token')
                .jwkSetUri(jwksUri)
                .userNameAttributeName('sub')
                .build()
        new InMemoryClientRegistrationRepository(registration)
    }

    private String logoutToken(final Map<String, Object> overrides) {
        logoutToken(overrides, signingKey, new JOSEObjectType('logout+jwt'))
    }

    private String logoutToken(final Map<String, Object> overrides, final RSAKey key) {
        logoutToken(overrides, key, new JOSEObjectType('logout+jwt'))
    }

    private String logoutToken(final Map<String, Object> overrides, final RSAKey key, final JOSEObjectType type) {
        final JWSHeader.Builder headerBuilder = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.keyID)
        if (type != null) {
            headerBuilder.type(type)
        }
        final JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .issuer(overrides.containsKey('issuer') ? (String) overrides.get('issuer') : ISSUER)
                .audience(overrides.containsKey('audience') ? (String) overrides.get('audience') : CLIENT_ID)
                .claim('events', overrides.containsKey('events')
                        ? overrides.get('events')
                        : [(OidcBackChannelLogoutFilter.BACKCHANNEL_LOGOUT_EVENT): [:]])
        if (overrides.containsKey('iat') ? overrides.get('iat') != null : true) {
            claims.issueTime(Date.from((Instant) (overrides.get('iat') ?: NOW)))
        }
        if (overrides.get('jti') != null) {
            claims.jwtID((String) overrides.get('jti'))
        }
        if (overrides.containsKey('nonce')) {
            claims.claim('nonce', overrides.get('nonce'))
        }
        final String subject = overrides.containsKey('subject') ? (String) overrides.get('subject') : 'user-123'
        if (subject != null) {
            claims.subject(subject)
        }
        if (overrides.get('sid') != null) {
            claims.claim('sid', overrides.get('sid'))
        }
        final SignedJWT jwt = new SignedJWT(headerBuilder.build(), claims.build())
        jwt.sign(new RSASSASigner(key))
        jwt.serialize()
    }
}
