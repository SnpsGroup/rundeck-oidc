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

import jakarta.servlet.http.HttpServletResponse
import io.micrometer.core.instrument.simple.SimpleMeterRegistry
import org.rundeck.oidc.CapturingOidcAuditPublisher
import org.rundeck.oidc.OidcTestConfigurations
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.metrics.OidcMetrics
import org.rundeck.oidc.session.OidcAbsoluteSessionTimeoutFilter
import org.rundeck.oidc.session.OidcSessionIndex
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.mock.web.MockHttpSession
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import org.springframework.security.oauth2.core.user.DefaultOAuth2User
import spock.lang.Specification
import spock.lang.Subject

import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

@Subject(OidcAuthenticationSuccessHandler)
class OidcAuthenticationSuccessHandlerSpec extends Specification {

    private static final Instant NOW = Instant.ofEpochMilli(9_000_000L)

    private OidcConfiguration configuration = OidcTestConfigurations.enabledConfiguration(
            [session: [idleTimeoutMinutes: 30]])
    private OidcSessionIndex sessionIndex = new OidcSessionIndex()
    private Clock clock = Clock.fixed(NOW, ZoneOffset.UTC)
    private OidcAuthenticationSuccessHandler handler =
            new OidcAuthenticationSuccessHandler(configuration, sessionIndex, clock)

    def setup() {
        handler.defaultTargetUrl = '/'
    }

    def "hardens the session and indexes it for an OIDC login"() {
        given:
        MockHttpServletRequest request = requestWithSession()
        OAuth2AuthenticationToken authentication = oidcAuthentication('oidc:alice', 'op-session-42')

        when:
        handler.onAuthenticationSuccess(request, new MockHttpServletResponse(), authentication)

        then: 'idle timeout pinned from configuration and absolute-timeout marker written'
        request.getSession(false).maxInactiveInterval == 30 * 60
        request.getSession(false).getAttribute(
                OidcAbsoluteSessionTimeoutFilter.SESSION_STARTED_AT_ATTRIBUTE) == NOW.toEpochMilli()

        and: 'the session is indexed by principal and provider session id'
        sessionIndex.sessionIdsForPrincipal('oidc:alice') == [request.getSession(false).id] as Set
        sessionIndex.sessionIdsForOpSession('op-session-42') == [request.getSession(false).id] as Set
    }

    def "indexes without an OP session id when the id token has no sid claim"() {
        given:
        MockHttpServletRequest request = requestWithSession()
        OAuth2AuthenticationToken authentication = oidcAuthentication('oidc:alice', null)

        when:
        handler.onAuthenticationSuccess(request, new MockHttpServletResponse(), authentication)

        then:
        sessionIndex.sessionIdsForPrincipal('oidc:alice') == [request.getSession(false).id] as Set
        sessionIndex.size() == 1
    }

    def "ignores empty sid claims"() {
        given:
        MockHttpServletRequest request = requestWithSession()
        OAuth2AuthenticationToken authentication = oidcAuthentication('oidc:alice', '')

        when:
        handler.onAuthenticationSuccess(request, new MockHttpServletResponse(), authentication)

        then:
        sessionIndex.sessionIdsForPrincipal('oidc:alice').size() == 1
        sessionIndex.sessionIdsForOpSession('').isEmpty()
    }

    def "does not index non-OIDC authentications"() {
        given:
        MockHttpServletRequest request = requestWithSession()
        def authentication = new UsernamePasswordAuthenticationToken(
                'local-user', null, [new SimpleGrantedAuthority('rundeck-operator')])

        when:
        handler.onAuthenticationSuccess(request, new MockHttpServletResponse(), authentication)

        then: 'no OIDC hardening is applied to local sessions'
        sessionIndex.size() == 0
        request.getSession(false).getAttribute(
                OidcAbsoluteSessionTimeoutFilter.SESSION_STARTED_AT_ATTRIBUTE) == null
    }

    def "succeeds when no session exists yet"() {
        given:
        MockHttpServletRequest request = new MockHttpServletRequest()
        request.method = 'GET'
        request.requestURI = '/'
        OAuth2AuthenticationToken authentication = oidcAuthentication('oidc:alice', 'op-session-42')

        when:
        handler.onAuthenticationSuccess(request, new MockHttpServletResponse(), authentication)

        then:
        noExceptionThrown()
        sessionIndex.size() == 0
    }

    def "publishes login success audit and metrics once the hardened session exists"() {
        given:
        CapturingOidcAuditPublisher audit = new CapturingOidcAuditPublisher()
        SimpleMeterRegistry registry = new SimpleMeterRegistry()
        OidcMetrics metrics = new OidcMetrics(registry, sessionIndex)
        OidcAuthenticationSuccessHandler observableHandler = new OidcAuthenticationSuccessHandler(
                configuration, sessionIndex, clock, audit, metrics)
        observableHandler.defaultTargetUrl = '/'
        MockHttpServletRequest request = requestWithSession()
        OAuth2AuthenticationToken authentication = oidcAuthentication('oidc:alice', 'op-session-42')

        when:
        observableHandler.onAuthenticationSuccess(request, new MockHttpServletResponse(), authentication)

        then: 'the audit event carries provider, identity, mapped roles and the hardened session id'
        audit.events.size() == 1
        audit.events[0].event == 'login_succeeded'
        audit.events[0].provider == 'keycloak'
        audit.events[0].issuer == 'https://auth.snpsgroup.com/realms/platform'
        audit.events[0].subject == 'user-123'
        audit.events[0].roles == ['rundeck-operator']
        audit.events[0].session == request.getSession(false).id

        and: 'the login counter records the success outcome'
        registry.find(OidcMetrics.LOGIN_METRIC)
                .tags('outcome', 'success', 'reason', 'none').counter().count() == 1.0d
    }

    def "does not publish login success audit for non-OIDC authentications"() {
        given:
        CapturingOidcAuditPublisher audit = new CapturingOidcAuditPublisher()
        OidcAuthenticationSuccessHandler observableHandler = new OidcAuthenticationSuccessHandler(
                configuration, sessionIndex, clock, audit, OidcMetrics.noop())
        observableHandler.defaultTargetUrl = '/'
        MockHttpServletRequest request = requestWithSession()
        def authentication = new UsernamePasswordAuthenticationToken(
                'local-user', null, [new SimpleGrantedAuthority('rundeck-operator')])

        when:
        observableHandler.onAuthenticationSuccess(request, new MockHttpServletResponse(), authentication)

        then:
        audit.events.isEmpty()
    }

    def "does not publish login success audit when the session is missing"() {
        given:
        CapturingOidcAuditPublisher audit = new CapturingOidcAuditPublisher()
        OidcAuthenticationSuccessHandler observableHandler = new OidcAuthenticationSuccessHandler(
                configuration, sessionIndex, clock, audit, OidcMetrics.noop())
        observableHandler.defaultTargetUrl = '/'
        MockHttpServletRequest request = new MockHttpServletRequest()
        request.method = 'GET'
        request.requestURI = '/'
        OAuth2AuthenticationToken authentication = oidcAuthentication('oidc:alice', null)

        when:
        observableHandler.onAuthenticationSuccess(request, new MockHttpServletResponse(), authentication)

        then:
        audit.events.isEmpty()
    }

    def "audits login success without identity claims when the principal is not an OidcUser"() {
        given:
        CapturingOidcAuditPublisher audit = new CapturingOidcAuditPublisher()
        OidcAuthenticationSuccessHandler observableHandler = new OidcAuthenticationSuccessHandler(
                configuration, sessionIndex, clock, audit, OidcMetrics.noop())
        observableHandler.defaultTargetUrl = '/'
        MockHttpServletRequest request = requestWithSession()
        def plainPrincipal = new DefaultOAuth2User(
                [new SimpleGrantedAuthority('rundeck-operator')],
                [username: 'opaque'],
                'username')
        OAuth2AuthenticationToken authentication = new OAuth2AuthenticationToken(
                plainPrincipal, [new SimpleGrantedAuthority('rundeck-operator')], 'keycloak')

        when:
        observableHandler.onAuthenticationSuccess(request, new MockHttpServletResponse(), authentication)

        then: 'the session is hardened and audited, but identity fields stay absent'
        audit.events.size() == 1
        audit.events[0].event == 'login_succeeded'
        audit.events[0].issuer == null
        audit.events[0].subject == null
        sessionIndex.size() == 1
    }

    private static MockHttpServletRequest requestWithSession() {
        MockHttpServletRequest request = new MockHttpServletRequest()
        request.setSession(new MockHttpSession())
        request
    }

    private static OAuth2AuthenticationToken oidcAuthentication(final String principalName, final String sid) {
        final Map<String, Object> claims = new LinkedHashMap<>()
        claims.put('iss', 'https://auth.snpsgroup.com/realms/platform')
        claims.put('sub', 'user-123')
        claims.put('aud', ['rundeck-ops'])
        claims.put('exp', Instant.now().plusSeconds(3600))
        claims.put('iat', Instant.now())
        if (sid != null) {
            claims.put('sid', sid)
        }
        final OidcIdToken idToken = new OidcIdToken(
                'token-value', Instant.now().minusSeconds(60), Instant.now().plusSeconds(3600), claims)
        final OidcUser user = new DefaultOidcUser(
                [new SimpleGrantedAuthority('rundeck-operator')], idToken, null, 'sub') {
            @Override
            String getName() {
                principalName
            }
        }
        new OAuth2AuthenticationToken(user, user.authorities, 'keycloak')
    }
}
