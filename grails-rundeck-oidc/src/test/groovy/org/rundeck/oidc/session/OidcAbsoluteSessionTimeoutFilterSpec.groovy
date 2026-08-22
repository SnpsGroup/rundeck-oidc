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

import jakarta.servlet.FilterChain
import org.rundeck.oidc.CapturingOidcAuditPublisher
import org.rundeck.oidc.OidcTestConfigurations
import org.rundeck.oidc.config.OidcConfiguration
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.mock.web.MockHttpSession
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import spock.lang.Specification
import spock.lang.Subject

import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset

@Subject(OidcAbsoluteSessionTimeoutFilter)
class OidcAbsoluteSessionTimeoutFilterSpec extends Specification {

    private Instant now = Instant.ofEpochMilli(5_000_000L)
    private OidcConfiguration configuration = OidcTestConfigurations.enabledConfiguration(
            [session: [absoluteTimeoutHours: 8]])
    private OidcSessionIndex sessionIndex = new OidcSessionIndex()
    private FixedClock clock = new FixedClock(now)
    private OidcAbsoluteSessionTimeoutFilter filter =
            new OidcAbsoluteSessionTimeoutFilter(configuration, sessionIndex, clock)
    private FilterChain chain = Mock(FilterChain)

    def cleanup() {
        SecurityContextHolder.clearContext()
    }

    def "leaves requests without a session untouched"() {
        given:
        MockHttpServletRequest request = new MockHttpServletRequest()
        MockHttpServletResponse response = new MockHttpServletResponse()

        when:
        filter.doFilter(request, response, chain)

        then:
        1 * chain.doFilter(request, response)
    }

    def "leaves sessions without the OIDC marker untouched"() {
        given:
        MockHttpServletRequest request = requestWithSession(new MockHttpSession())

        when:
        filter.doFilter(request, new MockHttpServletResponse(), chain)

        then:
        1 * chain.doFilter(_, _)
        request.getSession(false) != null
    }

    def "keeps an OIDC session inside the absolute lifetime"() {
        given:
        MockHttpSession session = oidcSession(now.minus(Duration.ofHours(7)).toEpochMilli())
        MockHttpServletRequest request = requestWithSession(session)
        SecurityContextHolder.context.authentication =
                new UsernamePasswordAuthenticationToken('oidc:alice', null)

        when:
        filter.doFilter(request, new MockHttpServletResponse(), chain)

        then:
        1 * chain.doFilter(_, _)
        SecurityContextHolder.context.authentication != null
        !session.invalid
    }

    def "invalidates an OIDC session once the absolute lifetime elapsed"() {
        given:
        MockHttpSession session = oidcSession(now.minus(Duration.ofHours(8)).minus(Duration.ofSeconds(1)).toEpochMilli())
        MockHttpServletRequest request = requestWithSession(session)
        sessionIndex.register(session.id, 'oidc:alice', null, 'keycloak')
        SecurityContextHolder.context.authentication =
                new UsernamePasswordAuthenticationToken('oidc:alice', null)

        when:
        filter.doFilter(request, new MockHttpServletResponse(), chain)

        then: 'session invalidated, context cleared, index entry removed, request continues anonymously'
        session.invalid
        SecurityContextHolder.context.authentication == null
        sessionIndex.sessionIdsForPrincipal('oidc:alice').isEmpty()
        1 * chain.doFilter(_, _)
    }

    def "tolerates a session already invalidated concurrently"() {
        given:
        MockHttpSession session = oidcSession(now.minus(Duration.ofHours(9)).toEpochMilli())
        MockHttpServletRequest request = requestWithSession(session)
        session.invalidate()
        // getSession(false) still returns the mock; getAttribute now throws IllegalStateException

        when:
        filter.doFilter(request, new MockHttpServletResponse(), chain)

        then:
        noExceptionThrown()
        1 * chain.doFilter(_, _)
    }

    def "publishes a session expired audit event with the protected session identifier"() {
        given:
        CapturingOidcAuditPublisher audit = new CapturingOidcAuditPublisher()
        OidcAbsoluteSessionTimeoutFilter observableFilter =
                new OidcAbsoluteSessionTimeoutFilter(configuration, sessionIndex, clock, audit)
        MockHttpSession session = oidcSession(now.minus(Duration.ofHours(9)).toEpochMilli())
        MockHttpServletRequest request = requestWithSession(session)
        sessionIndex.register(session.id, 'oidc:alice', null, 'keycloak')

        when:
        observableFilter.doFilter(request, new MockHttpServletResponse(), chain)

        then:
        session.invalid
        audit.events.size() == 1
        audit.events[0].event == 'session_expired'
        audit.events[0].session == session.id
    }

    def "does not publish session expired when the session is inside its lifetime"() {
        given:
        CapturingOidcAuditPublisher audit = new CapturingOidcAuditPublisher()
        OidcAbsoluteSessionTimeoutFilter observableFilter =
                new OidcAbsoluteSessionTimeoutFilter(configuration, sessionIndex, clock, audit)
        MockHttpSession session = oidcSession(now.minus(Duration.ofHours(1)).toEpochMilli())
        MockHttpServletRequest request = requestWithSession(session)

        when:
        observableFilter.doFilter(request, new MockHttpServletResponse(), chain)

        then:
        audit.events.isEmpty()
    }

    private MockHttpSession oidcSession(final long startedAtMillis) {
        MockHttpSession session = new MockHttpSession()
        session.setAttribute(OidcAbsoluteSessionTimeoutFilter.SESSION_STARTED_AT_ATTRIBUTE, startedAtMillis)
        session
    }

    private static MockHttpServletRequest requestWithSession(final MockHttpSession session) {
        MockHttpServletRequest request = new MockHttpServletRequest()
        request.setSession(session)
        request
    }

    private static final class FixedClock extends Clock {
        private final Instant fixed

        FixedClock(final Instant fixed) {
            this.fixed = fixed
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
            fixed
        }
    }
}
