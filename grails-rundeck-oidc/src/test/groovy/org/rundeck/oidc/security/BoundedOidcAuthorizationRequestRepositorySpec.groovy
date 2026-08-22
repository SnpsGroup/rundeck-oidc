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

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import jakarta.servlet.http.HttpSession
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import spock.lang.Specification

import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset

class BoundedOidcAuthorizationRequestRepositorySpec extends Specification {
    private static final class MutableClock extends Clock {
        volatile long currentMillis = 1_000_000L

        @Override
        Instant instant() { Instant.ofEpochMilli(currentMillis) }

        @Override
        ZoneId getZone() { ZoneOffset.UTC }

        @Override
        Clock withZone(final ZoneId zone) { this }
    }

    private final MutableClock clock = new MutableClock()
    private final Map<String, Object> sessionStore = new LinkedHashMap<>()

    def "saves, loads and atomically consumes a request by state"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)
        OAuth2AuthorizationRequest request = authorizationRequest('state-1')
        HttpServletRequest servletRequest = requestWithState('state-1')
        HttpServletResponse response = Mock(HttpServletResponse)

        when:
        repository.saveAuthorizationRequest(request, servletRequest, response)

        then:
        repository.loadAuthorizationRequest(servletRequest) == request

        when:
        OAuth2AuthorizationRequest consumed = repository.removeAuthorizationRequest(servletRequest, response)

        then:
        consumed == request
        repository.loadAuthorizationRequest(servletRequest) == null
        repository.removeAuthorizationRequest(servletRequest, response) == null
    }

    def "replaying a consumed state fails closed"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)
        HttpServletRequest servletRequest = requestWithState('state-1')
        repository.saveAuthorizationRequest(authorizationRequest('state-1'), servletRequest, Mock(HttpServletResponse))

        when:
        repository.removeAuthorizationRequest(servletRequest, Mock(HttpServletResponse))
        repository.removeAuthorizationRequest(servletRequest, Mock(HttpServletResponse))

        then:
        repository.loadAuthorizationRequest(servletRequest) == null
    }

    def "consuming another provider's state fails closed"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)
        repository.saveAuthorizationRequest(authorizationRequest('state-keycloak'), requestWithState('state-keycloak'), Mock(HttpServletResponse))

        expect:
        repository.loadAuthorizationRequest(requestWithState('state-other')) == null
        repository.removeAuthorizationRequest(requestWithState('state-other'), Mock(HttpServletResponse)) == null
    }

    def "two providers can be outstanding concurrently"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)
        OAuth2AuthorizationRequest keycloak = authorizationRequest('state-keycloak')
        OAuth2AuthorizationRequest other = authorizationRequest('state-other')
        repository.saveAuthorizationRequest(keycloak, requestWithState('state-keycloak'), Mock(HttpServletResponse))
        repository.saveAuthorizationRequest(other, requestWithState('state-other'), Mock(HttpServletResponse))

        expect:
        repository.loadAuthorizationRequest(requestWithState('state-keycloak')) == keycloak
        repository.loadAuthorizationRequest(requestWithState('state-other')) == other
    }

    def "expired state fails closed and is evicted"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)
        HttpServletRequest servletRequest = requestWithState('state-1')
        repository.saveAuthorizationRequest(authorizationRequest('state-1'), servletRequest, Mock(HttpServletResponse))

        when:
        clock.currentMillis += 300_000L + 1
        OAuth2AuthorizationRequest loaded = repository.loadAuthorizationRequest(servletRequest)

        then:
        loaded == null
        storedRequests().isEmpty()
        repository.removeAuthorizationRequest(servletRequest, Mock(HttpServletResponse)) == null
    }

    def "expired entries do not consume the outstanding budget"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 2)
        repository.saveAuthorizationRequest(authorizationRequest('state-1'), requestWithState('state-1'), Mock(HttpServletResponse))
        clock.currentMillis += 300_000L + 1

        when:
        repository.saveAuthorizationRequest(authorizationRequest('state-2'), requestWithState('state-2'), Mock(HttpServletResponse))
        repository.saveAuthorizationRequest(authorizationRequest('state-3'), requestWithState('state-3'), Mock(HttpServletResponse))

        then:
        storedRequests().keySet() == ['state-2', 'state-3'] as Set
    }

    def "saturation evicts the oldest entry deterministically"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 2)
        repository.saveAuthorizationRequest(authorizationRequest('state-1'), requestWithState('state-1'), Mock(HttpServletResponse))
        repository.saveAuthorizationRequest(authorizationRequest('state-2'), requestWithState('state-2'), Mock(HttpServletResponse))
        repository.saveAuthorizationRequest(authorizationRequest('state-3'), requestWithState('state-3'), Mock(HttpServletResponse))

        expect:
        storedRequests().keySet() == ['state-2', 'state-3'] as Set
        repository.loadAuthorizationRequest(requestWithState('state-1')) == null
        repository.loadAuthorizationRequest(requestWithState('state-2')) != null
        repository.loadAuthorizationRequest(requestWithState('state-3')) != null
    }

    def "saving null removes the current request"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)
        HttpServletRequest servletRequest = requestWithState('state-1')
        repository.saveAuthorizationRequest(authorizationRequest('state-1'), servletRequest, Mock(HttpServletResponse))

        when:
        repository.saveAuthorizationRequest(null, servletRequest, Mock(HttpServletResponse))

        then:
        storedRequests().isEmpty()
        repository.loadAuthorizationRequest(servletRequest) == null
    }

    def "load without state parameter returns null"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)
        repository.saveAuthorizationRequest(authorizationRequest('state-1'), requestWithState('state-1'), Mock(HttpServletResponse))

        expect:
        repository.loadAuthorizationRequest(requestWithState(null)) == null
    }

    def "load without an existing session fails closed"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)
        HttpServletRequest detachedRequest = Mock(HttpServletRequest)
        detachedRequest.getParameter('state') >> 'state-1'
        detachedRequest.getSession(false) >> null

        expect:
        repository.loadAuthorizationRequest(detachedRequest) == null
    }

    def "rejects invalid bounds"() {
        when:
        new BoundedOidcAuthorizationRequestRepository(clock, ttl, maximum)

        then:
        thrown(IllegalArgumentException)

        where:
        ttl | maximum
        0   | 4
        -1  | 4
        300 | 0
        300 | -1
    }

    def "rejects saving an authorization request without state"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)
        OAuth2AuthorizationRequest stateless = OAuth2AuthorizationRequest.authorizationCode()
                .clientId('rundeck-ops')
                .authorizationUri('https://auth.snpsgroup.com/authorize')
                .redirectUri('https://ops.snpsgroup.com/login/oauth2/code/keycloak')
                .scopes(['openid'] as Set)
                .build()

        when:
        repository.saveAuthorizationRequest(stateless, requestWithState(null), Mock(HttpServletResponse))

        then:
        thrown(IllegalArgumentException)
    }

    def "rejects saving an authorization request with empty state"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)

        when:
        repository.saveAuthorizationRequest(authorizationRequest(''), requestWithState(null), Mock(HttpServletResponse))

        then:
        thrown(IllegalArgumentException)
    }

    def "loading and removing with an empty state parameter fail closed"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)

        expect:
        repository.loadAuthorizationRequest(requestWithState('')) == null
        repository.removeAuthorizationRequest(requestWithState(''), Mock(HttpServletResponse)) == null
    }

    def "updating an existing state while saturated does not evict other entries"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 2)
        repository.saveAuthorizationRequest(authorizationRequest('state-1'), requestWithState(null), Mock(HttpServletResponse))
        repository.saveAuthorizationRequest(authorizationRequest('state-2'), requestWithState(null), Mock(HttpServletResponse))

        when: 'the saturated store receives an update for a state it already holds'
        repository.saveAuthorizationRequest(authorizationRequest('state-2'), requestWithState(null), Mock(HttpServletResponse))

        then: 'no other entry is evicted'
        storedRequests().keySet() == ['state-1', 'state-2'] as Set
    }

    def "a non-map session attribute fails closed on load and is replaced on save"() {
        given:
        sessionStore.put(BoundedOidcAuthorizationRequestRepository.SESSION_ATTRIBUTE, 'not-a-map')
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)

        expect: 'loading refuses the foreign attribute'
        repository.loadAuthorizationRequest(requestWithState('state-1')) == null
        repository.removeAuthorizationRequest(requestWithState('state-1'), Mock(HttpServletResponse)) == null

        when: 'saving replaces the foreign attribute with a fresh store'
        repository.saveAuthorizationRequest(authorizationRequest('state-1'), requestWithState(null), Mock(HttpServletResponse))

        then:
        storedRequests().keySet() == ['state-1'] as Set
        repository.loadAuthorizationRequest(requestWithState('state-1')) != null
    }

    def "removing an expired state fails closed"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)
        repository.saveAuthorizationRequest(authorizationRequest('state-1'), requestWithState(null), Mock(HttpServletResponse))

        when: 'the entry expires'
        clock.currentMillis += 301_000L

        then:
        repository.removeAuthorizationRequest(requestWithState('state-1'), Mock(HttpServletResponse)) == null
    }

    def "removing without a session fails closed"() {
        given:
        BoundedOidcAuthorizationRequestRepository repository = new BoundedOidcAuthorizationRequestRepository(clock, 300, 4)
        HttpServletRequest detachedRequest = Mock(HttpServletRequest)
        detachedRequest.getParameter('state') >> 'state-1'
        detachedRequest.getSession(false) >> null

        expect:
        repository.removeAuthorizationRequest(detachedRequest, Mock(HttpServletResponse)) == null
    }

    private Map<String, ?> storedRequests() {
        (Map<String, ?>) sessionStore.get(BoundedOidcAuthorizationRequestRepository.SESSION_ATTRIBUTE)
    }

    private HttpServletRequest requestWithState(final String state) {
        HttpServletRequest request = Mock(HttpServletRequest)
        HttpSession session = Mock(HttpSession)
        request.getSession(true) >> session
        request.getSession(false) >> session
        session.getAttribute(_ as String) >> { String name -> sessionStore.get(name) }
        session.setAttribute(_ as String, _) >> { String name, Object value -> sessionStore.put(name, value) }
        if (state != null) {
            request.getParameter('state') >> state
        }
        return request
    }

    private static OAuth2AuthorizationRequest authorizationRequest(final String state) {
        OAuth2AuthorizationRequest.authorizationCode()
                .clientId('rundeck-ops')
                .authorizationUri('https://auth.snpsgroup.com/authorize')
                .redirectUri('https://ops.snpsgroup.com/login/oauth2/code/keycloak')
                .scopes(['openid'] as Set)
                .state(state)
                .build()
    }
}
