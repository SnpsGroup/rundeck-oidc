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

import org.rundeck.oidc.OidcTestConfigurations
import org.rundeck.oidc.config.OidcConfiguration
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.mock.web.MockHttpSession
import org.springframework.security.web.PortResolverImpl
import org.springframework.security.web.savedrequest.DefaultSavedRequest
import org.springframework.security.web.savedrequest.SavedRequest
import spock.lang.Specification

/**
 * Proves that saved requests forged through the Host header or carrying unsafe paths are never
 * replayed as the post-login redirect target: the replay target is always rebuilt from the
 * canonical base URL plus a sanitized local path.
 */
class OidcSanitizingRequestCacheSpec extends Specification {

    /** canonicalBaseUrl of the shared fixture: https://ops.snpsgroup.com */
    final OidcConfiguration configuration = OidcTestConfigurations.enabledConfiguration()
    final OidcSanitizingRequestCache cache = new OidcSanitizingRequestCache(configuration)

    private SavedRequest saveRequest(final String requestUri, final String serverName, final String query = null) {
        final MockHttpServletRequest originalRequest = new MockHttpServletRequest('GET', requestUri)
        originalRequest.scheme = 'https'
        originalRequest.serverName = serverName
        originalRequest.serverPort = 443
        if (query != null) {
            originalRequest.queryString = query
        }
        final MockHttpSession session = new MockHttpSession()
        originalRequest.session = session
        final SavedRequest savedRequest = new DefaultSavedRequest(originalRequest, new PortResolverImpl())
        session.setAttribute('SPRING_SECURITY_SAVED_REQUEST', savedRequest)
        return savedRequest
    }

    private MockHttpServletRequest callbackRequest(final String contextPath = '') {
        final MockHttpServletRequest callback = new MockHttpServletRequest('GET', "${contextPath}/login/oauth2/code/keycloak")
        callback.contextPath = contextPath
        callback.session = new MockHttpSession()
        return callback
    }

    def "replays a safe local path on the canonical origin"() {
        given: 'a saved request recorded with the canonical host'
        final SavedRequest savedRequest = saveRequest('/menu/projects', 'ops.snpsgroup.com')
        final MockHttpServletRequest callback = callbackRequest()
        callback.session.setAttribute('SPRING_SECURITY_SAVED_REQUEST', savedRequest)

        when:
        final SavedRequest replayed = cache.getRequest(callback, new MockHttpServletResponse())

        then: 'the redirect target is the canonical base plus the local path'
        replayed != null
        replayed.redirectUrl == 'https://ops.snpsgroup.com/menu/projects'
    }

    def "replays a safe local path keeping its query string"() {
        given:
        final SavedRequest savedRequest = saveRequest('/project/list', 'ops.snpsgroup.com', 'view=tree')
        final MockHttpServletRequest callback = callbackRequest()
        callback.session.setAttribute('SPRING_SECURITY_SAVED_REQUEST', savedRequest)

        when:
        final SavedRequest replayed = cache.getRequest(callback, new MockHttpServletResponse())

        then:
        replayed != null
        replayed.redirectUrl == 'https://ops.snpsgroup.com/project/list?view=tree'
    }

    def "a saved request with a forged host is rebuilt on the canonical origin"() {
        given: 'a saved request recorded with an attacker-controlled Host header'
        final SavedRequest savedRequest = saveRequest('/menu/projects', 'evil.example')
        final MockHttpServletRequest callback = callbackRequest()
        callback.session.setAttribute('SPRING_SECURITY_SAVED_REQUEST', savedRequest)

        when:
        final SavedRequest replayed = cache.getRequest(callback, new MockHttpServletResponse())

        then: 'the forged host never reaches the redirect target'
        replayed != null
        replayed.redirectUrl == 'https://ops.snpsgroup.com/menu/projects'
        !replayed.redirectUrl.contains('evil.example')
    }

    def "a saved request behind a TLS edge with the internal scheme and port is rebuilt canonically"() {
        given: 'a saved request whose URL carries the proxied request scheme and internal port'
        final MockHttpServletRequest originalRequest = new MockHttpServletRequest('GET', '/menu/projects')
        originalRequest.scheme = 'http'
        originalRequest.serverName = 'localhost'
        originalRequest.serverPort = 4440
        final MockHttpSession session = new MockHttpSession()
        originalRequest.session = session
        session.setAttribute('SPRING_SECURITY_SAVED_REQUEST',
                new DefaultSavedRequest(originalRequest, new PortResolverImpl()))
        final MockHttpServletRequest callback = callbackRequest()
        callback.session = session

        when:
        final SavedRequest replayed = cache.getRequest(callback, new MockHttpServletResponse())

        then:
        replayed != null
        replayed.redirectUrl == 'https://ops.snpsgroup.com/menu/projects'
    }

    def "discards a saved request with a network-path or unsafe local path"() {
        given:
        final SavedRequest savedRequest = saveRequest(path, 'ops.snpsgroup.com')
        final MockHttpServletRequest callback = callbackRequest()
        callback.session.setAttribute('SPRING_SECURITY_SAVED_REQUEST', savedRequest)

        expect: 'none of them may become the post-login redirect target'
        cache.getRequest(callback, new MockHttpServletResponse()) == null

        where:
        path << ['//evil.example/x', '/a/../b', '/a%5Cb', '/a%0d%0ab']
    }

    def "applies the context path boundary for context-scoped deployments"() {
        given: 'a context-scoped configuration'
        final OidcConfiguration contextConfiguration = OidcTestConfigurations.enabledConfiguration([
                canonicalBaseUrl: 'https://ops.snpsgroup.com/rundeck'
        ])
        final OidcSanitizingRequestCache contextCache = new OidcSanitizingRequestCache(contextConfiguration)

        and: 'saved requests inside and outside the context path'
        final SavedRequest inside = saveRequest('/rundeck/menu/projects', 'ops.snpsgroup.com')
        final SavedRequest outside = saveRequest('/other/menu/projects', 'ops.snpsgroup.com')
        final MockHttpServletRequest callbackInside = callbackRequest('/rundeck')
        final MockHttpServletRequest callbackOutside = callbackRequest('/rundeck')
        callbackInside.session.setAttribute('SPRING_SECURITY_SAVED_REQUEST', inside)
        callbackOutside.session.setAttribute('SPRING_SECURITY_SAVED_REQUEST', outside)

        expect:
        SavedRequest replayed = contextCache.getRequest(callbackInside, new MockHttpServletResponse())
        replayed != null
        replayed.redirectUrl == 'https://ops.snpsgroup.com/rundeck/menu/projects'
        contextCache.getRequest(callbackOutside, new MockHttpServletResponse()) == null
    }

    def "returns null when no saved request exists"() {
        expect:
        cache.getRequest(callbackRequest(), new MockHttpServletResponse()) == null
    }

    def "returns null when the callback carries no session"() {
        given: 'a request without any session'
        final MockHttpServletRequest callback = new MockHttpServletRequest('GET', '/login/oauth2/code/keycloak')

        expect:
        cache.getRequest(callback, new MockHttpServletResponse()) == null
    }

    def "rejects structurally invalid stored redirect URLs"() {
        given: 'a session holding the stubbed saved request'
        final MockHttpServletRequest callback = callbackRequest()
        callback.session.setAttribute('SPRING_SECURITY_SAVED_REQUEST', savedRequestWith(redirectUrl))

        expect: 'none of them may become the post-login redirect target'
        cache.getRequest(callback, new MockHttpServletResponse()) == null

        where:
        redirectUrl << [
                '',
                'not a uri',
                'https://ops.snpsgroup.com',
                'mailto:ops@snpsgroup.com',
        ]
    }

    def "rebuilds a stubbed stored target on the explicit canonical port"() {
        given: 'a configuration with an explicit canonical port'
        final OidcConfiguration portConfiguration = OidcTestConfigurations.enabledConfiguration([
                canonicalBaseUrl: 'https://ops.snpsgroup.com:8443'
        ])
        final OidcSanitizingRequestCache portCache = new OidcSanitizingRequestCache(portConfiguration)
        final MockHttpServletRequest callback = callbackRequest()
        callback.session.setAttribute('SPRING_SECURITY_SAVED_REQUEST',
                savedRequestWith('http://localhost:4440/menu/projects?view=tree'))

        when:
        final SavedRequest replayed = portCache.getRequest(callback, new MockHttpServletResponse())

        then:
        replayed != null
        replayed.redirectUrl == 'https://ops.snpsgroup.com:8443/menu/projects?view=tree'
    }

    private SavedRequest savedRequestWith(final String redirectUrl) {
        Stub(SavedRequest) {
            getRedirectUrl() >> redirectUrl
        }
    }

    def "rejects the constructor without configuration"() {
        when:
        new OidcSanitizingRequestCache(null)

        then:
        thrown(NullPointerException)
    }
}
