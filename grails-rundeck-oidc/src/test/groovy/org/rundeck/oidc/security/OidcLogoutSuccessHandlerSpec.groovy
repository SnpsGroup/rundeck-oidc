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
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import spock.lang.Specification
import spock.lang.Subject

import java.time.Instant

@Subject(OidcLogoutSuccessHandler)
class OidcLogoutSuccessHandlerSpec extends Specification {

    private static final String END_SESSION_ENDPOINT = 'https://auth.snpsgroup.com/realms/platform/protocol/openid-connect/logout'

    private OidcConfiguration configuration = OidcTestConfigurations.enabledConfiguration([:])

    def "redirects to the provider end-session endpoint with exact parameters"() {
        given:
        OidcLogoutSuccessHandler handler = handler([end_session_endpoint: END_SESSION_ENDPOINT])
        MockHttpServletResponse response = new MockHttpServletResponse()

        when:
        handler.onLogoutSuccess(new MockHttpServletRequest(), response, oidcAuthentication())

        then:
        String redirected = response.redirectedUrl
        redirected.startsWith(END_SESSION_ENDPOINT + '?')
        redirected.contains('client_id=rundeck-ops')
        redirected.contains('post_logout_redirect_uri=' + URLEncoder.encode(
                'https://ops.snpsgroup.com/user/loggedout', 'UTF-8'))
        redirected ==~ /.*[?&]state=[A-Za-z0-9_-]{43}(&.*)?/
        response.getHeader('Cache-Control') == 'no-store'
    }

    def "uses an ampersand separator when the endpoint already carries a query"() {
        given:
        OidcLogoutSuccessHandler handler = handler([end_session_endpoint: END_SESSION_ENDPOINT + '?kc=true'])
        MockHttpServletResponse response = new MockHttpServletResponse()

        when:
        handler.onLogoutSuccess(new MockHttpServletRequest(), response, oidcAuthentication())

        then:
        response.redirectedUrl.startsWith(END_SESSION_ENDPOINT + '?kc=true&client_id=')
    }

    def "falls back to the post-logout page for non-OIDC authentications"() {
        given:
        OidcLogoutSuccessHandler handler = handler([end_session_endpoint: END_SESSION_ENDPOINT])
        handler.defaultTargetUrl = '/user/loggedout'
        MockHttpServletResponse response = new MockHttpServletResponse()
        def authentication = new UsernamePasswordAuthenticationToken('local-user', null)

        when:
        handler.onLogoutSuccess(new MockHttpServletRequest(), response, authentication)

        then:
        response.redirectedUrl == '/user/loggedout'
    }

    def "falls back when RP-initiated logout is disabled"() {
        given:
        OidcConfiguration restricted = OidcTestConfigurations.enabledConfiguration(
                [logout: [rpInitiatedEnabled: false]])
        OidcLogoutSuccessHandler handler = new OidcLogoutSuccessHandler(
                restricted, registrations([end_session_endpoint: END_SESSION_ENDPOINT]))
        handler.defaultTargetUrl = '/user/loggedout'
        MockHttpServletResponse response = new MockHttpServletResponse()

        when:
        handler.onLogoutSuccess(new MockHttpServletRequest(), response, oidcAuthentication())

        then:
        response.redirectedUrl == '/user/loggedout'
    }

    def "falls back when the provider advertises no end-session endpoint"() {
        given:
        OidcLogoutSuccessHandler handler = handler([:])
        handler.defaultTargetUrl = '/user/loggedout'
        MockHttpServletResponse response = new MockHttpServletResponse()

        when:
        handler.onLogoutSuccess(new MockHttpServletRequest(), response, oidcAuthentication())

        then:
        response.redirectedUrl == '/user/loggedout'
    }

    def "falls back when the issuer is unknown"() {
        given:
        OidcLogoutSuccessHandler handler = handler([end_session_endpoint: END_SESSION_ENDPOINT])
        handler.defaultTargetUrl = '/user/loggedout'
        MockHttpServletResponse response = new MockHttpServletResponse()

        when:
        handler.onLogoutSuccess(new MockHttpServletRequest(), response,
                oidcAuthentication('https://evil.example.com/realms/other'))

        then:
        response.redirectedUrl == '/user/loggedout'
    }

    def "falls back for a null authentication"() {
        given:
        OidcLogoutSuccessHandler handler = handler([end_session_endpoint: END_SESSION_ENDPOINT])
        handler.defaultTargetUrl = '/user/loggedout'
        MockHttpServletResponse response = new MockHttpServletResponse()

        when:
        handler.onLogoutSuccess(new MockHttpServletRequest(), response, null)

        then:
        response.redirectedUrl == '/user/loggedout'
    }

    def "matches the issuer ignoring a trailing slash"() {
        given:
        OidcLogoutSuccessHandler handler = handler([end_session_endpoint: END_SESSION_ENDPOINT])
        MockHttpServletResponse response = new MockHttpServletResponse()

        when:
        handler.onLogoutSuccess(new MockHttpServletRequest(), response,
                oidcAuthentication('https://auth.snpsgroup.com/realms/platform/'))

        then:
        response.redirectedUrl.startsWith(END_SESSION_ENDPOINT)
    }

    private OidcLogoutSuccessHandler handler(final Map<String, Object> metadata) {
        new OidcLogoutSuccessHandler(configuration, registrations(metadata))
    }

    private static InMemoryClientRegistrationRepository registrations(final Map<String, Object> metadata) {
        ClientRegistration registration = ClientRegistration.withRegistrationId('keycloak')
                .clientId('rundeck-ops')
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri('{baseUrl}/login/oauth2/code/keycloak')
                .scope('openid')
                .authorizationUri('https://auth.snpsgroup.com/authorize')
                .tokenUri('https://auth.snpsgroup.com/token')
                .jwkSetUri('https://auth.snpsgroup.com/jwks')
                .userNameAttributeName('sub')
                .providerConfigurationMetadata(metadata)
                .build()
        new InMemoryClientRegistrationRepository(registration)
    }

    private static org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken oidcAuthentication(
            final String issuer = 'https://auth.snpsgroup.com/realms/platform') {
        final Map<String, Object> claims = new LinkedHashMap<>()
        claims.put('iss', issuer)
        claims.put('sub', 'user-123')
        claims.put('aud', ['rundeck-ops'])
        final OidcIdToken idToken = new OidcIdToken(
                'token-value', Instant.now().minusSeconds(60), Instant.now().plusSeconds(3600), claims)
        final OidcUser user = new DefaultOidcUser(
                [new SimpleGrantedAuthority('rundeck-operator')], idToken, null, 'sub')
        new org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken(
                user, user.authorities, 'keycloak')
    }
}
