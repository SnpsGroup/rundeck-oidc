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
import org.rundeck.oidc.CapturingOidcAuditPublisher
import org.rundeck.oidc.config.OidcConfiguration
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import spock.lang.Specification

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom

class RundeckOidcAuthorizationRequestResolverSpec extends Specification {
    private final Map<String, ClientRegistration> registrations = new LinkedHashMap<>()
    private final ClientRegistrationRepository registrationRepository = { String registrationId ->
        registrations.get(registrationId)
    } as ClientRegistrationRepository

    def "builds an authorization-code request with PKCE S256 and canonical redirect"() {
        given:
        registrations.put('keycloak', registration(['openid', 'profile']))
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration(28800, ['urn:snps:phr']))
        HttpServletRequest request = request('/oauth2/authorization/keycloak', '')

        when:
        OAuth2AuthorizationRequest authorizationRequest = resolver.resolve(request)

        then:
        authorizationRequest != null
        authorizationRequest.authorizationGrantType.value == 'authorization_code'
        authorizationRequest.responseType.value == 'code'
        authorizationRequest.clientId == 'rundeck-ops'
        authorizationRequest.redirectUri == 'https://ops.snpsgroup.com/login/oauth2/code/keycloak'
        authorizationRequest.scopes == ['openid', 'profile'] as Set
        authorizationRequest.state
        authorizationRequest.attributes.get('nonce')
        authorizationRequest.attributes.get('registration_id') == 'keycloak'
        authorizationRequest.attributes.containsKey('code_verifier')
        authorizationRequest.additionalParameters['nonce'] == nonceHash((String) authorizationRequest.attributes.get('nonce'))
        authorizationRequest.additionalParameters['max_age'] == 28800
        authorizationRequest.additionalParameters['acr_values'] == 'urn:snps:phr'
        authorizationRequest.authorizationRequestUri.contains('response_type=code')
        authorizationRequest.authorizationRequestUri.contains('code_challenge_method=S256')
        authorizationRequest.authorizationRequestUri.contains('nonce=')
        authorizationRequest.authorizationRequestUri.contains('scope=openid')
    }

    def "generates fresh state and nonce per request"() {
        given:
        registrations.put('keycloak', registration(['openid']))
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration(28800, []))
        HttpServletRequest request = request('/oauth2/authorization/keycloak', '')

        when:
        OAuth2AuthorizationRequest first = resolver.resolve(request)
        OAuth2AuthorizationRequest second = resolver.resolve(request)

        then:
        first.state != second.state
        first.attributes.get('nonce') != second.attributes.get('nonce')
        first.attributes.get('code_verifier') != second.attributes.get('code_verifier')
    }

    def "rejects unknown registration id without redirect"() {
        given:
        registrations.put('keycloak', registration(['openid']))
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration(28800, []))

        expect:
        resolver.resolve(request('/oauth2/authorization/evil', ''), null) == null
        resolver.resolve(request('/oauth2/authorization/evil', '')) == null
    }

    def "rejects malformed authorization paths"() {
        given:
        registrations.put('keycloak', registration(['openid']))
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration(28800, []))

        expect:
        resolver.resolve(request(path, '')) == null

        where:
        path << ['', '/menu/home', '/oauth2/authorization/', '/oauth2/authorization/keycloak/extra']
    }

    def "resolves registration id behind a context path"() {
        given:
        registrations.put('keycloak', registration(['openid']))
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration(28800, []))

        when:
        OAuth2AuthorizationRequest authorizationRequest = resolver.resolve(request('/rundeck/oauth2/authorization/keycloak', '/rundeck'))

        then:
        authorizationRequest != null
        authorizationRequest.redirectUri == 'https://ops.snpsgroup.com/login/oauth2/code/keycloak'
    }

    def "omits acr_values when the provider declares none"() {
        given:
        registrations.put('keycloak', registration(['openid']))
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration(28800, []))

        when:
        OAuth2AuthorizationRequest authorizationRequest = resolver.resolve(request('/oauth2/authorization/keycloak', ''))

        then:
        !authorizationRequest.additionalParameters.containsKey('acr_values')
    }

    def "omits max_age when the configured authentication age is zero"() {
        given:
        registrations.put('keycloak', registration(['openid']))
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration(0, ['urn:snps:phr']))

        when:
        OAuth2AuthorizationRequest authorizationRequest = resolver.resolve(request('/oauth2/authorization/keycloak', ''))

        then:
        !authorizationRequest.additionalParameters.containsKey('max_age')
        authorizationRequest.additionalParameters['acr_values'] == 'urn:snps:phr'
    }

    def "joins multiple acr values with a single space"() {
        given:
        registrations.put('keycloak', registration(['openid']))
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration(28800, ['urn:one', 'urn:two']))

        when:
        OAuth2AuthorizationRequest authorizationRequest = resolver.resolve(request('/oauth2/authorization/keycloak', ''))

        then:
        authorizationRequest.additionalParameters['acr_values'] == 'urn:one urn:two'
    }

    def "ensures the openid scope is always requested first"() {
        given:
        registrations.put('keycloak', registration(['profile', 'email']))
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration(28800, []))

        when:
        OAuth2AuthorizationRequest authorizationRequest = resolver.resolve(request('/oauth2/authorization/keycloak', ''))

        then:
        authorizationRequest.scopes == ['openid', 'profile', 'email'] as Set
    }

    def "trims trailing slashes from the canonical base URL"() {
        given:
        registrations.put('keycloak', registration(['openid']))
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, OidcConfiguration.from([
                        enabled: true,
                        primaryAuthenticationMode: 'native_oidc',
                        canonicalBaseUrl: 'https://ops.snpsgroup.com/',
                        providers: [keycloak: [issuerUri: 'https://auth.snpsgroup.com/realms/platform']]
                ], false, false, true))

        when:
        OAuth2AuthorizationRequest authorizationRequest = resolver.resolve(request('/oauth2/authorization/keycloak', ''))

        then:
        authorizationRequest.redirectUri == 'https://ops.snpsgroup.com/login/oauth2/code/keycloak'
    }

    def "publishes a login started audit event when the authorization request is issued"() {
        given:
        registrations.put('keycloak', registration(['openid']))
        CapturingOidcAuditPublisher audit = new CapturingOidcAuditPublisher()
        RundeckOidcAuthorizationRequestResolver resolver = new RundeckOidcAuthorizationRequestResolver(
                registrationRepository,
                configuration(28800, []),
                new SecureRandom(),
                OAuth2AuthorizationRequestCustomizers.withPkce(),
                audit)

        when:
        OAuth2AuthorizationRequest authorizationRequest = resolver.resolve(request('/oauth2/authorization/keycloak', ''))

        then: 'exactly one bounded login_started event is recorded for the provider'
        authorizationRequest != null
        audit.events.size() == 1
        audit.events[0].event == 'login_started'
        audit.events[0].provider == 'keycloak'
        ((String) audit.events[0].correlation) ==~ /[A-Za-z0-9-]{8,64}/
    }

    def "does not publish login started for unknown registrations"() {
        given:
        registrations.put('keycloak', registration(['openid']))
        CapturingOidcAuditPublisher audit = new CapturingOidcAuditPublisher()
        RundeckOidcAuthorizationRequestResolver resolver = new RundeckOidcAuthorizationRequestResolver(
                registrationRepository,
                configuration(28800, []),
                new SecureRandom(),
                OAuth2AuthorizationRequestCustomizers.withPkce(),
                audit)

        when:
        OAuth2AuthorizationRequest authorizationRequest = resolver.resolve(request('/oauth2/authorization/evil', ''))

        then:
        authorizationRequest == null
        audit.events.isEmpty()
    }

    def "resolves a registration absent from the provider configuration without acr parameters"() {
        given: 'a registration known to the repository but not present in the OIDC configuration'
        registrations.put('unconfigured', ClientRegistration.withRegistrationId('unconfigured')
                .clientId('rundeck-ops')
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri('{baseUrl}/login/oauth2/code/{registrationId}')
                .scope('openid')
                .authorizationUri('https://auth.snpsgroup.com/authorize')
                .tokenUri('https://auth.snpsgroup.com/token')
                .jwkSetUri('https://auth.snpsgroup.com/jwks')
                .build())
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration(28800, ['urn:one']))

        when:
        OAuth2AuthorizationRequest authorizationRequest = resolver.resolve(request('/oauth2/authorization/unconfigured', ''))

        then: 'the request is still issued; provider-specific parameters stay absent'
        authorizationRequest != null
        !authorizationRequest.additionalParameters.containsKey('acr_values')
        authorizationRequest.additionalParameters['max_age'] == 28800
    }

    def "resolve tolerates null inputs"() {
        given:
        registrations.put('keycloak', registration(['openid']))
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration(28800, []))

        expect:
        resolver.resolve(null) == null
        resolver.resolve(null, 'keycloak') == null
        resolver.resolve(request('/oauth2/authorization/keycloak', ''), null) == null
        resolver.resolve(request('/oauth2/authorization/keycloak', ''), '') == null
    }

    def "resolves registration id from servlet path plus path info"() {
        given:
        registrations.put('keycloak', registration(['openid']))
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration(28800, []))
        HttpServletRequest request = Mock()
        request.getRequestURI() >> '/ctx/oauth2/authorization/keycloak'
        request.getContextPath() >> '/ctx'

        when:
        OAuth2AuthorizationRequest authorizationRequest = resolver.resolve(request)

        then:
        authorizationRequest != null
        authorizationRequest.redirectUri == 'https://ops.snpsgroup.com/login/oauth2/code/keycloak'
    }

    def "a request URI without a registration segment resolves to nothing"() {
        given:
        registrations.put('keycloak', registration(['openid']))
        RundeckOidcAuthorizationRequestResolver resolver =
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration(28800, []))
        HttpServletRequest request = Mock()
        request.getRequestURI() >> null
        request.getContextPath() >> ''

        expect:
        resolver.resolve(request) == null
    }

    private HttpServletRequest request(final String requestUri, final String contextPath) {
        HttpServletRequest request = Mock()
        request.getRequestURI() >> requestUri
        request.getContextPath() >> contextPath
        return request
    }

    private static ClientRegistration registration(final List<String> scopes) {
        ClientRegistration.withRegistrationId('keycloak')
                .clientId('rundeck-ops')
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri('{baseUrl}/login/oauth2/code/{registrationId}')
                .scope(scopes.toArray(new String[0]))
                .authorizationUri('https://auth.snpsgroup.com/authorize')
                .tokenUri('https://auth.snpsgroup.com/token')
                .jwkSetUri('https://auth.snpsgroup.com/jwks')
                .build()
    }

    private static OidcConfiguration configuration(final int maximumAuthenticationAgeSeconds, final List<String> requiredAcr) {
        OidcConfiguration.from([
                enabled: true,
                primaryAuthenticationMode: 'native_oidc',
                canonicalBaseUrl: 'https://ops.snpsgroup.com',
                maximumAuthenticationAgeSeconds: maximumAuthenticationAgeSeconds,
                providers: [keycloak: [
                        issuerUri: 'https://auth.snpsgroup.com/realms/platform',
                        requiredAcr: requiredAcr
                ]]
        ], false, false, true)
    }

    /** Mirrors the provider-side nonce validation: base64url SHA-256 of the stored attribute. */
    private static String nonceHash(final String nonce) {
        final MessageDigest digest = MessageDigest.getInstance('SHA-256')
        Base64.urlEncoder.withoutPadding().encodeToString(digest.digest(nonce.getBytes(StandardCharsets.UTF_8)))
    }
}
