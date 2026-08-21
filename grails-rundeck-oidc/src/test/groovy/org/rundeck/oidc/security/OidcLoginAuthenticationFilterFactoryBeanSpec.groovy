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

import org.rundeck.oidc.config.OidcConfiguration
import org.springframework.security.authentication.ProviderManager
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler
import org.springframework.security.core.session.SessionRegistryImpl
import spock.lang.Specification

import jakarta.servlet.http.HttpServletRequest

class OidcLoginAuthenticationFilterFactoryBeanSpec extends Specification {

    def "produces a callback filter wired with the Rundeck policy components"() {
        given:
        OidcConfiguration configuration = twoProviderConfiguration()

        when:
        OAuth2LoginAuthenticationFilter filter = factoryBean(configuration).object

        then:
        filter != null
        filter.@authorizationRequestRepository instanceof BoundedOidcAuthorizationRequestRepository

        and: 'only the exact paths of the enabled registrations trigger authentication'
        filter.requiresAuthentication(requestWithPath('/login/oauth2/code/keycloak'), Mock(jakarta.servlet.http.HttpServletResponse))
        filter.requiresAuthentication(requestWithPath('/login/oauth2/code/second-idp'), Mock(jakarta.servlet.http.HttpServletResponse))
        !filter.requiresAuthentication(requestWithPath('/login/oauth2/code/unknown'), Mock(jakarta.servlet.http.HttpServletResponse))
        !filter.requiresAuthentication(requestWithPath('/j_security_check'), Mock(jakarta.servlet.http.HttpServletResponse))
    }

    def "rejects wiring without every required dependency"() {
        given:
        def factoryBean = new OidcLoginAuthenticationFilterFactoryBean(
                configuration: null,
                clientRegistrationRepository: null,
                authorizedClientRepository: null,
                authorizationRequestRepository: null,
                authenticationManager: null,
                sessionRegistry: null)

        when:
        factoryBean.object

        then:
        thrown(NullPointerException)
    }

    private OidcLoginAuthenticationFilterFactoryBean factoryBean(final OidcConfiguration configuration) {
        new OidcLoginAuthenticationFilterFactoryBean(
                configuration: configuration,
                clientRegistrationRepository: Stub(ClientRegistrationRepository),
                authorizedClientRepository: new DiscardingOAuth2AuthorizedClientRepository(),
                authorizationRequestRepository: new BoundedOidcAuthorizationRequestRepository(configuration),
                authenticationManager: new ProviderManager([Stub(AuthenticationProvider)]),
                sessionRegistry: new SessionRegistryImpl(),
                authenticationSuccessHandler: new SavedRequestAwareAuthenticationSuccessHandler(),
                authenticationFailureHandler: new SimpleUrlAuthenticationFailureHandler('/oidc/error'))
    }

    private static OidcConfiguration twoProviderConfiguration() {
        OidcConfiguration.from([
                enabled: true,
                primaryAuthenticationMode: 'native_oidc',
                canonicalBaseUrl: 'https://ops.snpsgroup.com',
                providers: [keycloak: [clientId: 'rundeck-ops'], 'second-idp': [clientId: 'rundeck-ops-2']],
        ], false, false, false)
    }

    private HttpServletRequest requestWithPath(final String servletPath) {
        HttpServletRequest request = Mock(HttpServletRequest)
        request.getServletPath() >> servletPath
        request.getPathInfo() >> null
        request.getMethod() >> 'GET'
        request
    }
}
