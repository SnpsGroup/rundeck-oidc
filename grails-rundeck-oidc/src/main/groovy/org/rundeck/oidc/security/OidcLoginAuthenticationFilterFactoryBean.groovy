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

import groovy.transform.CompileStatic
import org.rundeck.oidc.config.OidcConfiguration
import org.springframework.beans.factory.FactoryBean
import org.springframework.security.authentication.AuthenticationManager
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.web.authentication.AuthenticationFailureHandler
import org.springframework.security.web.authentication.AuthenticationSuccessHandler
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy
import org.springframework.security.core.session.SessionRegistry

/**
 * Assembles the OIDC login callback filter with Rundeck's policy components: the bounded
 * authorization-request repository, the token-discarding authorized-client repository, the
 * exact-registration callback matcher and the OIDC session authentication strategy.
 *
 * <p>The registration identifier is resolved from the authorization request stored under the
 * returned {@code state}, never from the callback URI, so an unknown registration cannot reach
 * token exchange even with a valid state from another provider.</p>
 */
@CompileStatic
final class OidcLoginAuthenticationFilterFactoryBean implements FactoryBean<OAuth2LoginAuthenticationFilter> {

    OidcConfiguration configuration
    ClientRegistrationRepository clientRegistrationRepository
    OAuth2AuthorizedClientRepository authorizedClientRepository
    AuthorizationRequestRepository<OAuth2AuthorizationRequest> authorizationRequestRepository
    AuthenticationManager authenticationManager
    SessionRegistry sessionRegistry
    AuthenticationSuccessHandler authenticationSuccessHandler
    AuthenticationFailureHandler authenticationFailureHandler

    @Override
    OAuth2LoginAuthenticationFilter getObject() {
        Objects.requireNonNull(configuration, 'configuration')
        Objects.requireNonNull(clientRegistrationRepository, 'clientRegistrationRepository')
        Objects.requireNonNull(authorizedClientRepository, 'authorizedClientRepository')
        Objects.requireNonNull(authorizationRequestRepository, 'authorizationRequestRepository')
        Objects.requireNonNull(authenticationManager, 'authenticationManager')
        Objects.requireNonNull(sessionRegistry, 'sessionRegistry')

        final SessionAuthenticationStrategy sessionStrategy =
                OidcSecurityConfigurer.buildSessionAuthenticationStrategy(configuration, sessionRegistry)
        final OAuth2LoginAuthenticationFilter filter = new OAuth2LoginAuthenticationFilter(
                clientRegistrationRepository,
                authorizedClientRepository,
                OidcSecurityConfigurer.CALLBACK_PATH_PREFIX
        )
        filter.setRequiresAuthenticationRequestMatcher(OidcSecurityConfigurer.buildCallbackRequestMatcher(configuration))
        filter.setAuthenticationManager(authenticationManager)
        filter.setAuthorizationRequestRepository(authorizationRequestRepository)
        filter.setSessionAuthenticationStrategy(sessionStrategy)
        filter.setAuthenticationSuccessHandler(authenticationSuccessHandler)
        filter.setAuthenticationFailureHandler(authenticationFailureHandler)
        filter
    }

    @Override
    Class<?> getObjectType() {
        OAuth2LoginAuthenticationFilter
    }

    @Override
    boolean isSingleton() {
        true
    }
}
