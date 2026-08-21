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
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.oauth2.client.endpoint.DefaultAuthorizationCodeTokenResponseClient
import org.springframework.security.oauth2.client.oidc.authentication.OidcAuthorizationCodeAuthenticationProvider
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService
import org.springframework.security.oauth2.core.oidc.user.OidcUser

/**
 * Builds the OIDC authorization-code authentication provider with the strict ID token decoder
 * assembled by {@link OidcSecurityConfigurer}.
 */
@CompileStatic
final class OidcAuthenticationProviderFactoryBean implements FactoryBean<AuthenticationProvider> {

    OidcConfiguration configuration
    OAuth2UserService<OidcUserRequest, OidcUser> oidcUserService

    @Override
    AuthenticationProvider getObject() {
        Objects.requireNonNull(configuration, 'configuration')
        Objects.requireNonNull(oidcUserService, 'oidcUserService')
        final OidcAuthorizationCodeAuthenticationProvider provider = new OidcAuthorizationCodeAuthenticationProvider(
                new DefaultAuthorizationCodeTokenResponseClient(),
                oidcUserService
        )
        provider.setJwtDecoderFactory(OidcSecurityConfigurer.buildIdTokenDecoderFactory(configuration))
        provider
    }

    @Override
    Class<?> getObjectType() {
        OidcAuthorizationCodeAuthenticationProvider
    }

    @Override
    boolean isSingleton() {
        true
    }
}
