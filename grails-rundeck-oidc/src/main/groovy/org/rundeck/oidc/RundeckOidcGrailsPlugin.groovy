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

package org.rundeck.oidc

import grails.plugins.Plugin
import grails.util.Environment
import groovy.transform.CompileDynamic
import groovy.transform.CompileStatic
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcConfigurationFactoryBean
import org.rundeck.oidc.config.OidcConfigurationValidator
import org.rundeck.oidc.security.DiscardingOAuth2AuthorizedClientRepository
import org.rundeck.oidc.security.OidcAuthenticationProviderFactoryBean
import org.rundeck.oidc.security.OidcClientRegistrationRepositoryFactoryBean
import org.rundeck.oidc.security.OidcLocalAuthenticationBlockFilter
import org.rundeck.oidc.security.OidcLoginAuthenticationFilterFactoryBean
import org.rundeck.oidc.security.RundeckOidcAuthorizationRequestResolver
import org.rundeck.oidc.security.RundeckOidcUserService
import org.rundeck.oidc.security.BoundedOidcAuthorizationRequestRepository
import org.rundeck.oidc.secrets.OidcClientSecretResolver
import org.springframework.boot.web.servlet.FilterRegistrationBean
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler

import java.util.Collections

/**
 * Loads the native OIDC extension only after an explicit configuration opt-in.
 */
@CompileStatic
class RundeckOidcGrailsPlugin extends Plugin {
    static final String ENABLED_PROPERTY = 'rundeck.security.oidc.enabled'

    /**
     * Determines whether the OIDC extension may register its runtime components.
     *
     * @param oidcEnabled the configured OIDC feature value
     * @return {@code true} only for an explicit enabled value
     */
    static boolean isEnabled(final Boolean oidcEnabled) {
        Boolean.TRUE == oidcEnabled
    }

    /**
     * Registers the OIDC repositories, provider and filters only when enabled. The filters are
     * merged into the security chain at runtime by
     * {@code org.rundeck.oidc.security.OidcSecurityConfigurer#configure}, invoked once from
     * {@code BootStrap}; each filter also gets a disabled servlet registration so the servlet
     * container cannot execute it outside the security chain. Host beans
     * {@code sessionRegistry} and {@code authenticationManager} come from the Rundeck
     * application context.
     *
     * Dynamic compilation is limited to Grails' runtime Spring DSL.
     *
     * @return the Grails Spring configuration closure
     */
    @CompileDynamic
    Closure doWithSpring() {
        { ->
            final Boolean oidcEnabled = config.getProperty(ENABLED_PROPERTY, Boolean.class, false)
            if (!isEnabled(oidcEnabled)) {
                return
            }

            final Map<String, ?> oidcProperties = config.rundeck?.security?.oidc instanceof Map
                    ? (Map<String, ?>) config.rundeck.security.oidc
                    : Collections.<String, Object>emptyMap()
            final boolean preauthenticatedEnabled = config.getProperty(
                    'rundeck.security.authorization.preauthenticated.enabled',
                    Boolean.class,
                    false
            )
            final boolean jaasEnabled = config.getProperty('rundeck.useJaas', Boolean.class, false)
            final OidcConfiguration validatedConfiguration = OidcConfiguration.from(
                    oidcProperties,
                    preauthenticatedEnabled,
                    jaasEnabled,
                    Environment.current != Environment.TEST
            )
            new OidcConfigurationValidator().validate(validatedConfiguration)
            rundeckOidcConfiguration(OidcConfigurationFactoryBean) {
                configuration = validatedConfiguration
            }

            oidcClientSecretResolver(OidcClientSecretResolver)
            oidcClientRegistrationRepository(OidcClientRegistrationRepositoryFactoryBean) {
                configuration = validatedConfiguration
                clientSecretResolver = ref('oidcClientSecretResolver')
            }
            oidcAuthorizationRequestRepository(
                    BoundedOidcAuthorizationRequestRepository,
                    ref('rundeckOidcConfiguration')
            )
            oidcAuthorizationRequestResolver(
                    RundeckOidcAuthorizationRequestResolver,
                    ref('oidcClientRegistrationRepository'),
                    ref('rundeckOidcConfiguration')
            )
            oidcAuthorizedClientRepository(DiscardingOAuth2AuthorizedClientRepository)
            oidcUserService(RundeckOidcUserService, ref('rundeckOidcConfiguration'))
            oidcAuthenticationProvider(OidcAuthenticationProviderFactoryBean) {
                configuration = validatedConfiguration
                oidcUserService = ref('oidcUserService')
            }
            oidcAuthenticationSuccessHandler(SavedRequestAwareAuthenticationSuccessHandler) {
                defaultTargetUrl = '/'
            }
            oidcAuthenticationFailureHandler(SimpleUrlAuthenticationFailureHandler, '/oidc/error')
            oidcLoginAuthenticationFilter(OidcLoginAuthenticationFilterFactoryBean) {
                configuration = validatedConfiguration
                clientRegistrationRepository = ref('oidcClientRegistrationRepository')
                authorizedClientRepository = ref('oidcAuthorizedClientRepository')
                authorizationRequestRepository = ref('oidcAuthorizationRequestRepository')
                authenticationManager = ref('authenticationManager')
                sessionRegistry = ref('sessionRegistry')
                authenticationSuccessHandler = ref('oidcAuthenticationSuccessHandler')
                authenticationFailureHandler = ref('oidcAuthenticationFailureHandler')
            }
            oidcAuthorizationRequestRedirectFilter(
                    OAuth2AuthorizationRequestRedirectFilter,
                    ref('oidcAuthorizationRequestResolver')
            )
            oidcLocalAuthenticationBlockFilter(OidcLocalAuthenticationBlockFilter)

            // Prevent the servlet container from executing the security-chain filters twice.
            oidcLoginAuthenticationFilterDeregistrationBean(FilterRegistrationBean) {
                filter = ref('oidcLoginAuthenticationFilter')
                enabled = false
            }
            oidcAuthorizationRequestRedirectFilterDeregistrationBean(FilterRegistrationBean) {
                filter = ref('oidcAuthorizationRequestRedirectFilter')
                enabled = false
            }
            oidcLocalAuthenticationBlockFilterDeregistrationBean(FilterRegistrationBean) {
                filter = ref('oidcLocalAuthenticationBlockFilter')
                enabled = false
            }
        }
    }
}
