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
import org.rundeck.oidc.audit.OidcAuditPublisher
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcConfigurationFactoryBean
import org.rundeck.oidc.config.OidcConfigurationValidator
import org.rundeck.oidc.health.OidcHealthIndicator
import org.rundeck.oidc.metrics.OidcMetricsFactoryBean
import org.rundeck.oidc.security.DiscardingOAuth2AuthorizedClientRepository
import org.rundeck.oidc.security.OidcAuthenticationFailureHandler
import org.rundeck.oidc.security.OidcAuthenticationProviderFactoryBean
import org.rundeck.oidc.security.OidcAuthenticationSuccessHandler
import org.rundeck.oidc.security.OidcBackChannelLogoutFilter
import org.rundeck.oidc.security.OidcClientRegistrationRepositoryFactoryBean
import org.rundeck.oidc.security.OidcLocalAuthenticationBlockFilter
import org.rundeck.oidc.security.OidcLoginAuthenticationFilterFactoryBean
import org.rundeck.oidc.security.OidcLogoutSuccessHandler
import org.rundeck.oidc.security.OidcSanitizingRequestCache
import org.rundeck.oidc.security.RundeckOidcAuthorizationRequestResolver
import org.rundeck.oidc.security.RundeckOidcUserService
import org.rundeck.oidc.security.BoundedOidcAuthorizationRequestRepository
import org.rundeck.oidc.secrets.OidcClientSecretResolver
import org.rundeck.oidc.session.OidcAbsoluteSessionTimeoutFilter
import org.rundeck.oidc.session.OidcLogoutReplayCache
import org.rundeck.oidc.session.OidcSessionIndex
import org.springframework.boot.web.servlet.FilterRegistrationBean
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter
import org.springframework.util.ClassUtils

import java.security.SecureRandom
import java.time.Clock
import java.util.Collections

/**
 * Loads the native OIDC extension only after an explicit configuration opt-in.
 */
@CompileStatic
class RundeckOidcGrailsPlugin extends Plugin {
    static final String ENABLED_PROPERTY = 'rundeck.security.oidc.enabled'

    /**
     * Bean definitions of this plugin must be registered after the spring-security-core
     * plugin's so the OIDC logout success handler overrides the default one.
     */
    List loadAfter = ['springSecurityCore']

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
            // Audit and metrics are wired before the flow components that publish into them; the
            // audit publisher loads its HMAC key material here and fails fast when it is unsafe.
            oidcAuditPublisher(OidcAuditPublisher, validatedConfiguration, ref('oidcClientSecretResolver'))
            oidcSessionIndex(OidcSessionIndex)
            oidcMetrics(OidcMetricsFactoryBean) {
                sessionIndex = ref('oidcSessionIndex')
            }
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
                    ref('rundeckOidcConfiguration'),
                    new SecureRandom(),
                    OAuth2AuthorizationRequestCustomizers.withPkce(),
                    ref('oidcAuditPublisher')
            )
            oidcAuthorizedClientRepository(DiscardingOAuth2AuthorizedClientRepository)
            oidcUserService(
                    RundeckOidcUserService,
                    ref('rundeckOidcConfiguration'),
                    null,
                    ref('oidcAuditPublisher'),
                    ref('oidcMetrics')
            )
            oidcAuthenticationProvider(OidcAuthenticationProviderFactoryBean) {
                configuration = validatedConfiguration
                oidcUserService = ref('oidcUserService')
                metrics = ref('oidcMetrics')
            }
            oidcLogoutReplayCache(OidcLogoutReplayCache, ref('rundeckOidcConfiguration'))
            // Saved requests are written by the core exception-translation filter using the
            // client-supplied Host header; the sanitizing cache filters what may be replayed
            // after login so a forged host can never become the post-login redirect target.
            oidcSanitizingRequestCache(OidcSanitizingRequestCache, ref('rundeckOidcConfiguration'))
            oidcAuthenticationSuccessHandler(
                    OidcAuthenticationSuccessHandler,
                    ref('rundeckOidcConfiguration'),
                    ref('oidcSessionIndex'),
                    Clock.systemUTC(),
                    ref('oidcAuditPublisher'),
                    ref('oidcMetrics')
            ) {
                requestCache = ref('oidcSanitizingRequestCache')
                defaultTargetUrl = '/'
            }
            oidcAuthenticationFailureHandler(
                    OidcAuthenticationFailureHandler,
                    ref('oidcAuditPublisher'),
                    ref('oidcMetrics')
            )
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
            ) {
                // The bounded repository must be shared with the login filter: the redirect
                // filter stores the authorization request under the state the callback later
                // consumes, and a per-filter default repository would lose it.
                authorizationRequestRepository = ref('oidcAuthorizationRequestRepository')
            }
            oidcLocalAuthenticationBlockFilter(OidcLocalAuthenticationBlockFilter)
            oidcAbsoluteSessionTimeoutFilter(
                    OidcAbsoluteSessionTimeoutFilter,
                    ref('rundeckOidcConfiguration'),
                    ref('oidcSessionIndex'),
                    Clock.systemUTC(),
                    ref('oidcAuditPublisher')
            )
            oidcBackChannelLogoutFilter(
                    OidcBackChannelLogoutFilter,
                    ref('rundeckOidcConfiguration'),
                    ref('oidcClientRegistrationRepository'),
                    ref('oidcSessionIndex'),
                    ref('oidcLogoutReplayCache'),
                    ref('sessionRegistry'),
                    Clock.systemUTC(),
                    null,
                    ref('oidcAuditPublisher'),
                    ref('oidcMetrics')
            )

            // RP-initiated logout: overrides the spring-security-core success handler (this plugin
            // loads after it) so the core GET /user/logout flow keeps invalidating session, cookie
            // and security context through the standard logout handlers, and only the final
            // redirect changes: towards the IdP end-session endpoint when enabled, otherwise the
            // usual post-logout page. Fallback properties mirror the core bean definition so
            // disabled/local behaviour stays identical.
            final String afterLogoutUrl = config.getProperty(
                    'grails.plugin.springsecurity.logout.afterLogoutUrl', String, '/user/loggedout')
            logoutSuccessHandler(
                    OidcLogoutSuccessHandler,
                    ref('rundeckOidcConfiguration'),
                    ref('oidcClientRegistrationRepository'),
                    ref('oidcAuditPublisher'),
                    ref('oidcMetrics')
            ) {
                redirectStrategy = ref('redirectStrategy')
                defaultTargetUrl = afterLogoutUrl
                alwaysUseDefaultTargetUrl = config.getProperty(
                        'grails.plugin.springsecurity.logout.alwaysUseDefaultTargetUrl', Boolean, false)
                targetUrlParameter = config.getProperty(
                        'grails.plugin.springsecurity.logout.targetUrlParameter', String, null)
                useReferer = config.getProperty(
                        'grails.plugin.springsecurity.logout.redirectToReferer', Boolean, false)
            }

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
            oidcAbsoluteSessionTimeoutFilterDeregistrationBean(FilterRegistrationBean) {
                filter = ref('oidcAbsoluteSessionTimeoutFilter')
                enabled = false
            }
            oidcBackChannelLogoutFilterDeregistrationBean(FilterRegistrationBean) {
                filter = ref('oidcBackChannelLogoutFilter')
                enabled = false
            }

            // IdP reachability indicator: reports UP/DEGRADED only, never participates in
            // liveness/readiness, and is skipped entirely when the actuator API is absent.
            if (ClassUtils.isPresent(
                    'org.springframework.boot.actuate.health.HealthIndicator',
                    RundeckOidcGrailsPlugin.classLoader)) {
                oidcHealthIndicator(
                        OidcHealthIndicator,
                        ref('rundeckOidcConfiguration'),
                        ref('oidcClientRegistrationRepository')
                )
            }
        }
    }
}
