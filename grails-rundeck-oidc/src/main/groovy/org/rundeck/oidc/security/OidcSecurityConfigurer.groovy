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

import com.nimbusds.jose.KeySourceException
import grails.core.GrailsApplication
import grails.plugin.springsecurity.SecurityFilterPosition
import grails.plugin.springsecurity.SpringSecurityUtils
import groovy.transform.CompileStatic
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcProviderConfiguration
import org.rundeck.oidc.metrics.OidcMetrics
import org.springframework.context.ApplicationContext
import org.springframework.security.authentication.AuthenticationManager
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.authentication.ProviderManager
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenDecoderFactory
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenValidator
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator
import org.springframework.security.oauth2.core.OAuth2TokenValidator
import org.springframework.security.oauth2.jose.jws.JwsAlgorithm
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.jwt.JwtDecoderFactory
import org.springframework.security.oauth2.jwt.JwtException
import org.springframework.security.web.authentication.session.CompositeSessionAuthenticationStrategy
import org.springframework.security.web.authentication.session.ConcurrentSessionControlAuthenticationStrategy
import org.springframework.security.web.authentication.session.RegisterSessionAuthenticationStrategy
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy
import org.springframework.security.web.authentication.session.SessionFixationProtectionStrategy
import org.springframework.security.core.session.SessionRegistry
import org.springframework.security.web.util.matcher.AntPathRequestMatcher
import org.springframework.security.web.util.matcher.OrRequestMatcher
import org.springframework.security.web.util.matcher.RequestMatcher

import java.util.function.Function

/**
 * Single composition point between the native OIDC module and the Rundeck security filter
 * chain. Called once from {@code BootStrap} after the standard provider selection, it
 * registers the OIDC authentication provider and the OIDC filters with explicit numeric
 * orders relative to {@link SecurityFilterPosition} anchors.
 *
 * <p>Client-registered filters are ordered among themselves after the standard chain filters:
 * concurrent session control ({@code CONCURRENT_SESSION_FILTER}), the absolute session timeout
 * ({@code CONCURRENT_SESSION_FILTER + 1}), the back-channel logout receiver
 * ({@code LOGOUT_FILTER - 2}, only when enabled), the local login block
 * ({@code LOGOUT_FILTER - 1}, before any OIDC processing), the authorization redirect
 * ({@code OAUTH2_AUTHORIZATION_REQUEST_FILTER}) and the login callback
 * ({@code OAUTH2_LOGIN_FILTER}); all remain before the session-management and
 * exception-translation anchors. RP-initiated logout reuses the core logout filter: the module
 * overrides the {@code logoutSuccessHandler} bean instead of adding a second logout filter.
 * Each filter bean also carries a disabled servlet registration so the servlet container
 * cannot execute it twice.</p>
 */
@CompileStatic
final class OidcSecurityConfigurer {

    static final String BEAN_CONFIGURATION = 'rundeckOidcConfiguration'
    static final String BEAN_AUTHENTICATION_PROVIDER = 'oidcAuthenticationProvider'
    static final String BEAN_CONCURRENT_SESSION_FILTER = 'concurrentSessionFilter'
    static final String BEAN_LOCAL_AUTHENTICATION_BLOCK_FILTER = 'oidcLocalAuthenticationBlockFilter'
    static final String BEAN_AUTHORIZATION_REQUEST_REDIRECT_FILTER = 'oidcAuthorizationRequestRedirectFilter'
    static final String BEAN_LOGIN_AUTHENTICATION_FILTER = 'oidcLoginAuthenticationFilter'
    static final String BEAN_ABSOLUTE_SESSION_TIMEOUT_FILTER = 'oidcAbsoluteSessionTimeoutFilter'
    static final String BEAN_BACKCHANNEL_LOGOUT_FILTER = 'oidcBackChannelLogoutFilter'

    /**
     * Canonical OIDC authorization-code callback path prefix; the enabled registration
     * identifiers are appended to compose exact per-provider paths.
     */
    static final String CALLBACK_PATH_PREFIX = '/login/oauth2/code/'

    private static final String REQUIRED_SIGNATURE_ALGORITHM = 'RS256'

    private OidcSecurityConfigurer() {}

    /**
     * Wires the OIDC runtime into the application when the module bean exists, i.e. when
     * {@code rundeck.security.oidc.enabled=true} passed startup validation.
     *
     * @param grailsApplication the Grails application holding the Spring context
     * @param authenticationManager the shared authentication manager
     * @return the validated OIDC configuration when native OIDC was activated, otherwise {@code null}
     */
    static OidcConfiguration configure(
            final GrailsApplication grailsApplication,
            final AuthenticationManager authenticationManager
    ) {
        Objects.requireNonNull(grailsApplication, 'grailsApplication')
        Objects.requireNonNull(authenticationManager, 'authenticationManager')
        final ApplicationContext context = grailsApplication.mainContext
        if (!context.containsBean(BEAN_CONFIGURATION)) {
            return null
        }
        final OidcConfiguration configuration = context.getBean(BEAN_CONFIGURATION, OidcConfiguration)
        if (!configuration.enabled) {
            return null
        }

        registerAuthenticationProvider(context, authenticationManager)
        registerConcurrentSessionFilter()
        SpringSecurityUtils.clientRegisterFilter(
                BEAN_ABSOLUTE_SESSION_TIMEOUT_FILTER,
                SecurityFilterPosition.CONCURRENT_SESSION_FILTER.order + 1
        )
        if (configuration.logoutBackChannelEnabled) {
            SpringSecurityUtils.clientRegisterFilter(
                    BEAN_BACKCHANNEL_LOGOUT_FILTER,
                    SecurityFilterPosition.LOGOUT_FILTER.order - 2
            )
        }
        if (!configuration.breakGlassEnabled) {
            SpringSecurityUtils.clientRegisterFilter(
                    BEAN_LOCAL_AUTHENTICATION_BLOCK_FILTER,
                    SecurityFilterPosition.LOGOUT_FILTER.order - 1
            )
        }
        SpringSecurityUtils.clientRegisterFilter(
                BEAN_AUTHORIZATION_REQUEST_REDIRECT_FILTER,
                SecurityFilterPosition.OAUTH2_AUTHORIZATION_REQUEST_FILTER.order
        )
        SpringSecurityUtils.clientRegisterFilter(
                BEAN_LOGIN_AUTHENTICATION_FILTER,
                SecurityFilterPosition.OAUTH2_LOGIN_FILTER.order
        )
        configuration
    }

    private static void registerAuthenticationProvider(
            final ApplicationContext context,
            final AuthenticationManager authenticationManager
    ) {
        final AuthenticationProvider provider = context.getBean(BEAN_AUTHENTICATION_PROVIDER, AuthenticationProvider)
        if (!(authenticationManager instanceof ProviderManager)) {
            throw new IllegalStateException(
                    'native OIDC requires a ProviderManager authentication manager')
        }
        final ProviderManager providerManager = (ProviderManager) authenticationManager
        if (!providerManager.providers.contains(provider)) {
            providerManager.providers.add(provider)
        }
    }

    /**
     * Concurrent session control is always active in OIDC mode. Registration is skipped when
     * {@code rundeck.security.enforceMaxSessions} already registered the shared filter.
     */
    private static void registerConcurrentSessionFilter() {
        if (!SpringSecurityUtils.configuredOrderedFilters.containsKey(
                SecurityFilterPosition.CONCURRENT_SESSION_FILTER.order)) {
            SpringSecurityUtils.clientRegisterFilter(
                    BEAN_CONCURRENT_SESSION_FILTER,
                    SecurityFilterPosition.CONCURRENT_SESSION_FILTER.order
            )
        }
    }

    /**
     * Builds the strict ID token decoder factory: the signature algorithm is resolved
     * exclusively from the validated configuration ({@code RS256}) and each registration gets
     * the Spring nonce/c_hash validator composed with Rundeck's ID token policy. The default
     * timestamp and issuer validators are superseded by {@link RundeckOidcIdTokenValidator},
     * which applies the configured clock skew.
     *
     * @param configuration validated native OIDC configuration
     * @return the decoder factory for {@link org.springframework.security.oauth2.client.oidc.authentication.OidcAuthorizationCodeAuthenticationProvider}
     */
    static JwtDecoderFactory<ClientRegistration> buildIdTokenDecoderFactory(final OidcConfiguration configuration) {
        Objects.requireNonNull(configuration, 'configuration')
        final OidcIdTokenDecoderFactory decoderFactory = new OidcIdTokenDecoderFactory()
        decoderFactory.setJwsAlgorithmResolver(
                { ClientRegistration registration ->
                    SignatureAlgorithm.valueOf(REQUIRED_SIGNATURE_ALGORITHM)
                } as Function<ClientRegistration, JwsAlgorithm>
        )
        decoderFactory.setJwtValidatorFactory(
                { ClientRegistration registration ->
                    buildIdTokenValidator(configuration, registration)
                } as Function<ClientRegistration, OAuth2TokenValidator<Jwt>>
        )
        decoderFactory
    }

    /**
     * Builds the strict ID token decoder factory with JWK retrieval failure observation.
     *
     * <p>The Spring decoder factory owns the JWK source internally, so on the ID-token path only
     * retrieval <em>failures</em> are observable through public APIs; they increment
     * {@code rundeck.oidc.jwks_refresh{outcome=error}}. Successful resolutions on this path are
     * not counted; the success side of the metric is recorded where the module owns the JWK
     * source (the back-channel logout decoder).</p>
     *
     * @param configuration validated native OIDC configuration
     * @param metrics the module metrics sink; a no-op returns the plain factory
     * @return the decoder factory observing JWK retrieval failures
     */
    static JwtDecoderFactory<ClientRegistration> buildIdTokenDecoderFactory(
            final OidcConfiguration configuration,
            final OidcMetrics metrics
    ) {
        final JwtDecoderFactory<ClientRegistration> delegate = buildIdTokenDecoderFactory(configuration)
        if (metrics == null || metrics.noop) {
            return delegate
        }
        return new JwksObservingJwtDecoderFactory(delegate, metrics)
    }

    /**
     * Wraps every ID token decoder so JWK retrieval failures become observable without touching
     * the decoding pipeline itself.
     */
    @CompileStatic
    private static final class JwksObservingJwtDecoderFactory implements JwtDecoderFactory<ClientRegistration> {

        private final JwtDecoderFactory<ClientRegistration> delegate
        private final OidcMetrics metrics

        JwksObservingJwtDecoderFactory(final JwtDecoderFactory<ClientRegistration> delegate, final OidcMetrics metrics) {
            this.delegate = Objects.requireNonNull(delegate, 'delegate')
            this.metrics = Objects.requireNonNull(metrics, 'metrics')
        }

        @Override
        JwtDecoder createDecoder(final ClientRegistration clientRegistration) {
            return new JwksObservingJwtDecoder(delegate.createDecoder(clientRegistration), metrics)
        }
    }

    /**
     * Delegates decoding unchanged and counts a JWK refresh error when the failure cause chain
     * contains a JOSE key-source error (unreachable or broken provider JWKS endpoint).
     */
    @CompileStatic
    private static final class JwksObservingJwtDecoder implements JwtDecoder {

        private static final int MAXIMUM_CAUSE_DEPTH = 10

        private final JwtDecoder delegate
        private final OidcMetrics metrics

        JwksObservingJwtDecoder(final JwtDecoder delegate, final OidcMetrics metrics) {
            this.delegate = Objects.requireNonNull(delegate, 'delegate')
            this.metrics = Objects.requireNonNull(metrics, 'metrics')
        }

        @Override
        Jwt decode(final String token) throws JwtException {
            try {
                return delegate.decode(token)
            } catch (JwtException exception) {
                if (causedByJwkSourceFailure(exception)) {
                    metrics.recordJwksRefresh('error')
                }
                throw exception
            }
        }

        private static boolean causedByJwkSourceFailure(final Throwable throwable) {
            Throwable current = throwable
            int depth = 0
            while (current != null && depth < MAXIMUM_CAUSE_DEPTH) {
                if (current instanceof KeySourceException) {
                    return true
                }
                current = current.cause
                depth++
            }
            return false
        }
    }

    /**
     * Composes the per-registration ID token validator: the standard OIDC nonce and hash
     * checks plus Rundeck's policy on issuer, audience, authorized party, subject, temporal
     * claims, authentication age, {@code acr} and {@code amr}.
     *
     * @param configuration validated native OIDC configuration
     * @param registration the client registration being authenticated
     * @return the delegating validator for the registration
     */
    static OAuth2TokenValidator<Jwt> buildIdTokenValidator(
            final OidcConfiguration configuration,
            final ClientRegistration registration
    ) {
        Objects.requireNonNull(configuration, 'configuration')
        Objects.requireNonNull(registration, 'registration')
        final OidcProviderConfiguration provider = configuration.providers.get(registration.registrationId)
        if (provider == null) {
            throw new IllegalStateException(
                    "no OIDC provider configuration for registration '${registration.registrationId}'")
        }
        final List<OAuth2TokenValidator<Jwt>> validators = new ArrayList<>(2)
        validators.add(new OidcIdTokenValidator(registration))
        validators.add(new RundeckOidcIdTokenValidator(configuration, provider))
        new DelegatingOAuth2TokenValidator<Jwt>(validators)
    }

    /**
     * Builds the OIDC session authentication strategy: concurrent session control bounded by
     * {@code rundeck.security.oidc.session.maximumSessions} (evicting the oldest session
     * instead of rejecting the login), session fixation protection and registration in the
     * shared session registry.
     *
     * @param configuration validated native OIDC configuration
     * @param sessionRegistry the shared Rundeck session registry
     * @return the composite session authentication strategy
     */
    static SessionAuthenticationStrategy buildSessionAuthenticationStrategy(
            final OidcConfiguration configuration,
            final SessionRegistry sessionRegistry
    ) {
        Objects.requireNonNull(configuration, 'configuration')
        Objects.requireNonNull(sessionRegistry, 'sessionRegistry')
        final ConcurrentSessionControlAuthenticationStrategy concurrentControl =
                new ConcurrentSessionControlAuthenticationStrategy(sessionRegistry)
        concurrentControl.setMaximumSessions(configuration.sessionMaximumSessions)
        concurrentControl.setExceptionIfMaximumExceeded(false)
        final List<SessionAuthenticationStrategy> strategies = new ArrayList<>(3)
        strategies.add(concurrentControl)
        strategies.add(new SessionFixationProtectionStrategy())
        strategies.add(new RegisterSessionAuthenticationStrategy(sessionRegistry))
        new CompositeSessionAuthenticationStrategy(strategies)
    }

    /**
     * Builds the callback request matcher composed exclusively of the exact paths of the
     * enabled registrations. An unknown registration does not match, so the request is
     * answered 404 before the login filter, even when a valid state exists for another
     * provider.
     *
     * @param configuration validated native OIDC configuration
     * @return the exact-path OR matcher
     */
    static RequestMatcher buildCallbackRequestMatcher(final OidcConfiguration configuration) {
        Objects.requireNonNull(configuration, 'configuration')
        final List<RequestMatcher> matchers = new ArrayList<>(configuration.providers.size())
        for (String registrationId : configuration.providers.keySet()) {
            matchers.add(new AntPathRequestMatcher("${CALLBACK_PATH_PREFIX}${registrationId}"))
        }
        new OrRequestMatcher(matchers)
    }
}
