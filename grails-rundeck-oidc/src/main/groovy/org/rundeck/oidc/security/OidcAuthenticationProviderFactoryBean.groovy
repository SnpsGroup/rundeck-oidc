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
import org.rundeck.oidc.metrics.OidcMetrics
import org.springframework.beans.factory.FactoryBean
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.oauth2.client.endpoint.DefaultAuthorizationCodeTokenResponseClient
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest
import org.springframework.security.oauth2.client.oidc.authentication.OidcAuthorizationCodeAuthenticationProvider
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse
import org.springframework.security.oauth2.core.oidc.user.OidcUser

import java.time.Duration

/**
 * Builds the OIDC authorization-code authentication provider with the strict ID token decoder
 * assembled by {@link OidcSecurityConfigurer}.
 *
 * <p>When metrics are attached, the authorization-code token exchange round-trip feeds
 * {@code rundeck.oidc.token.exchange.latency} and ID-token JWK retrieval failures feed
 * {@code rundeck.oidc.jwks_refresh{outcome=error}}.</p>
 */
@CompileStatic
final class OidcAuthenticationProviderFactoryBean implements FactoryBean<AuthenticationProvider> {

    OidcConfiguration configuration
    OAuth2UserService<OidcUserRequest, OidcUser> oidcUserService
    OidcMetrics metrics = OidcMetrics.noop()

    @Override
    AuthenticationProvider getObject() {
        Objects.requireNonNull(configuration, 'configuration')
        Objects.requireNonNull(oidcUserService, 'oidcUserService')
        final OidcAuthorizationCodeAuthenticationProvider provider = new OidcAuthorizationCodeAuthenticationProvider(
                new InstrumentedTokenResponseClient(new DefaultAuthorizationCodeTokenResponseClient(), metrics),
                oidcUserService
        )
        provider.setJwtDecoderFactory(OidcSecurityConfigurer.buildIdTokenDecoderFactory(configuration, metrics))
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

    /**
     * Times the authorization-code token exchange round-trip regardless of its outcome; failures
     * additionally surface in the login failure counter.
     */
    @CompileStatic
    private static final class InstrumentedTokenResponseClient
            implements OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> {

        private final OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> delegate
        private final OidcMetrics metrics

        InstrumentedTokenResponseClient(
                final OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> delegate,
                final OidcMetrics metrics
        ) {
            this.delegate = Objects.requireNonNull(delegate, 'delegate')
            this.metrics = Objects.requireNonNull(metrics, 'metrics')
        }

        @Override
        OAuth2AccessTokenResponse getTokenResponse(final OAuth2AuthorizationCodeGrantRequest grantRequest) {
            final long startedAtNanos = System.nanoTime()
            try {
                return delegate.getTokenResponse(grantRequest)
            } finally {
                metrics.recordTokenExchange(Duration.ofNanos(System.nanoTime() - startedAtNanos))
            }
        }
    }
}
