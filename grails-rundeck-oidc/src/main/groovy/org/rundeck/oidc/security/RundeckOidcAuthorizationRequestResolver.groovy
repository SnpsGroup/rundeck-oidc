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
import jakarta.servlet.http.HttpServletRequest
import org.rundeck.oidc.audit.OidcAuditPublisher
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcProviderConfiguration
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import java.util.function.Consumer

/**
 * Builds authorization-code requests with PKCE S256 and a canonical callback URI.
 *
 * The callback is always derived from the validated {@code canonicalBaseUrl}; request Host and
 * Forwarded headers are never consulted. Authorization parameters are restricted to {@code max_age}
 * (from {@code maximumAuthenticationAgeSeconds}) and {@code acr_values} (from the provider's
 * validated {@code requiredAcr}); no arbitrary per-provider parameter passthrough is supported.
 *
 * Unknown or malformed registration identifiers resolve to {@code null}, which the redirect filter
 * turns into a 404 before any redirect occurs.
 */
@CompileStatic
final class RundeckOidcAuthorizationRequestResolver implements OAuth2AuthorizationRequestResolver {
    private static final String AUTHORIZATION_PATH_PREFIX = '/oauth2/authorization/'
    private static final String OPENID_SCOPE = 'openid'
    private static final String MAX_AGE_PARAMETER = 'max_age'
    private static final String ACR_VALUES_PARAMETER = 'acr_values'
    private static final int RANDOM_VALUE_BYTES = 32

    private final ClientRegistrationRepository clientRegistrationRepository
    private final OidcConfiguration configuration
    private final SecureRandom secureRandom
    private final Consumer<OAuth2AuthorizationRequest.Builder> pkceCustomizer
    private final OidcAuditPublisher audit

    RundeckOidcAuthorizationRequestResolver(
            final ClientRegistrationRepository clientRegistrationRepository,
            final OidcConfiguration configuration
    ) {
        this(clientRegistrationRepository, configuration, new SecureRandom())
    }

    RundeckOidcAuthorizationRequestResolver(
            final ClientRegistrationRepository clientRegistrationRepository,
            final OidcConfiguration configuration,
            final SecureRandom secureRandom
    ) {
        this(clientRegistrationRepository, configuration, secureRandom, OAuth2AuthorizationRequestCustomizers.withPkce())
    }

    RundeckOidcAuthorizationRequestResolver(
            final ClientRegistrationRepository clientRegistrationRepository,
            final OidcConfiguration configuration,
            final SecureRandom secureRandom,
            final Consumer<OAuth2AuthorizationRequest.Builder> pkceCustomizer
    ) {
        this(clientRegistrationRepository, configuration, secureRandom, pkceCustomizer, OidcAuditPublisher.noop())
    }

    RundeckOidcAuthorizationRequestResolver(
            final ClientRegistrationRepository clientRegistrationRepository,
            final OidcConfiguration configuration,
            final SecureRandom secureRandom,
            final Consumer<OAuth2AuthorizationRequest.Builder> pkceCustomizer,
            final OidcAuditPublisher audit
    ) {
        this.clientRegistrationRepository = Objects.requireNonNull(clientRegistrationRepository, 'clientRegistrationRepository')
        this.configuration = Objects.requireNonNull(configuration, 'configuration')
        this.secureRandom = Objects.requireNonNull(secureRandom, 'secureRandom')
        this.pkceCustomizer = Objects.requireNonNull(pkceCustomizer, 'pkceCustomizer')
        this.audit = Objects.requireNonNull(audit, 'audit')
    }

    @Override
    OAuth2AuthorizationRequest resolve(final HttpServletRequest request) {
        if (request == null) {
            return null
        }
        return resolve(request, registrationIdFrom(request))
    }

    @Override
    OAuth2AuthorizationRequest resolve(final HttpServletRequest request, final String registrationId) {
        if (request == null || registrationId == null || registrationId.isEmpty()) {
            return null
        }
        final ClientRegistration registration = clientRegistrationRepository.findByRegistrationId(registrationId)
        if (registration == null) {
            return null
        }
        return authorizationRequest(registration)
    }

    private OAuth2AuthorizationRequest authorizationRequest(final ClientRegistration registration) {
        final Set<String> scopes = new LinkedHashSet<>()
        scopes.add(OPENID_SCOPE)
        scopes.addAll(registration.scopes)
        final String nonce = randomValue()

        final OAuth2AuthorizationRequest.Builder builder = OAuth2AuthorizationRequest.authorizationCode()
                .clientId(registration.clientId)
                .authorizationUri(registration.providerDetails.authorizationUri)
                .redirectUri(canonicalCallbackUri(registration.registrationId))
                .scopes(scopes)
                .state(randomValue())
        pkceCustomizer.accept(builder)
        final OAuth2AuthorizationRequest request = builder.build()

        // The nonce is part of the OIDC protocol state (validated against the ID token) and of
        // the query sent to the provider. Spring Security's authorization-code provider compares
        // the ID token nonce against the SHA-256 hash of the stored attribute (the same scheme
        // its own resolver uses), so the raw value stays in the attributes while the hash is the
        // value the provider receives and echoes back in the ID token.
        // The registration identifier travels as an attribute as well: the login filter resolves
        // the callback's registration from it once the state has been consumed.
        final Map<String, Object> attributes = new LinkedHashMap<>(request.attributes)
        attributes.put(OidcParameterNames.NONCE, nonce)
        attributes.put(OAuth2ParameterNames.REGISTRATION_ID, registration.registrationId)

        final Map<String, Object> additionalParameters = new LinkedHashMap<>(request.additionalParameters)
        additionalParameters.put(OidcParameterNames.NONCE, nonceHash(nonce))
        if (configuration.maximumAuthenticationAgeSeconds > 0) {
            additionalParameters.put(MAX_AGE_PARAMETER, configuration.maximumAuthenticationAgeSeconds)
        }
        final OidcProviderConfiguration provider = configuration.providers.get(registration.registrationId)
        if (provider != null && !provider.requiredAcr.isEmpty()) {
            additionalParameters.put(ACR_VALUES_PARAMETER, String.join(' ', provider.requiredAcr))
        }

        audit.loginStarted(registration.registrationId, UUID.randomUUID().toString())
        return OAuth2AuthorizationRequest.from(request)
                .attributes(attributes)
                .additionalParameters(additionalParameters)
                .build()
    }

    private String canonicalCallbackUri(final String registrationId) {
        final String baseUrl = configuration.canonicalBaseUrl.toString().replaceAll('/+$', '')
        return "${baseUrl}/login/oauth2/code/${registrationId}"
    }

    private String registrationIdFrom(final HttpServletRequest request) {
        final String requestUri = request.requestURI
        if (requestUri == null) {
            return null
        }
        final String contextPath = request.contextPath ?: ''
        final String path = contextPath && requestUri.startsWith(contextPath)
                ? requestUri.substring(contextPath.length())
                : requestUri
        if (!path.startsWith(AUTHORIZATION_PATH_PREFIX)) {
            return null
        }
        final String registrationId = path.substring(AUTHORIZATION_PATH_PREFIX.length())
        if (registrationId.isEmpty() || registrationId.contains('/')) {
            return null
        }
        return registrationId
    }

    private String randomValue() {
        final byte[] bytes = new byte[RANDOM_VALUE_BYTES]
        secureRandom.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    /**
     * Hashes the nonce attribute exactly the way the OIDC authorization-code provider does when
     * it validates the ID token nonce, so the provider echoes a value it can later match.
     *
     * @param nonce the raw nonce kept in the authorization request attributes
     * @return the base64url-encoded SHA-256 hash sent to the provider
     */
    private static String nonceHash(final String nonce) {
        final MessageDigest digest = MessageDigest.getInstance('SHA-256')
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(digest.digest(nonce.getBytes(StandardCharsets.UTF_8)))
    }
}
