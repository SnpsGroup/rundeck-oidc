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
import org.rundeck.oidc.config.OidcConfigurationException
import org.rundeck.oidc.config.OidcProviderConfiguration
import org.rundeck.oidc.secrets.OidcClientSecretResolver
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.ClientRegistrations
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod

import java.net.URI
import java.net.URISyntaxException
import java.nio.file.Path
import java.util.function.Function

/**
 * Creates native OIDC client registrations from discovery while applying Rundeck's endpoint allowlist.
 */
@CompileStatic
final class OidcClientRegistrationFactory {
    private final OidcClientSecretResolver clientSecretResolver
    private final Function<String, ClientRegistration.Builder> discovery

    OidcClientRegistrationFactory(final OidcClientSecretResolver clientSecretResolver) {
        this(clientSecretResolver, new Function<String, ClientRegistration.Builder>() {
            @Override
            ClientRegistration.Builder apply(final String issuerUri) {
                ClientRegistrations.fromOidcIssuerLocation(issuerUri)
            }
        })
    }

    OidcClientRegistrationFactory(
            final OidcClientSecretResolver clientSecretResolver,
            final Function<String, ClientRegistration.Builder> discovery
    ) {
        this.clientSecretResolver = clientSecretResolver
        this.discovery = discovery
    }

    /**
     * Creates registrations for every validated provider. Secrets are read only while building the in-memory registrations.
     *
     * @param configuration validated native OIDC configuration
     * @return immutable registrations keyed by registration ID
     */
    Map<String, ClientRegistration> createRegistrations(final OidcConfiguration configuration) {
        if (configuration == null || !configuration.enabled) {
            return Collections.emptyMap()
        }
        final Map<String, ClientRegistration> registrations = new LinkedHashMap<>()
        for (OidcProviderConfiguration provider : configuration.providers.values()) {
            registrations.put(provider.registrationId, createRegistration(provider, configuration))
        }
        Collections.unmodifiableMap(registrations)
    }

    private ClientRegistration createRegistration(
            final OidcProviderConfiguration provider,
            final OidcConfiguration configuration
    ) {
        final ClientRegistration.Builder builder = discovery.apply(provider.issuerUri.toString())
        if (builder == null) {
            throw new OidcConfigurationException("OIDC discovery did not produce a registration for '${provider.registrationId}'")
        }
        final String secret = clientSecretResolver.resolve(Path.of(provider.clientSecretFile))
        final String baseUrl = configuration.canonicalBaseUrl.toString().replaceAll('/+$', '')
        final ClientRegistration registration = builder
                .registrationId(provider.registrationId)
                .clientName(provider.displayName)
                .clientId(provider.clientId)
                .clientSecret(secret)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("${baseUrl}/login/oauth2/code/${provider.registrationId}")
                .scope(provider.scopes as String[])
                .build()

        validateEndpoint(registration.providerDetails.authorizationUri, 'authorization', configuration)
        validateEndpoint(registration.providerDetails.tokenUri, 'token', configuration)
        validateEndpoint(registration.providerDetails.jwkSetUri, 'JWKS', configuration)
        validateOptionalEndpoint(registration.providerDetails.userInfoEndpoint.uri, 'UserInfo', configuration)
        final Object endSessionEndpoint = registration.providerDetails.configurationMetadata.get('end_session_endpoint')
        if (endSessionEndpoint != null) {
            validateEndpoint(endSessionEndpoint.toString(), 'end-session', configuration)
        }
        registration
    }

    private static void validateOptionalEndpoint(
            final String endpoint,
            final String endpointName,
            final OidcConfiguration configuration
    ) {
        if (endpoint != null && !endpoint.trim().isEmpty()) {
            validateEndpoint(endpoint, endpointName, configuration)
        }
    }

    private static void validateEndpoint(
            final String endpoint,
            final String endpointName,
            final OidcConfiguration configuration
    ) {
        final URI uri
        try {
            uri = new URI(endpoint)
        } catch (URISyntaxException exception) {
            throw new OidcConfigurationException("discovered ${endpointName} endpoint is invalid")
        }
        if (uri.scheme != 'https' || uri.host == null) {
            throw new OidcConfigurationException("discovered ${endpointName} endpoint must use HTTPS")
        }
        if (!configuration.allowedProviderHosts.contains(uri.host)) {
            throw new OidcConfigurationException("discovered ${endpointName} endpoint host is not allowed")
        }
    }
}
