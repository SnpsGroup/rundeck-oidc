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

package org.rundeck.oidc.config

import groovy.transform.CompileStatic

import java.net.URI
import java.util.regex.Pattern

/**
 * Rejects unsafe native OIDC configurations before authentication components are registered.
 */
@CompileStatic
final class OidcConfigurationValidator {
    private static final Pattern REGISTRATION_ID = Pattern.compile('^[a-z0-9][a-z0-9-]{0,31}$')
    private static final Pattern CONTROL_CHARACTER = Pattern.compile('.*[\\p{Cntrl}].*')
    private static final String REQUIRED_SIGNING_ALGORITHM = 'RS256'
    private final OidcClientSecretFileValidator clientSecretFileValidator

    OidcConfigurationValidator() {
        this(new OidcClientSecretFileValidator())
    }

    OidcConfigurationValidator(final OidcClientSecretFileValidator clientSecretFileValidator) {
        this.clientSecretFileValidator = clientSecretFileValidator
    }

    /**
     * Validates an immutable native OIDC configuration snapshot.
     *
     * @param configuration the configuration to validate
     * @throws OidcConfigurationException if enabling OIDC would create an unsafe runtime
     */
    void validate(final OidcConfiguration configuration) {
        if (configuration == null) {
            throw new OidcConfigurationException('OIDC configuration is required')
        }
        if (!configuration.enabled) {
            return
        }

        if (configuration.primaryAuthenticationMode != OidcConfiguration.PrimaryAuthenticationMode.NATIVE_OIDC) {
            throw new OidcConfigurationException('enabled OIDC requires primaryAuthenticationMode=native_oidc')
        }
        if (configuration.preauthenticatedEnabled) {
            throw new OidcConfigurationException('native OIDC cannot be combined with pre-authentication')
        }
        if (configuration.jaasEnabled) {
            throw new OidcConfigurationException('native OIDC cannot be combined with JAAS')
        }
        validateUri(configuration.canonicalBaseUrl, 'canonicalBaseUrl', configuration.productionEnvironment)
        validateRange(configuration.allowedClockSkewSeconds, 'allowedClockSkewSeconds', 0, 300)
        validateRange(configuration.authorizationRequestTtlSeconds, 'authorizationRequestTtlSeconds', 1, 600)
        validateRange(configuration.maximumOutstandingAuthorizationRequests, 'maximumOutstandingAuthorizationRequests', 1, 16)
        validateRange(configuration.maximumAuthenticationAgeSeconds, 'maximumAuthenticationAgeSeconds', 1, 86400)
        validateRange(configuration.maxGroups, 'maxGroups', 1, 256)
        validateRange(configuration.maxGroupLength, 'maxGroupLength', 1, 512)
        validateRange(configuration.sessionMaximumSessions, 'session.maximumSessions', 1, 16)
        validateRange(configuration.sessionIdleTimeoutMinutes, 'session.idleTimeoutMinutes', 1, 480)
        validateRange(configuration.sessionAbsoluteTimeoutHours, 'session.absoluteTimeoutHours', 1, 24)
        validateRange(configuration.logoutReplayCacheTtlSeconds, 'logout.replayCacheTtlSeconds', 30, 3600)
        validateRange(configuration.logoutReplayCacheMaximumEntries, 'logout.replayCacheMaximumEntries', 100, 1000000)
        validateRange(configuration.logoutMaximumLogoutTokenAgeSeconds, 'logout.maximumLogoutTokenAgeSeconds', 30, 3600)
        validatePostLogoutRedirectUri(configuration)
        validateAudit(configuration)

        if (configuration.providers.isEmpty()) {
            throw new OidcConfigurationException('enabled OIDC requires at least one enabled provider')
        }
        if (configuration.requireMappedRole && configuration.allowedRoles.isEmpty()) {
            throw new OidcConfigurationException('allowedRoles must not be empty when requireMappedRole is enabled')
        }
        if (configuration.productionEnvironment && configuration.allowedProviderHosts.isEmpty()) {
            throw new OidcConfigurationException('network.allowedProviderHosts must not be empty in production')
        }

        for (OidcProviderConfiguration provider : configuration.providers.values()) {
            validateProvider(provider, configuration)
        }
    }

    private void validateProvider(final OidcProviderConfiguration provider, final OidcConfiguration configuration) {
        if (!REGISTRATION_ID.matcher(provider.registrationId).matches()) {
            throw new OidcConfigurationException("provider registration ID '${provider.registrationId}' is invalid")
        }
        requireNonBlank(provider.clientId, "providers.${provider.registrationId}.clientId")
        requireNonBlank(provider.clientSecretFile, "providers.${provider.registrationId}.clientSecretFile")
        clientSecretFileValidator.validate(provider.clientSecretFile, "providers.${provider.registrationId}.clientSecretFile")
        requireNonBlank(provider.groupsClaim, "providers.${provider.registrationId}.groupsClaim")
        requireNonBlank(provider.displayNameClaim, "providers.${provider.registrationId}.displayNameClaim")
        requireNonBlank(provider.emailClaim, "providers.${provider.registrationId}.emailClaim")

        if (provider.clientAuthenticationMethod != 'client_secret_basic') {
            throw new OidcConfigurationException("providers.${provider.registrationId}.clientAuthenticationMethod must be client_secret_basic")
        }
        if (provider.idTokenJwsAlgorithm != REQUIRED_SIGNING_ALGORITHM || provider.logoutTokenJwsAlgorithm != REQUIRED_SIGNING_ALGORITHM) {
            throw new OidcConfigurationException("providers.${provider.registrationId} token algorithms must be ${REQUIRED_SIGNING_ALGORITHM}")
        }
        if (!provider.scopes.contains('openid')) {
            throw new OidcConfigurationException("providers.${provider.registrationId}.scopes must include openid")
        }
        if (configuration.requireMappedRole && provider.roleMappings.isEmpty()) {
            throw new OidcConfigurationException("providers.${provider.registrationId}.roleMappings must not be empty when requireMappedRole is enabled")
        }

        validateUri(provider.issuerUri, "providers.${provider.registrationId}.issuerUri", configuration.productionEnvironment)
        if (configuration.productionEnvironment && !configuration.allowedProviderHosts.contains(provider.issuerUri.host)) {
            throw new OidcConfigurationException("providers.${provider.registrationId}.issuerUri host is not allowed")
        }
        validateRoleMappings(provider, configuration.allowedRoles)
    }

    private static void validateRoleMappings(final OidcProviderConfiguration provider, final Set<String> allowedRoles) {
        for (Map.Entry<String, String> mapping : provider.roleMappings.entrySet()) {
            requireNonBlank(mapping.key, "providers.${provider.registrationId}.roleMappings group")
            requireNonBlank(mapping.value, "providers.${provider.registrationId}.roleMappings role")
            if (CONTROL_CHARACTER.matcher(mapping.key).matches() || CONTROL_CHARACTER.matcher(mapping.value).matches()) {
                throw new OidcConfigurationException("providers.${provider.registrationId}.roleMappings must not contain control characters")
            }
            if (!allowedRoles.contains(mapping.value)) {
                throw new OidcConfigurationException("providers.${provider.registrationId}.roleMappings role '${mapping.value}' is not allowed")
            }
        }
    }

    /**
     * The exact post-logout redirect URI is sent to the IdP's end-session endpoint, so it must
     * stay on the canonical base origin; any other host would be an operator-controlled open
     * redirect.
     *
     * @param configuration validated native OIDC configuration
     * @throws OidcConfigurationException when the post-logout redirect URI is unsafe
     */
    private static void validatePostLogoutRedirectUri(final OidcConfiguration configuration) {
        final URI postLogoutRedirectUri = configuration.logoutPostLogoutRedirectUri
        validateUri(postLogoutRedirectUri, 'logout.postLogoutRedirectUri', configuration.productionEnvironment)
        final URI canonicalBaseUrl = configuration.canonicalBaseUrl
        if (postLogoutRedirectUri.host != canonicalBaseUrl.host ||
                effectivePort(postLogoutRedirectUri) != effectivePort(canonicalBaseUrl)) {
            throw new OidcConfigurationException(
                    'logout.postLogoutRedirectUri must stay on the canonicalBaseUrl origin')
        }
    }

    /**
     * The audit trail protects subject and session identifiers with an HMAC keyed by an
     * operational secret. Enabling OIDC therefore requires the HMAC key file to be present and
     * safe, and to be a distinct secret from every provider client secret so the compromise of
     * one does not expose the other. The optional previous key file (temporary dual-read during
     * rotation) is validated with the same policy when configured.
     *
     * @param configuration validated native OIDC configuration
     * @throws OidcConfigurationException when the audit HMAC key material is missing or unsafe
     */
    private void validateAudit(final OidcConfiguration configuration) {
        requireNonBlank(configuration.auditHmacKeyFile, 'audit.hmacKeyFile')
        clientSecretFileValidator.validate(configuration.auditHmacKeyFile, 'audit.hmacKeyFile')
        for (OidcProviderConfiguration provider : configuration.providers.values()) {
            if (provider.clientSecretFile != null && samePath(provider.clientSecretFile, configuration.auditHmacKeyFile)) {
                throw new OidcConfigurationException(
                        'audit.hmacKeyFile must be a distinct secret from the provider client secret')
            }
        }
        if (configuration.auditPreviousHmacKeyFile != null && !configuration.auditPreviousHmacKeyFile.trim().isEmpty()) {
            clientSecretFileValidator.validate(configuration.auditPreviousHmacKeyFile, 'audit.previousHmacKeyFile')
            if (samePath(configuration.auditPreviousHmacKeyFile, configuration.auditHmacKeyFile)) {
                throw new OidcConfigurationException(
                        'audit.previousHmacKeyFile must differ from audit.hmacKeyFile')
            }
        }
    }

    private static boolean samePath(final String left, final String right) {
        try {
            return java.nio.file.Path.of(left).toAbsolutePath().normalize() ==
                    java.nio.file.Path.of(right).toAbsolutePath().normalize()
        } catch (java.nio.file.InvalidPathException ignored) {
            return left == right
        }
    }

    private static int effectivePort(final URI uri) {
        uri.port == -1 ? ('https' == uri.scheme ? 443 : 80) : uri.port
    }

    private static void validateUri(final URI uri, final String name, final boolean requireHttps) {
        if (uri == null || uri.scheme == null || uri.host == null) {
            throw new OidcConfigurationException("${name} must be an absolute URI")
        }
        if (requireHttps && uri.scheme != 'https') {
            throw new OidcConfigurationException("${name} must use HTTPS")
        }
    }

    private static void validateRange(final int value, final String name, final int minimum, final int maximum) {
        if (value < minimum || value > maximum) {
            throw new OidcConfigurationException("${name} must be between ${minimum} and ${maximum}")
        }
    }

    private static void requireNonBlank(final String value, final String name) {
        if (value == null || value.trim().isEmpty()) {
            throw new OidcConfigurationException("${name} must not be blank")
        }
    }
}
