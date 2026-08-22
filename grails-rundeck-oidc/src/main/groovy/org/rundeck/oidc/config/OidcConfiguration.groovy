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
import java.net.URISyntaxException
import java.math.BigDecimal
import java.math.BigInteger

/**
 * Immutable startup snapshot for native OIDC configuration.
 */
@CompileStatic
final class OidcConfiguration {
    enum PrimaryAuthenticationMode {
        LOCAL_REALM('local_realm'),
        NATIVE_OIDC('native_oidc'),
        PROXY_PREAUTH('proxy_preauth'),
        JAAS('jaas')

        final String configurationValue

        PrimaryAuthenticationMode(final String configurationValue) {
            this.configurationValue = configurationValue
        }

        static PrimaryAuthenticationMode fromConfigurationValue(final String value) {
            for (PrimaryAuthenticationMode mode : values()) {
                if (mode.configurationValue == value) {
                    return mode
                }
            }
            throw new OidcConfigurationException("primaryAuthenticationMode must be one of ${values()*.configurationValue}")
        }
    }

    final boolean enabled
    final PrimaryAuthenticationMode primaryAuthenticationMode
    final boolean strictProduction
    final boolean productionEnvironment
    final URI canonicalBaseUrl
    final boolean requireMappedRole
    final int allowedClockSkewSeconds
    final int authorizationRequestTtlSeconds
    final int maximumOutstandingAuthorizationRequests
    final int maximumAuthenticationAgeSeconds
    final int maxGroups
    final int maxGroupLength
    final Set<String> allowedRoles
    final Set<String> allowedProviderHosts
    final Map<String, OidcProviderConfiguration> providers
    final boolean preauthenticatedEnabled
    final boolean jaasEnabled
    final boolean breakGlassEnabled
    final int sessionMaximumSessions
    final int sessionIdleTimeoutMinutes
    final int sessionAbsoluteTimeoutHours
    final boolean logoutRpInitiatedEnabled
    final boolean logoutBackChannelEnabled
    final URI logoutPostLogoutRedirectUri
    final int logoutReplayCacheTtlSeconds
    final int logoutReplayCacheMaximumEntries
    final int logoutMaximumLogoutTokenAgeSeconds
    final String auditHmacKeyFile
    final String auditPreviousHmacKeyFile

    private OidcConfiguration(
            final boolean enabled,
            final PrimaryAuthenticationMode primaryAuthenticationMode,
            final boolean strictProduction,
            final boolean productionEnvironment,
            final URI canonicalBaseUrl,
            final boolean requireMappedRole,
            final int allowedClockSkewSeconds,
            final int authorizationRequestTtlSeconds,
            final int maximumOutstandingAuthorizationRequests,
            final int maximumAuthenticationAgeSeconds,
            final int maxGroups,
            final int maxGroupLength,
            final Set<String> allowedRoles,
            final Set<String> allowedProviderHosts,
            final Map<String, OidcProviderConfiguration> providers,
            final boolean preauthenticatedEnabled,
            final boolean jaasEnabled,
            final boolean breakGlassEnabled,
            final int sessionMaximumSessions,
            final int sessionIdleTimeoutMinutes,
            final int sessionAbsoluteTimeoutHours,
            final boolean logoutRpInitiatedEnabled,
            final boolean logoutBackChannelEnabled,
            final URI logoutPostLogoutRedirectUri,
            final int logoutReplayCacheTtlSeconds,
            final int logoutReplayCacheMaximumEntries,
            final int logoutMaximumLogoutTokenAgeSeconds,
            final String auditHmacKeyFile,
            final String auditPreviousHmacKeyFile
    ) {
        this.enabled = enabled
        this.primaryAuthenticationMode = primaryAuthenticationMode
        this.strictProduction = strictProduction
        this.productionEnvironment = productionEnvironment
        this.canonicalBaseUrl = canonicalBaseUrl
        this.requireMappedRole = requireMappedRole
        this.allowedClockSkewSeconds = allowedClockSkewSeconds
        this.authorizationRequestTtlSeconds = authorizationRequestTtlSeconds
        this.maximumOutstandingAuthorizationRequests = maximumOutstandingAuthorizationRequests
        this.maximumAuthenticationAgeSeconds = maximumAuthenticationAgeSeconds
        this.maxGroups = maxGroups
        this.maxGroupLength = maxGroupLength
        this.allowedRoles = Collections.unmodifiableSet(new LinkedHashSet<>(allowedRoles))
        this.allowedProviderHosts = Collections.unmodifiableSet(new LinkedHashSet<>(allowedProviderHosts))
        this.providers = Collections.unmodifiableMap(new LinkedHashMap<>(providers))
        this.preauthenticatedEnabled = preauthenticatedEnabled
        this.jaasEnabled = jaasEnabled
        this.breakGlassEnabled = breakGlassEnabled
        this.sessionMaximumSessions = sessionMaximumSessions
        this.sessionIdleTimeoutMinutes = sessionIdleTimeoutMinutes
        this.sessionAbsoluteTimeoutHours = sessionAbsoluteTimeoutHours
        this.logoutRpInitiatedEnabled = logoutRpInitiatedEnabled
        this.logoutBackChannelEnabled = logoutBackChannelEnabled
        this.logoutPostLogoutRedirectUri = logoutPostLogoutRedirectUri
        this.logoutReplayCacheTtlSeconds = logoutReplayCacheTtlSeconds
        this.logoutReplayCacheMaximumEntries = logoutReplayCacheMaximumEntries
        this.logoutMaximumLogoutTokenAgeSeconds = logoutMaximumLogoutTokenAgeSeconds
        this.auditHmacKeyFile = auditHmacKeyFile
        this.auditPreviousHmacKeyFile = auditPreviousHmacKeyFile
    }

    /**
     * Binds the `rundeck.security.oidc` tree once, preserving only validated scalar and collection types.
     *
     * @param properties native OIDC configuration values
     * @param preauthenticatedEnabled whether Rundeck header pre-authentication is enabled
     * @param jaasEnabled whether Rundeck JAAS is enabled
     * @param productionEnvironment whether production-only transport constraints apply
     * @return immutable OIDC configuration snapshot
     */
    static OidcConfiguration from(
            final Map<String, ?> properties,
            final boolean preauthenticatedEnabled,
            final boolean jaasEnabled,
            final boolean productionEnvironment
    ) {
        final Map<String, ?> values = properties ?: Collections.<String, Object>emptyMap()
        final Map<String, ?> network = mapValue(values.get('network'), 'network', Collections.<String, Object>emptyMap())
        final Map<String, ?> breakGlass = mapValue(values.get('breakGlass'), 'breakGlass', Collections.<String, Object>emptyMap())
        final Map<String, ?> session = mapValue(values.get('session'), 'session', Collections.<String, Object>emptyMap())
        final Map<String, ?> logout = mapValue(values.get('logout'), 'logout', Collections.<String, Object>emptyMap())
        final Map<String, ?> audit = mapValue(values.get('audit'), 'audit', Collections.<String, Object>emptyMap())
        final Map<String, ?> providerValues = mapValue(values.get('providers'), 'providers', Collections.<String, Object>emptyMap())
        final Map<String, OidcProviderConfiguration> providers = new LinkedHashMap<>()

        for (Map.Entry<String, ?> entry : providerValues.entrySet()) {
            final String registrationId = stringValue(entry.key, 'provider registration ID', null)
            final Map<String, ?> provider = mapValue(entry.value, "providers.${registrationId}", null)
            providers.put(registrationId, providerFrom(registrationId, provider))
        }

        final URI canonicalBaseUrl = uriValue(values.get('canonicalBaseUrl'), 'canonicalBaseUrl', 'https://localhost')
        return new OidcConfiguration(
                booleanValue(values.get('enabled'), 'enabled', false),
                PrimaryAuthenticationMode.fromConfigurationValue(stringValue(values.get('primaryAuthenticationMode'), 'primaryAuthenticationMode', 'local_realm')),
                booleanValue(values.get('strictProduction'), 'strictProduction', true),
                productionEnvironment,
                canonicalBaseUrl,
                booleanValue(values.get('requireMappedRole'), 'requireMappedRole', true),
                integerValue(values.get('allowedClockSkewSeconds'), 'allowedClockSkewSeconds', 60),
                integerValue(values.get('authorizationRequestTtlSeconds'), 'authorizationRequestTtlSeconds', 300),
                integerValue(values.get('maximumOutstandingAuthorizationRequests'), 'maximumOutstandingAuthorizationRequests', 4),
                integerValue(values.get('maximumAuthenticationAgeSeconds'), 'maximumAuthenticationAgeSeconds', 28800),
                integerValue(values.get('maxGroups'), 'maxGroups', 64),
                integerValue(values.get('maxGroupLength'), 'maxGroupLength', 128),
                stringSet(values.get('allowedRoles'), 'allowedRoles', Collections.<String>emptySet()),
                stringSet(network.get('allowedProviderHosts'), 'network.allowedProviderHosts', Collections.<String>emptySet()),
                providers,
                preauthenticatedEnabled,
                jaasEnabled,
                booleanValue(breakGlass.get('enabled'), 'breakGlass.enabled', false),
                integerValue(session.get('maximumSessions'), 'session.maximumSessions', 1),
                integerValue(session.get('idleTimeoutMinutes'), 'session.idleTimeoutMinutes', 30),
                integerValue(session.get('absoluteTimeoutHours'), 'session.absoluteTimeoutHours', 8),
                booleanValue(logout.get('rpInitiatedEnabled'), 'logout.rpInitiatedEnabled', true),
                booleanValue(logout.get('backChannelEnabled'), 'logout.backChannelEnabled', false),
                uriValue(logout.get('postLogoutRedirectUri'), 'logout.postLogoutRedirectUri',
                        defaultPostLogoutRedirectUri(canonicalBaseUrl)),
                integerValue(logout.get('replayCacheTtlSeconds'), 'logout.replayCacheTtlSeconds', 600),
                integerValue(logout.get('replayCacheMaximumEntries'), 'logout.replayCacheMaximumEntries', 10000),
                integerValue(logout.get('maximumLogoutTokenAgeSeconds'), 'logout.maximumLogoutTokenAgeSeconds', 300),
                stringValue(audit.get('hmacKeyFile'), 'audit.hmacKeyFile', null),
                stringValue(audit.get('previousHmacKeyFile'), 'audit.previousHmacKeyFile', null)
        )
    }

    /**
     * Derives the exact post-logout redirect URI from the canonical base URL when it is not
     * configured explicitly, keeping the RP-initiated logout landing on Rundeck's own page.
     *
     * @param canonicalBaseUrl the validated canonical base URL
     * @return the default post-logout redirect URI value
     */
    private static String defaultPostLogoutRedirectUri(final URI canonicalBaseUrl) {
        final String base = canonicalBaseUrl == null ? 'https://localhost' : canonicalBaseUrl.toString()
        return "${base.replaceAll('/+$', '')}/user/loggedout"
    }

    private static OidcProviderConfiguration providerFrom(final String registrationId, final Map<String, ?> values) {
        return new OidcProviderConfiguration(
                registrationId,
                stringValue(values.get('displayName'), "providers.${registrationId}.displayName", registrationId),
                uriValue(values.get('issuerUri'), "providers.${registrationId}.issuerUri", null),
                stringValue(values.get('clientId'), "providers.${registrationId}.clientId", null),
                stringValue(values.get('clientAuthenticationMethod'), "providers.${registrationId}.clientAuthenticationMethod", 'client_secret_basic'),
                stringValue(values.get('clientSecretFile'), "providers.${registrationId}.clientSecretFile", null),
                stringSet(values.get('scopes'), "providers.${registrationId}.scopes", Collections.<String>emptySet()),
                stringValue(values.get('displayNameClaim'), "providers.${registrationId}.displayNameClaim", 'preferred_username'),
                stringValue(values.get('emailClaim'), "providers.${registrationId}.emailClaim", 'email'),
                stringValue(values.get('groupsClaim'), "providers.${registrationId}.groupsClaim", 'groups'),
                stringValue(values.get('idTokenJwsAlgorithm'), "providers.${registrationId}.idTokenJwsAlgorithm", 'RS256'),
                stringValue(values.get('logoutTokenJwsAlgorithm'), "providers.${registrationId}.logoutTokenJwsAlgorithm", 'RS256'),
                stringSet(values.get('requiredAcr'), "providers.${registrationId}.requiredAcr", Collections.<String>emptySet()),
                stringSet(values.get('requiredAmr'), "providers.${registrationId}.requiredAmr", Collections.<String>emptySet()),
                stringMap(values.get('roleMappings'), "providers.${registrationId}.roleMappings")
        )
    }

    private static Map<String, ?> mapValue(final Object value, final String name, final Map<String, ?> defaultValue) {
        if (value == null) {
            return defaultValue
        }
        if (!(value instanceof Map)) {
            throw new OidcConfigurationException("${name} must be a map")
        }
        return (Map<String, ?>) value
    }

    private static boolean booleanValue(final Object value, final String name, final boolean defaultValue) {
        if (value == null) {
            return defaultValue
        }
        if (value instanceof Boolean) {
            return (Boolean) value
        }
        if (value instanceof CharSequence && ('true' == value || 'false' == value)) {
            return Boolean.parseBoolean(value.toString())
        }
        throw new OidcConfigurationException("${name} must be a boolean")
    }

    private static int integerValue(final Object value, final String name, final int defaultValue) {
        if (value == null) {
            return defaultValue
        }
        if (value instanceof Byte || value instanceof Short || value instanceof Integer) {
            return ((Number) value).intValue()
        }
        if (value instanceof Long) {
            final long longValue = ((Long) value).longValue()
            if (longValue < Integer.MIN_VALUE || longValue > Integer.MAX_VALUE) {
                throw new OidcConfigurationException("${name} must be an integer within range")
            }
            return (int) longValue
        }
        if (value instanceof BigInteger) {
            try {
                return ((BigInteger) value).intValueExact()
            } catch (ArithmeticException ignored) {
                throw new OidcConfigurationException("${name} must be an integer within range")
            }
        }
        if (value instanceof BigDecimal) {
            try {
                return ((BigDecimal) value).intValueExact()
            } catch (ArithmeticException ignored) {
                throw new OidcConfigurationException("${name} must be an integer within range")
            }
        }
        if (value instanceof CharSequence) {
            try {
                return Integer.parseInt(value.toString())
            } catch (NumberFormatException ignored) {
                throw new OidcConfigurationException("${name} must be an integer")
            }
        }
        throw new OidcConfigurationException("${name} must be an integer")
    }

    private static String stringValue(final Object value, final String name, final String defaultValue) {
        if (value == null) {
            return defaultValue
        }
        if (!(value instanceof CharSequence)) {
            throw new OidcConfigurationException("${name} must be a string")
        }
        return value.toString().trim()
    }

    private static URI uriValue(final Object value, final String name, final String defaultValue) {
        final String rawValue = stringValue(value, name, defaultValue)
        if (rawValue == null || rawValue.isEmpty()) {
            return null
        }
        try {
            return new URI(rawValue)
        } catch (URISyntaxException ignored) {
            throw new OidcConfigurationException("${name} must be a valid URI")
        }
    }

    private static Set<String> stringSet(final Object value, final String name, final Set<String> defaultValue) {
        if (value == null) {
            return defaultValue
        }
        if (!(value instanceof Collection)) {
            throw new OidcConfigurationException("${name} must be a collection of strings")
        }
        final Set<String> values = new LinkedHashSet<>()
        for (Object entry : (Collection<?>) value) {
            values.add(stringValue(entry, name, null))
        }
        return values
    }

    private static Map<String, String> stringMap(final Object value, final String name) {
        final Map<String, ?> rawValues = mapValue(value, name, Collections.<String, Object>emptyMap())
        final Map<String, String> values = new LinkedHashMap<>()
        for (Map.Entry<String, ?> entry : rawValues.entrySet()) {
            values.put(stringValue(entry.key, name, null), stringValue(entry.value, name, null))
        }
        return values
    }
}
