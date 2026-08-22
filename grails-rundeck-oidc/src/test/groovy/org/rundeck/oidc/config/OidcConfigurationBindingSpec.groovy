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

import spock.lang.Specification
import spock.lang.Subject
import spock.lang.Unroll

import java.math.BigDecimal
import java.math.BigInteger

/**
 * Binding behaviour of {@link OidcConfiguration#from}: every scalar/collection coercion path is
 * exercised with accepted shapes and rejected hostile or malformed shapes, so the startup
 * snapshot never carries surprises for the validator.
 */
@Subject(OidcConfiguration)
class OidcConfigurationBindingSpec extends Specification {

    private static final Map<String, Object> PROVIDER = [
            displayName: 'Keycloak',
            issuerUri: 'https://auth.snpsgroup.com/realms/platform',
            clientId: 'rundeck-ops',
            clientSecretFile: '/run/secrets/client',
            scopes: ['openid'],
            roleMappings: ['/rundeck/operators': 'rundeck-operator'],
    ]

    private static Map<String, Object> baseValues(final Map<String, Object> overrides = [:]) {
        Map<String, Object> values = [
                enabled: true,
                primaryAuthenticationMode: 'native_oidc',
                canonicalBaseUrl: 'https://ops.snpsgroup.com',
                providers: [keycloak: PROVIDER],
        ]
        values.putAll(overrides)
        values
    }

    @Unroll
    def "boolean binding accepts #value"() {
        when:
        OidcConfiguration configuration = OidcConfiguration.from(
                baseValues([requireMappedRole: value]), false, false, true)

        then:
        configuration.requireMappedRole == expected

        where:
        value   || expected
        true    || true
        false   || false
        'true'  || true
        'false' || false
        null    || true
    }

    @Unroll
    def "boolean binding rejects #value"() {
        when:
        OidcConfiguration.from(baseValues([requireMappedRole: value]), false, false, true)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('must be a boolean')

        where:
        value << ['yes', 1, 0, [true]]
    }

    @Unroll
    def "integer binding accepts #value as #expected"() {
        when:
        OidcConfiguration configuration = OidcConfiguration.from(
                baseValues([allowedClockSkewSeconds: value]), false, false, true)

        then:
        configuration.allowedClockSkewSeconds == expected

        where:
        value                        || expected
        42                           || 42
        (byte) 42                    || 42
        (short) 42                   || 42
        42L                          || 42
        new BigInteger('42')         || 42
        new BigDecimal('42')         || 42
        '42'                         || 42
        null                         || 60
    }

    @Unroll
    def "integer binding rejects #value"() {
        when:
        OidcConfiguration.from(baseValues([allowedClockSkewSeconds: value]), false, false, true)

        then:
        thrown(OidcConfigurationException)

        where:
        value << [
                'not-a-number',
                1.5d,
                new BigDecimal('1.5'),
                Long.MAX_VALUE,
                new BigInteger('99999999999999999999'),
                [42],
        ]
    }

    def "string binding rejects non-character values"() {
        when:
        OidcConfiguration.from(baseValues([canonicalBaseUrl: 42]), false, false, true)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('must be a string')
    }

    def "uri binding rejects malformed URIs"() {
        when:
        OidcConfiguration.from(baseValues([canonicalBaseUrl: 'ht tp://broken']), false, false, true)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('must be a valid URI')
    }

    def "map sections reject scalar values"() {
        when:
        OidcConfiguration.from(baseValues([session: 'not-a-map']), false, false, true)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('session must be a map')
    }

    def "string sets reject non-collections and non-string elements"() {
        when:
        OidcConfiguration.from(baseValues([allowedRoles: 'rundeck-operator']), false, false, true)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('must be a collection of strings')

        when:
        OidcConfiguration.from(baseValues([allowedRoles: ['ok', 42]]), false, false, true)

        then:
        OidcConfigurationException exception2 = thrown()
        exception2.message.contains('must be a string')
    }

    def "provider sections reject scalar provider definitions"() {
        when:
        OidcConfiguration.from(baseValues([providers: [keycloak: 'not-a-map']]), false, false, true)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('must be a map')
    }

    def "role mappings reject non-map values"() {
        when:
        OidcConfiguration.from(baseValues([
                providers: [keycloak: PROVIDER + [roleMappings: 'rundeck-operator']]
        ]), false, false, true)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('must be a map')
    }

    def "role mappings reject non-string values"() {
        when:
        OidcConfiguration.from(baseValues([
                providers: [keycloak: PROVIDER + [roleMappings: ['/rundeck/operators': 42]]]
        ]), false, false, true)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('must be a string')
    }

    def "the audit section rejects scalar values"() {
        when:
        OidcConfiguration.from(baseValues([audit: 'not-a-map']), false, false, true)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('audit must be a map')
    }

    def "an empty role mapping list binds as an empty map"() {
        when:
        OidcConfiguration configuration = OidcConfiguration.from(baseValues([
                providers: [keycloak: PROVIDER + [roleMappings: [:]]]
        ]), false, false, true)

        then:
        configuration.providers.keycloak.roleMappings.isEmpty()
    }

    def "an empty property tree yields the disabled defaults"() {
        when:
        OidcConfiguration configuration = OidcConfiguration.from(null, false, false, true)

        then:
        !configuration.enabled
        configuration.primaryAuthenticationMode == OidcConfiguration.PrimaryAuthenticationMode.LOCAL_REALM
        configuration.providers.isEmpty()
        configuration.auditHmacKeyFile == null
        configuration.auditPreviousHmacKeyFile == null
    }

    def "an unknown primary authentication mode is rejected"() {
        when:
        OidcConfiguration.from(baseValues([primaryAuthenticationMode: 'kerberos']), false, false, true)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('primaryAuthenticationMode must be one of')
    }

    def "the post-logout default strips trailing slashes from the canonical base"() {
        when:
        OidcConfiguration configuration = OidcConfiguration.from(
                baseValues([canonicalBaseUrl: 'https://ops.snpsgroup.com///']), false, false, true)

        then:
        configuration.logoutPostLogoutRedirectUri.toString() == 'https://ops.snpsgroup.com/user/loggedout'
    }

    def "audit binding captures current and previous key files"() {
        when:
        OidcConfiguration configuration = OidcConfiguration.from(baseValues([
                audit: [hmacKeyFile: '/run/secrets/audit', previousHmacKeyFile: '/run/secrets/audit.old']
        ]), false, false, true)

        then:
        configuration.auditHmacKeyFile == '/run/secrets/audit'
        configuration.auditPreviousHmacKeyFile == '/run/secrets/audit.old'
    }

    def "provider defaults apply for optional claims and algorithms"() {
        when:
        OidcConfiguration configuration = OidcConfiguration.from(baseValues([
                providers: [keycloak: [
                        displayName: 'Keycloak',
                        issuerUri: 'https://auth.snpsgroup.com/realms/platform',
                        clientId: 'rundeck-ops',
                        clientSecretFile: '/run/secrets/client',
                        scopes: ['openid'],
                        roleMappings: ['/rundeck/operators': 'rundeck-operator'],
                ]]
        ]), false, false, true)

        then:
        OidcProviderConfiguration provider = configuration.providers.keycloak
        provider.displayNameClaim == 'preferred_username'
        provider.emailClaim == 'email'
        provider.groupsClaim == 'groups'
        provider.idTokenJwsAlgorithm == 'RS256'
        provider.logoutTokenJwsAlgorithm == 'RS256'
        provider.clientAuthenticationMethod == 'client_secret_basic'
        provider.requiredAcr.isEmpty()
        provider.requiredAmr.isEmpty()
    }
}
