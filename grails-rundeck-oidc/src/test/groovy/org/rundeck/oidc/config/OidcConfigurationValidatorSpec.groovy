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
import spock.lang.TempDir
import spock.lang.Unroll
import spock.lang.Requires

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermission
import java.util.Locale

class OidcConfigurationValidatorSpec extends Specification {
    private static final Path SHARED_SECRET_FILE = createSharedSecretFile()

    @TempDir
    Path temporaryDirectory

    private final OidcConfigurationValidator validator = new OidcConfigurationValidator()

    def "accepts a complete native OIDC configuration"() {
        when:
        OidcConfiguration configuration = OidcConfiguration.from(validConfiguration(), false, false, true)
        validator.validate(configuration)

        then:
        configuration.enabled
        !configuration.breakGlassEnabled
        configuration.sessionMaximumSessions == 1
        configuration.providers.keySet() == ['keycloak'] as Set
        configuration.providers.keycloak.roleMappings == ['/rundeck/operators': 'rundeck-operator']
    }

    def "accepts a break-glass and concurrent session configuration"() {
        when:
        OidcConfiguration configuration = OidcConfiguration.from(
                validConfiguration([breakGlass: [enabled: true], session: [maximumSessions: 4]]),
                false,
                false,
                true)
        validator.validate(configuration)

        then:
        configuration.breakGlassEnabled
        configuration.sessionMaximumSessions == 4
    }

    @Unroll
    def "rejects #description"() {
        when:
        OidcConfiguration configuration = OidcConfiguration.from(properties, preauthenticatedEnabled, jaasEnabled, true)
        validator.validate(configuration)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains(messageFragment)

        where:
        description                              | properties                                                                    | preauthenticatedEnabled | jaasEnabled || messageFragment
        'an enabled configuration without providers' | validConfiguration([providers: [:]])                                        | false                   | false       || 'at least one enabled provider'
        'an HTTP issuer'                         | validConfiguration([providers: [keycloak: provider([issuerUri: 'http://auth.snpsgroup.com/realms/platform'])]]) | false | false || 'issuerUri must use HTTPS'
        'an invalid registration ID'             | validConfiguration([providers: ['Keycloak': provider()]])                    | false                   | false       || 'registration ID'
        'a missing client secret file'           | validConfiguration([providers: [keycloak: provider([clientSecretFile: ''])]]) | false                   | false       || 'clientSecretFile'
        'a symmetric ID token algorithm'         | validConfiguration([providers: [keycloak: provider([idTokenJwsAlgorithm: 'HS256'])]]) | false | false || 'RS256'
        'an empty groups claim'                  | validConfiguration([providers: [keycloak: provider([groupsClaim: ''])]])      | false                   | false       || 'groupsClaim'
        'an invalid group limit'                 | validConfiguration([maxGroups: 0])                                            | false                   | false       || 'maxGroups'
        'a decimal security limit'               | validConfiguration([maxGroups: 1.5G])                                         | false                   | false       || 'integer within range'
        'an overflowing security limit'          | validConfiguration([maxGroups: Long.MAX_VALUE])                               | false                   | false       || 'integer within range'
        'a provider without role mappings'       | validConfiguration([providers: [keycloak: provider([roleMappings: [:]])]])    | false                   | false       || 'roleMappings'
        'a zero session maximum'                 | validConfiguration([session: [maximumSessions: 0]])                           | false                   | false       || 'session.maximumSessions'
        'an excessive session maximum'           | validConfiguration([session: [maximumSessions: 17]])                          | false                   | false       || 'session.maximumSessions'
        'a non-boolean break-glass flag'         | validConfiguration([breakGlass: [enabled: 'yes']])                            | false                   | false       || 'breakGlass.enabled must be a boolean'
        'OIDC combined with pre-authentication'  | validConfiguration()                                                          | true                    | false       || 'pre-authentication'
        'OIDC combined with JAAS'                | validConfiguration()                                                          | false                   | true        || 'JAAS'
    }

    def "returns immutable configuration collections"() {
        given:
        OidcConfiguration configuration = OidcConfiguration.from(validConfiguration(), false, false, true)

        when:
        configuration.providers.put('other', configuration.providers.keycloak)

        then:
        thrown(UnsupportedOperationException)
    }

    def "exposes the validated snapshot through a singleton factory bean"() {
        given:
        OidcConfiguration configuration = OidcConfiguration.from(validConfiguration(), false, false, true)
        OidcConfigurationFactoryBean factoryBean = new OidcConfigurationFactoryBean(configuration: configuration)

        expect:
        factoryBean.singleton
        factoryBean.objectType == OidcConfiguration
        factoryBean.object.is(configuration)
    }

    def "rejects a nonexistent client secret file"() {
        when:
        validator.validate(OidcConfiguration.from(validConfiguration([
                providers: [keycloak: provider([clientSecretFile: temporaryDirectory.resolve('missing-secret').toString()])]
        ]), false, false, true))

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('regular file')
    }

    @Requires({ !System.getProperty('os.name').toLowerCase(Locale.ROOT).contains('windows') })
    def "rejects a symbolic link client secret file"() {
        given:
        Path target = createSecretFile('target-secret')
        Path symbolicLink = temporaryDirectory.resolve('secret-link')
        Files.createSymbolicLink(symbolicLink, target.fileName)

        when:
        validator.validate(OidcConfiguration.from(validConfiguration([
                providers: [keycloak: provider([clientSecretFile: symbolicLink.toString()])]
        ]), false, false, true))

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('symbolic link')
    }

    @Requires({ !System.getProperty('os.name').toLowerCase(Locale.ROOT).contains('windows') })
    def "rejects group-writable client secret files on POSIX filesystems"() {
        given:
        Path secretFile = createSecretFile('group-readable-secret')
        Files.setPosixFilePermissions(secretFile, [
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.GROUP_WRITE
        ] as Set)

        when:
        validator.validate(OidcConfiguration.from(validConfiguration([
                providers: [keycloak: provider([clientSecretFile: secretFile.toString()])]
        ]), false, false, true))

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('group write/execute or world permissions')
    }

    private Map<String, Object> validConfiguration(final Map<String, Object> overrides = [:]) {
        Map<String, Object> configuration = [
            enabled: true,
            primaryAuthenticationMode: 'native_oidc',
            strictProduction: true,
            canonicalBaseUrl: 'https://ops.snpsgroup.com',
            requireMappedRole: true,
            allowedClockSkewSeconds: 60,
            authorizationRequestTtlSeconds: 300,
            maximumOutstandingAuthorizationRequests: 4,
            maximumAuthenticationAgeSeconds: 28800,
            maxGroups: 64,
            maxGroupLength: 128,
            allowedRoles: ['rundeck-operator', 'rundeck-admin'],
            network: [allowedProviderHosts: ['auth.snpsgroup.com']],
            providers: [keycloak: provider()]
        ]
        configuration.putAll(overrides)
        configuration
    }

    private Map<String, Object> provider(final Map<String, Object> overrides = [:]) {
        Map<String, Object> provider = [
            displayName: 'Keycloak',
            issuerUri: 'https://auth.snpsgroup.com/realms/platform',
            clientId: 'rundeck-ops',
            clientAuthenticationMethod: 'client_secret_basic',
            clientSecretFile: SHARED_SECRET_FILE.toString(),
            scopes: ['openid', 'profile', 'email', 'groups'],
            displayNameClaim: 'preferred_username',
            emailClaim: 'email',
            groupsClaim: 'groups',
            idTokenJwsAlgorithm: 'RS256',
            logoutTokenJwsAlgorithm: 'RS256',
            requiredAcr: [],
            requiredAmr: [],
            roleMappings: ['/rundeck/operators': 'rundeck-operator']
        ]
        provider.putAll(overrides)
        provider
    }

    private Path createSecretFile(final String name) {
        Path path = temporaryDirectory.resolve(name)
        Files.writeString(path, 'test-only-secret')
        path
    }

    private static Path createSharedSecretFile() {
        Path path = Files.createTempFile('rundeck-oidc-', '.secret')
        Files.writeString(path, 'test-only-secret')
        if (Files.getFileStore(path).supportsFileAttributeView(PosixFileAttributeView.class)) {
            Files.setPosixFilePermissions(path, [
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE
            ] as Set)
        }
        path.toFile().deleteOnExit()
        path
    }
}
