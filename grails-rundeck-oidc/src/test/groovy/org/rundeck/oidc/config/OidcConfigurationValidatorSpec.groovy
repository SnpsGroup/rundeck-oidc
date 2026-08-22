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
    private static final Path SHARED_AUDIT_KEY_FILE = createSharedSecretFile()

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

        and: 'session and logout defaults are applied'
        configuration.sessionIdleTimeoutMinutes == 30
        configuration.sessionAbsoluteTimeoutHours == 8
        configuration.logoutRpInitiatedEnabled
        !configuration.logoutBackChannelEnabled
        configuration.logoutPostLogoutRedirectUri.toString() == 'https://ops.snpsgroup.com/user/loggedout'
        configuration.logoutReplayCacheTtlSeconds == 600
        configuration.logoutReplayCacheMaximumEntries == 10000
        configuration.logoutMaximumLogoutTokenAgeSeconds == 300
    }

    def "accepts explicit session and logout controls on the canonical origin"() {
        when:
        OidcConfiguration configuration = OidcConfiguration.from(validConfiguration([
                session: [idleTimeoutMinutes: 15, absoluteTimeoutHours: 12, maximumSessions: 2],
                logout : [
                        rpInitiatedEnabled: true,
                        backChannelEnabled: true,
                        postLogoutRedirectUri: 'https://ops.snpsgroup.com/user/loggedout',
                        replayCacheTtlSeconds: 120,
                        replayCacheMaximumEntries: 500,
                        maximumLogoutTokenAgeSeconds: 120,
                ]
        ]), false, false, true)
        validator.validate(configuration)

        then:
        configuration.sessionIdleTimeoutMinutes == 15
        configuration.sessionAbsoluteTimeoutHours == 12
        configuration.logoutBackChannelEnabled
        configuration.logoutReplayCacheTtlSeconds == 120
        configuration.logoutReplayCacheMaximumEntries == 500
        configuration.logoutMaximumLogoutTokenAgeSeconds == 120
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
        'a zero idle timeout'                    | validConfiguration([session: [idleTimeoutMinutes: 0]])                        | false                   | false       || 'session.idleTimeoutMinutes'
        'an excessive idle timeout'              | validConfiguration([session: [idleTimeoutMinutes: 481]])                      | false                   | false       || 'session.idleTimeoutMinutes'
        'a zero absolute timeout'                | validConfiguration([session: [absoluteTimeoutHours: 0]])                      | false                   | false       || 'session.absoluteTimeoutHours'
        'an excessive absolute timeout'          | validConfiguration([session: [absoluteTimeoutHours: 25]])                     | false                   | false       || 'session.absoluteTimeoutHours'
        'a short replay cache TTL'               | validConfiguration([logout: [replayCacheTtlSeconds: 29]])                     | false                   | false       || 'logout.replayCacheTtlSeconds'
        'an excessive replay cache TTL'          | validConfiguration([logout: [replayCacheTtlSeconds: 3601]])                   | false                   | false       || 'logout.replayCacheTtlSeconds'
        'a tiny replay cache'                    | validConfiguration([logout: [replayCacheMaximumEntries: 99]])                 | false                   | false       || 'logout.replayCacheMaximumEntries'
        'an excessive replay cache'              | validConfiguration([logout: [replayCacheMaximumEntries: 1000001]])            | false                   | false       || 'logout.replayCacheMaximumEntries'
        'a short logout token age'               | validConfiguration([logout: [maximumLogoutTokenAgeSeconds: 29]])              | false                   | false       || 'logout.maximumLogoutTokenAgeSeconds'
        'an excessive logout token age'          | validConfiguration([logout: [maximumLogoutTokenAgeSeconds: 3601]])            | false                   | false       || 'logout.maximumLogoutTokenAgeSeconds'
        'a foreign-origin post-logout redirect'  | validConfiguration([logout: [postLogoutRedirectUri: 'https://evil.example.com/bye']]) | false         | false       || 'canonicalBaseUrl origin'
        'an HTTP post-logout redirect'           | validConfiguration([logout: [postLogoutRedirectUri: 'http://ops.snpsgroup.com/user/loggedout']]) | false    | false       || 'logout.postLogoutRedirectUri must use HTTPS'
        'a relative post-logout redirect'        | validConfiguration([logout: [postLogoutRedirectUri: '/user/loggedout']])      | false                   | false       || 'logout.postLogoutRedirectUri must be an absolute URI'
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

    def "rejects a missing or blank audit HMAC key file when enabled"() {
        when:
        validator.validate(OidcConfiguration.from(validConfiguration([
                audit: auditOverrides
        ]), false, false, true))

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('audit.hmacKeyFile')

        where:
        auditOverrides << [[hmacKeyFile: null], [hmacKeyFile: ''], [hmacKeyFile: '   ']]
    }

    def "rejects a nonexistent audit HMAC key file"() {
        when:
        validator.validate(OidcConfiguration.from(validConfiguration([
                audit: [hmacKeyFile: temporaryDirectory.resolve('missing-audit-key').toString()]
        ]), false, false, true))

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('regular file')
    }

    def "rejects reusing the client secret as the audit HMAC key"() {
        when:
        validator.validate(OidcConfiguration.from(validConfiguration([
                audit: [hmacKeyFile: SHARED_SECRET_FILE.toString()]
        ]), false, false, true))

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('distinct secret')
    }

    def "rejects a previous audit HMAC key identical to the current one"() {
        when:
        validator.validate(OidcConfiguration.from(validConfiguration([
                audit: [hmacKeyFile: SHARED_AUDIT_KEY_FILE.toString(),
                        previousHmacKeyFile: SHARED_AUDIT_KEY_FILE.toString()]
        ]), false, false, true))

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('previousHmacKeyFile')
    }

    def "accepts a distinct previous audit HMAC key for dual-read rotation"() {
        when:
        OidcConfiguration configuration = OidcConfiguration.from(validConfiguration([
                audit: [hmacKeyFile: SHARED_AUDIT_KEY_FILE.toString(),
                        previousHmacKeyFile: SHARED_SECRET_FILE.toString()]
        ]), false, false, true)
        validator.validate(configuration)

        then:
        noExceptionThrown()
        configuration.auditPreviousHmacKeyFile == SHARED_SECRET_FILE.toString()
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
            audit: [hmacKeyFile: SHARED_AUDIT_KEY_FILE.toString()],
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
