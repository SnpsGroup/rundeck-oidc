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

import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcConfigurationException
import org.rundeck.oidc.secrets.OidcClientSecretResolver
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.client.registration.ClientRegistration
import spock.lang.Specification
import spock.lang.TempDir

import java.nio.file.Files
import java.nio.file.Path
import java.util.function.Function

class OidcClientRegistrationFactorySpec extends Specification {
    @TempDir
    Path temporaryDirectory

    def "builds authorization-code registrations from a discovered provider"() {
        given:
        OidcClientRegistrationFactory factory = factory(discoveredRegistration('https://auth.snpsgroup.com/realms/platform'))

        when:
        Map<String, ClientRegistration> registrations = factory.createRegistrations(configuration())

        then:
        registrations.keySet() == ['keycloak'] as Set
        with(registrations.keycloak) {
            registrationId == 'keycloak'
            clientId == 'rundeck-ops'
            clientAuthenticationMethod == ClientAuthenticationMethod.CLIENT_SECRET_BASIC
            authorizationGrantType == AuthorizationGrantType.AUTHORIZATION_CODE
            redirectUri == 'https://ops.snpsgroup.com/login/oauth2/code/keycloak'
            providerDetails.authorizationUri == 'https://auth.snpsgroup.com/authorize'
            providerDetails.tokenUri == 'https://auth.snpsgroup.com/token'
            providerDetails.jwkSetUri == 'https://auth.snpsgroup.com/jwks'
        }
    }

    def "rejects a discovery endpoint outside the allowed provider hosts"() {
        given:
        OidcClientRegistrationFactory factory = factory(discoveredRegistration('https://evil.example/realms/platform'))

        when:
        factory.createRegistrations(configuration())

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('not allowed')
    }

    def "returns no registrations for null or disabled configuration"() {
        given:
        OidcClientRegistrationFactory factory = factory(discoveredRegistration('https://auth.snpsgroup.com/realms/platform'))
        OidcConfiguration disabled = OidcConfiguration.from([enabled: false], false, false, true)

        expect:
        factory.createRegistrations(null).isEmpty()
        factory.createRegistrations(disabled).isEmpty()
    }

    def "rejects discovery that produces no registration"() {
        given:
        Function<String, ClientRegistration.Builder> discovery = { String ignored -> null } as Function<String, ClientRegistration.Builder>
        OidcClientRegistrationFactory factory = new OidcClientRegistrationFactory(new OidcClientSecretResolver(), discovery)

        when:
        factory.createRegistrations(configuration())

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('discovery did not produce a registration')
    }

    def "rejects non-HTTPS discovered endpoints"() {
        given:
        OidcClientRegistrationFactory factory = factory(
                discoveredRegistration('http://auth.snpsgroup.com/realms/platform'))

        when:
        factory.createRegistrations(configuration())

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('must use HTTPS')
    }

    def "rejects discovered endpoints on hosts outside the allow-list"() {
        given: 'the issuer stays allowed but one discovered endpoint host is not'
        ClientRegistration registration = discoveredRegistration('https://auth.snpsgroup.com/realms/platform')
        OidcClientRegistrationFactory factory = factoryWithEndpoints(
                registration,
                overrides,
                [:])

        when:
        factory.createRegistrations(configuration())

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('not allowed')

        where:
        overrides << [
                [authorizationUri: 'https://evil.example/authorize'],
                [tokenUri: 'https://evil.example/token'],
                [jwkSetUri: 'https://evil.example/jwks'],
                [userInfoUri: 'https://evil.example/userinfo'],
        ]
    }

    def "rejects malformed discovered endpoint URIs"() {
        given:
        ClientRegistration registration = discoveredRegistration('https://auth.snpsgroup.com/realms/platform')
        OidcClientRegistrationFactory factory = factoryWithEndpoints(
                registration,
                [tokenUri: 'https://broken host/token'],
                [:])

        when:
        factory.createRegistrations(configuration())

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('endpoint is invalid')
    }

    def "validates the discovered end-session endpoint when present"() {
        given:
        ClientRegistration registration = discoveredRegistration('https://auth.snpsgroup.com/realms/platform')
        OidcClientRegistrationFactory factory = factoryWithEndpoints(
                registration,
                [:],
                [end_session_endpoint: endSessionEndpoint])

        when:
        factory.createRegistrations(configuration())

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains(messageFragment)

        where:
        endSessionEndpoint                        || messageFragment
        'https://evil.example/logout'              || 'not allowed'
        'http://auth.snpsgroup.com/logout'         || 'must use HTTPS'
    }

    def "accepts an allowed end-session endpoint and tolerates absent optional endpoints"() {
        given:
        ClientRegistration registration = discoveredRegistration('https://auth.snpsgroup.com/realms/platform')
        OidcClientRegistrationFactory factory = factoryWithEndpoints(
                registration,
                [userInfoUri: null],
                [end_session_endpoint: 'https://auth.snpsgroup.com/logout'])

        when:
        Map<String, ClientRegistration> registrations = factory.createRegistrations(configuration())

        then:
        registrations.keySet() == ['keycloak'] as Set
        registrations.keycloak.providerDetails.configurationMetadata.get('end_session_endpoint') ==
                'https://auth.snpsgroup.com/logout'
    }

    private OidcClientRegistrationFactory factoryWithEndpoints(
            final ClientRegistration discoveredRegistration,
            final Map<String, String> endpointOverrides,
            final Map<String, Object> metadata
    ) {
        Function<String, ClientRegistration.Builder> discovery = { String ignored ->
            ClientRegistration.Builder builder = ClientRegistration.withRegistrationId(discoveredRegistration.registrationId)
                    .clientId(discoveredRegistration.clientId)
                    .clientSecret(discoveredRegistration.clientSecret)
                    .clientAuthenticationMethod(discoveredRegistration.clientAuthenticationMethod)
                    .authorizationGrantType(discoveredRegistration.authorizationGrantType)
                    .redirectUri(discoveredRegistration.redirectUri)
                    .scope(discoveredRegistration.scopes)
                    .authorizationUri((String) endpointOverrides.getOrDefault(
                            'authorizationUri', discoveredRegistration.providerDetails.authorizationUri))
                    .tokenUri((String) endpointOverrides.getOrDefault(
                            'tokenUri', discoveredRegistration.providerDetails.tokenUri))
                    .jwkSetUri((String) endpointOverrides.getOrDefault(
                            'jwkSetUri', discoveredRegistration.providerDetails.jwkSetUri))
                    .userNameAttributeName('sub')
            final String userInfoUri = endpointOverrides.containsKey('userInfoUri')
                    ? (String) endpointOverrides.get('userInfoUri')
                    : discoveredRegistration.providerDetails.userInfoEndpoint.uri
            if (userInfoUri != null) {
                builder.userInfoUri(userInfoUri)
            }
            if (!metadata.isEmpty()) {
                builder.providerConfigurationMetadata(metadata)
            }
            builder
        } as Function<String, ClientRegistration.Builder>
        new OidcClientRegistrationFactory(new OidcClientSecretResolver(), discovery)
    }

    private OidcClientRegistrationFactory factory(final ClientRegistration discoveredRegistration) {
        Function<String, ClientRegistration.Builder> discovery = { String ignored ->
            ClientRegistration.withRegistrationId(discoveredRegistration.registrationId)
                    .clientId(discoveredRegistration.clientId)
                    .clientSecret(discoveredRegistration.clientSecret)
                    .clientAuthenticationMethod(discoveredRegistration.clientAuthenticationMethod)
                    .authorizationGrantType(discoveredRegistration.authorizationGrantType)
                    .redirectUri(discoveredRegistration.redirectUri)
                    .scope(discoveredRegistration.scopes)
                    .authorizationUri(discoveredRegistration.providerDetails.authorizationUri)
                    .tokenUri(discoveredRegistration.providerDetails.tokenUri)
                    .jwkSetUri(discoveredRegistration.providerDetails.jwkSetUri)
                    .userInfoUri(discoveredRegistration.providerDetails.userInfoEndpoint.uri)
                    .userNameAttributeName(discoveredRegistration.providerDetails.userInfoEndpoint.userNameAttributeName)
        } as Function<String, ClientRegistration.Builder>
        new OidcClientRegistrationFactory(new OidcClientSecretResolver(), discovery)
    }

    private static ClientRegistration discoveredRegistration(final String issuer) {
        URI baseUri = URI.create(issuer)
        String authority = "${baseUri.scheme}://${baseUri.host}"
        ClientRegistration.withRegistrationId('discovered')
                .clientId('discovered-client')
                .clientSecret('discovered-secret')
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri('{baseUrl}/login/oauth2/code/{registrationId}')
                .scope('openid')
                .authorizationUri("${authority}/authorize")
                .tokenUri("${authority}/token")
                .jwkSetUri("${authority}/jwks")
                .userInfoUri("${authority}/userinfo")
                .userNameAttributeName('sub')
                .build()
    }

    private OidcConfiguration configuration() {
        Path secretFile = temporaryDirectory.resolve('client-secret')
        Files.writeString(secretFile, 'test-secret\n')
        OidcConfiguration.from([
                enabled: true,
                primaryAuthenticationMode: 'native_oidc',
                canonicalBaseUrl: 'https://ops.snpsgroup.com',
                allowedRoles: ['rundeck-operator'],
                network: [allowedProviderHosts: ['auth.snpsgroup.com']],
                providers: [keycloak: [
                        displayName: 'Keycloak',
                        issuerUri: 'https://auth.snpsgroup.com/realms/platform',
                        clientId: 'rundeck-ops',
                        clientSecretFile: secretFile.toString(),
                        scopes: ['openid', 'profile'],
                        roleMappings: ['/rundeck/operators': 'rundeck-operator']
                ]]
        ], false, false, true)
    }
}
