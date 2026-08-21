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
