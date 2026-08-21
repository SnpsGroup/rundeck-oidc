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
import org.rundeck.oidc.secrets.OidcClientSecretResolver
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import spock.lang.Specification
import spock.lang.TempDir

import java.nio.file.Files
import java.nio.file.Path
import java.util.function.Function

class OidcClientRegistrationRepositoryFactoryBeanSpec extends Specification {

    @TempDir
    Path temporaryDirectory

    def "builds the registration repository from discovery once at startup"() {
        given:
        OidcConfiguration configuration = configuration()

        when:
        InMemoryClientRegistrationRepository repository = factoryBean(configuration).object

        then:
        repository.findByRegistrationId('keycloak').clientId == 'rundeck-ops'
        repository.findByRegistrationId('keycloak').
                authorizationGrantType == AuthorizationGrantType.AUTHORIZATION_CODE
        repository.findByRegistrationId('keycloak').
                clientAuthenticationMethod == ClientAuthenticationMethod.CLIENT_SECRET_BASIC
    }

    def "an unknown registration is absent from the repository"() {
        given:
        OidcConfiguration configuration = configuration()

        expect:
        factoryBean(configuration).object.findByRegistrationId('unknown') == null
    }

    private OidcClientRegistrationRepositoryFactoryBean factoryBean(final OidcConfiguration configuration) {
        Function<String, ClientRegistration.Builder> discovery = { String ignored ->
            ClientRegistration.withRegistrationId('keycloak')
                    .clientId('discovered-client')
                    .clientSecret('discovered-secret')
                    .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .redirectUri('{baseUrl}/login/oauth2/code/{registrationId}')
                    .scope('openid')
                    .authorizationUri('https://auth.snpsgroup.com/authorize')
                    .tokenUri('https://auth.snpsgroup.com/token')
                    .jwkSetUri('https://auth.snpsgroup.com/jwks')
                    .userInfoUri('https://auth.snpsgroup.com/userinfo')
                    .userNameAttributeName('sub')
        } as Function<String, ClientRegistration.Builder>
        new OidcClientRegistrationRepositoryFactoryBean(
                configuration: configuration,
                clientSecretResolver: new OidcClientSecretResolver(),
                discovery: discovery)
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
                providers: [
                        keycloak: [
                                displayName: 'Keycloak',
                                issuerUri: 'https://auth.snpsgroup.com/realms/platform',
                                clientId: 'rundeck-ops',
                                clientSecretFile: secretFile.toString(),
                                scopes: ['openid', 'profile'],
                                roleMappings: ['/rundeck/operators': 'rundeck-operator'],
                        ]
                ],
        ], false, false, true)
    }
}
