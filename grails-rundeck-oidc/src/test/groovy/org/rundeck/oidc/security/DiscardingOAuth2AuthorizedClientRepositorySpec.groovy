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

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import spock.lang.Specification

import java.time.Instant

class DiscardingOAuth2AuthorizedClientRepositorySpec extends Specification {
    private final DiscardingOAuth2AuthorizedClientRepository repository = new DiscardingOAuth2AuthorizedClientRepository()

    def "never loads or saves authorized clients"() {
        given:
        Authentication principal = Mock()
        HttpServletRequest request = Mock()
        HttpServletResponse response = Mock()
        OAuth2AuthorizedClient authorizedClient = new OAuth2AuthorizedClient(
                ClientRegistration.withRegistrationId('keycloak')
                        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                        .clientId('rundeck')
                        .redirectUri('https://rundeck.example/login/oauth2/code/keycloak')
                        .authorizationUri('https://auth.example/authorize')
                        .tokenUri('https://auth.example/token')
                        .build(),
                'alice',
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, 'access-token', Instant.now(), Instant.now().plusSeconds(60))
        )

        expect:
        repository.loadAuthorizedClient('keycloak', principal, request) == null

        when:
        repository.saveAuthorizedClient(authorizedClient, principal, request, response)
        repository.removeAuthorizedClient('keycloak', principal, request, response)

        then:
        noExceptionThrown()
    }
}
