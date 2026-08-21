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
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.oauth2.client.authentication.OAuth2LoginAuthenticationToken
import org.springframework.security.oauth2.client.oidc.authentication.OidcAuthorizationCodeAuthenticationProvider
import spock.lang.Specification

class OidcAuthenticationProviderFactoryBeanSpec extends Specification {

    def "creates an OIDC authorization-code provider for the login flow only"() {
        given:
        OidcConfiguration configuration = configuration()

        when:
        def provider = new OidcAuthenticationProviderFactoryBean(
                configuration: configuration,
                oidcUserService: new RundeckOidcUserService(configuration)).object

        then:
        provider instanceof OidcAuthorizationCodeAuthenticationProvider
        provider.supports(OAuth2LoginAuthenticationToken)
        !provider.supports(UsernamePasswordAuthenticationToken)
    }

    def "requires configuration and user service"() {
        when:
        new OidcAuthenticationProviderFactoryBean(configuration: null, oidcUserService: null).object

        then:
        thrown(NullPointerException)
    }

    private OidcConfiguration configuration() {
        OidcConfiguration.from([
                enabled: true,
                primaryAuthenticationMode: 'native_oidc',
                canonicalBaseUrl: 'https://ops.snpsgroup.com',
                providers: [keycloak: [clientId: 'rundeck-ops']],
        ], false, false, false)
    }
}
