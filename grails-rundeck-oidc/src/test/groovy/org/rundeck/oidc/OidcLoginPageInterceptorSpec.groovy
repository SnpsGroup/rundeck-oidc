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

package org.rundeck.oidc

import grails.testing.web.interceptor.InterceptorUnitTest
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcConfigurationFactoryBean
import spock.lang.Specification
import spock.lang.Subject

/**
 * Enabled-mode behaviour of {@code OidcLoginPageInterceptor}: the core login page is
 * flagged with {@code showSSOButton} so the upstream SSO hook renders the button.
 *
 * <p>Disabled-mode compatibility lives in its own spec class so the runtime context
 * never carries a stale configuration bean across features.</p>
 */
@Subject(OidcLoginPageInterceptor)
class OidcLoginPageInterceptorSpec extends Specification implements InterceptorUnitTest<OidcLoginPageInterceptor> {

    void setup() {
        interceptor.grailsApplication = grailsApplication
        final OidcConfiguration cfg = buildActiveConfiguration()
        defineBeans {
            rundeckOidcConfiguration(OidcConfigurationFactoryBean) {
                configuration = cfg
            }
        }
    }

    void "interceptor applies only to the core login page"() {
        expect:
        withRequest(controller: 'user', action: 'login')
        interceptor.doesMatch()

        and:
        !interceptorAppliesTo(controller: 'user', action: 'loggedout')
        !interceptorAppliesTo(controller: 'menu', action: 'index')
        !interceptorAppliesTo(controller: 'api', action: 'apiSystemInfo')
    }

    void "marks the login page for the SSO button only while OIDC is active"() {
        when:
        withRequest(controller: 'user', action: 'login')
        boolean proceed = interceptor.before()

        then:
        proceed
        request.getAttribute(OidcLoginController.SHOW_SSO_BUTTON_ATTRIBUTE) == Boolean.TRUE
    }

    private boolean interceptorAppliesTo(final Map<String, String> match) {
        withRequest(match)
        interceptor.doesMatch()
    }

    private static OidcConfiguration buildActiveConfiguration() {
        OidcConfiguration.from(
                [
                        enabled         : true,
                        canonicalBaseUrl: 'https://ops.example.com',
                        providers       : [
                                keycloak: [
                                        displayName     : 'Keycloak',
                                        issuerUri       : 'https://auth.example.com/realms/platform',
                                        clientId        : 'rundeck-ops',
                                        clientSecretFile: '/run/rundeck-secrets/oidc-client-secret',
                                        roleMappings    : ['/rundeck/operators': 'rundeck-operator'],
                                ],
                        ],
                ],
                false,
                false,
                false
        )
    }
}
