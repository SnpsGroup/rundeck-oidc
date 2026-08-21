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

import grails.testing.web.controllers.ControllerUnitTest
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcConfigurationFactoryBean
import spock.lang.Specification
import spock.lang.Subject

/**
 * Enabled-mode behaviour of {@code OidcLoginController}: immediate redirect for a
 * single provider, ordered chooser for several providers, bounded reason codes and
 * strictly validated correlation identifiers on the sanitized error page.
 *
 * <p>Every feature runs against the single-provider configuration registered in
 * {@code setup()}; the multi-provider feature overrides the bean with its own
 * configuration. Disabled-mode compatibility lives in its own spec class so the
 * runtime context never carries a stale configuration bean across features.</p>
 */
@Subject(OidcLoginController)
class OidcLoginControllerSpec extends Specification implements ControllerUnitTest<OidcLoginController> {

    void setup() {
        registerConfiguration(singleProviderConfiguration())
    }

    void "redirects immediately when exactly one provider is configured"() {
        when:
        controller.index()

        then:
        response.redirectedUrl == '/oauth2/authorization/keycloak'
    }

    void "redirects to the requested provider"() {
        when:
        params.registrationId = 'keycloak'
        controller.index()

        then:
        response.redirectedUrl == '/oauth2/authorization/keycloak'
    }

    void "unknown registration identifiers are rejected with 404"() {
        when:
        params.registrationId = unknownRegistrationId
        controller.index()

        then:
        response.status == 404
        response.redirectedUrl == null

        where:
        unknownRegistrationId << ['other-idp', 'KEYCLOAK', '../keycloak', 'keycloak%2f..', 'a%00b', "keycloak\n", ' keycloak', 'keycloak ']
    }

    void "renders the provider list ordered by display name when several providers are configured"() {
        given:
        registerConfiguration(multiProviderConfiguration())

        when:
        Map result = controller.index()

        then:
        view == '/oidcLogin/index.gsp'
        result.providers*.registrationId == ['a-first', 'b-second', 'c-third']
        result.providers*.displayName == ['Alpha SSO', 'Beta SSO', 'Gamma SSO']
    }

    void "error page only exposes a bounded reason code"() {
        when:
        params.reason = requestedReason
        Map result = controller.error()

        then:
        result.reasonCode == expectedReason

        where:
        requestedReason                 || expectedReason
        'no_mapped_role'                || 'no_mapped_role'
        'id_token_rejected'             || 'id_token_rejected'
        'access_denied'                 || 'access_denied'
        'invalid_state'                 || 'invalid_state'
        'invalid_nonce'                 || 'invalid_nonce'
        'invalid_authorization_code'    || 'invalid_authorization_code'
        'provider_unavailable'          || 'provider_unavailable'
        'unknown'                       || 'unknown'
        'a-reason-not-in-the-allowlist' || 'unknown'
        '<script>alert(1)</script>'     || 'unknown'
        '../../etc/passwd'              || 'unknown'
        ''                              || 'unknown'
        null                            || 'unknown'
    }

    void "error page echoes only a strictly validated correlation identifier"() {
        when:
        params.correlationId = requestedCorrelationId
        Map result = controller.error()

        then:
        result.correlationId == expectedCorrelationId

        where:
        requestedCorrelationId || expectedCorrelationId
        'oidc-1234-abcd'       || 'oidc-1234-abcd'
        'ABCdef0123456789'     || 'ABCdef0123456789'
    }

    void "a fresh correlation identifier is generated when none is supplied or it is invalid"() {
        when:
        Map first = controller.error()

        then:
        first.correlationId ==~ /[A-Za-z0-9-]{8,64}/

        when:
        params.correlationId = invalidCorrelationId
        Map second = controller.error()

        then:
        second.correlationId ==~ /[A-Za-z0-9-]{8,64}/
        second.correlationId != invalidCorrelationId

        where:
        invalidCorrelationId << [
                'short',
                '<script>',
                'with space',
                'with/slash',
                "with\nnewline' OR '1'='1",
        ]
    }

    void "error page model never carries protocol material from the request"() {
        when:
        params.code = 'authcode-value'
        params.state = 'state-value'
        params.error = 'access_denied'
        params.error_description = 'user denied'
        params.id_token_hint = 'token-value'
        Map result = controller.error()

        then:
        result.keySet() == ['reasonCode', 'correlationId'] as Set
    }

    void "error page is not cacheable"() {
        when:
        controller.error()

        then:
        response.getHeader('Cache-Control') == 'no-store'
    }

    private void registerConfiguration(final OidcConfiguration activeConfiguration) {
        defineBeans {
            rundeckOidcConfiguration(OidcConfigurationFactoryBean) {
                configuration = activeConfiguration
            }
        }
    }

    private static OidcConfiguration singleProviderConfiguration() {
        OidcConfiguration.from(
                [enabled: true, canonicalBaseUrl: 'https://ops.example.com'] << providerMap(
                        'keycloak',
                        'Keycloak',
                        'https://auth.example.com/realms/platform'
                ),
                false,
                false,
                false
        )
    }

    private static OidcConfiguration multiProviderConfiguration() {
        OidcConfiguration.from(
                [enabled: true, canonicalBaseUrl: 'https://ops.example.com'] << [
                        providers: [
                                // insertion order deliberately differs from display-name order
                                'b-second': providerValues('Beta SSO', 'https://beta.example.com'),
                                'c-third' : providerValues('Gamma SSO', 'https://gamma.example.com'),
                                'a-first' : providerValues('Alpha SSO', 'https://alpha.example.com'),
                        ],
                ],
                false,
                false,
                false
        )
    }

    private static Map<String, ?> providerMap(
            final String registrationId,
            final String displayName,
            final String issuerUri
    ) {
        [providers: [(registrationId): providerValues(displayName, issuerUri)]]
    }

    private static Map<String, ?> providerValues(final String displayName, final String issuerUri) {
        [
                displayName     : displayName,
                issuerUri       : issuerUri,
                clientId        : 'rundeck-ops',
                clientSecretFile: '/run/rundeck-secrets/oidc-client-secret',
                scopes          : ['openid', 'profile', 'email'],
                roleMappings    : ['/rundeck/operators': 'rundeck-operator'],
        ]
    }
}
