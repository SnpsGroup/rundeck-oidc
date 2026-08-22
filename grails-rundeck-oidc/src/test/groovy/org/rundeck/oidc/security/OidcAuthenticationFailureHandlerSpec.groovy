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

import io.micrometer.core.instrument.Counter
import io.micrometer.core.instrument.simple.SimpleMeterRegistry
import org.rundeck.oidc.OidcTestConfigurations
import org.rundeck.oidc.audit.OidcAuditPublisher
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.metrics.OidcMetrics
import org.rundeck.oidc.secrets.OidcClientSecretResolver
import org.rundeck.oidc.session.OidcSessionIndex
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.authentication.BadCredentialsException
import org.springframework.security.core.AuthenticationException
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2Error
import spock.lang.Specification
import spock.lang.Subject
import spock.lang.Unroll

import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.regex.Pattern

@Subject(OidcAuthenticationFailureHandler)
class OidcAuthenticationFailureHandlerSpec extends Specification {

    private static final Pattern CORRELATION_ID_PATTERN =
            Pattern.compile('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')

    private CapturingAuditPublisher audit = new CapturingAuditPublisher()
    private SimpleMeterRegistry registry = new SimpleMeterRegistry()
    private OidcMetrics metrics = new OidcMetrics(registry, new OidcSessionIndex())
    private OidcAuthenticationFailureHandler handler = new OidcAuthenticationFailureHandler(audit, metrics)

    @Unroll
    def "maps Spring error code #errorCode to bounded reason #expected"() {
        expect:
        OidcAuthenticationFailureHandler.reasonFor(oauth2Exception(errorCode, null)) == expected

        where:
        errorCode                        || expected
        'invalid_state_parameter'        || 'invalid_state'
        'invalid_nonce'                  || 'invalid_nonce'
        'invalid_id_token'               || 'invalid_id_token'
        'invalid_token_response'         || 'invalid_token_response'
        'authorization_request_not_found' || 'authorization_request_not_found'
        'invalid_request'                || 'invalid_request'
        'client_registration_not_found'  || 'unknown_registration'
        'access_denied'                  || 'access_denied'
        'some_future_spring_code'        || 'unknown'
    }

    @Unroll
    def "recovers the bounded user-service denial reason #reason from the rejection message"() {
        expect:
        OidcAuthenticationFailureHandler.reasonFor(
                oauth2Exception('access_denied', "OIDC user rejected: ${reason}")) == reason

        where:
        reason << ['unknown_registration', 'missing_subject', 'missing_issuer', 'invalid_groups',
                   'too_many_groups', 'invalid_group_name', 'no_mapped_role']
    }

    def "never trusts embedded reasons outside the bounded vocabulary"() {
        expect:
        OidcAuthenticationFailureHandler.reasonFor(
                oauth2Exception('access_denied', 'OIDC user rejected: admin_everything')) == 'unknown'
        OidcAuthenticationFailureHandler.reasonFor(
                oauth2Exception('access_denied', 'OIDC user rejected: ')) == 'unknown'
    }

    def "non-OAuth2 failures collapse to unknown"() {
        expect:
        OidcAuthenticationFailureHandler.reasonFor(new BadCredentialsException('bad')) == 'unknown'
        OidcAuthenticationFailureHandler.reasonFor(null) == 'unknown'
        OidcAuthenticationFailureHandler.reasonFor(new OAuth2AuthenticationException(new OAuth2Error('access_denied'))) == 'access_denied'
    }

    @Unroll
    def "page reason codes stay within the error page allow-list for #reason"() {
        expect:
        OidcAuthenticationFailureHandler.pageReasonCode(reason) == expected

        where:
        reason                            || expected
        'invalid_state'                   || 'invalid_state'
        'authorization_request_not_found' || 'invalid_state'
        'invalid_nonce'                   || 'invalid_nonce'
        'invalid_id_token'                || 'id_token_rejected'
        'invalid_token_response'          || 'provider_unavailable'
        'access_denied'                   || 'access_denied'
        'no_mapped_role'                  || 'no_mapped_role'
        'invalid_groups'                  || 'unknown'
        'invalid_token_response_extra'    || 'unknown'
        null                              || 'unknown'
    }

    @Unroll
    def "extracts the provider alias only from bounded callback paths: #path"() {
        given:
        MockHttpServletRequest request = new MockHttpServletRequest()
        request.servletPath = path

        expect:
        OidcAuthenticationFailureHandler.providerAliasFrom(request) == expected

        where:
        path                                   || expected
        '/login/oauth2/code/keycloak'          || 'keycloak'
        '/login/oauth2/code/Keycloak'          || null
        '/login/oauth2/code/evil/../admin'     || null
        '/login/oauth2/code/'                  || null
        '/user/login'                          || null
    }

    def "provider alias extraction is null-safe"() {
        expect:
        OidcAuthenticationFailureHandler.providerAliasFrom(null) == null
    }

    def "redirects to the sanitized error page with a fresh correlation identifier"() {
        given:
        MockHttpServletRequest request = new MockHttpServletRequest('GET', '/login/oauth2/code/keycloak')
        request.servletPath = '/login/oauth2/code/keycloak'
        MockHttpServletResponse response = new MockHttpServletResponse()
        AuthenticationException exception = oauth2Exception('invalid_id_token', 'An error occurred...')

        when:
        handler.onAuthenticationFailure(request, response, exception)

        then: 'the audit record carries the bounded reason and the same correlation identifier'
        audit.loginFailedCalls.size() == 1
        audit.loginFailedCalls[0][0] == 'keycloak'
        audit.loginFailedCalls[0][1] == 'invalid_id_token'
        CORRELATION_ID_PATTERN.matcher((String) audit.loginFailedCalls[0][2]).matches()

        and: 'the counter records the failure'
        loginFailureCount('invalid_id_token') == 1.0d

        and: 'the redirect targets the sanitized page with the coarser page code and same correlation'
        response.getHeader('Cache-Control') == 'no-store'
        response.redirectedUrl == '/oidc/error?reason=id_token_rejected&correlationId=' + audit.loginFailedCalls[0][2]
    }

    def "each failure generates its own correlation identifier"() {
        given:
        MockHttpServletRequest request = new MockHttpServletRequest('GET', '/login/oauth2/code/keycloak')
        request.servletPath = '/login/oauth2/code/keycloak'

        when:
        2.times {
            handler.onAuthenticationFailure(request, new MockHttpServletResponse(), oauth2Exception('invalid_request', null))
        }

        then:
        audit.loginFailedCalls.size() == 2
        audit.loginFailedCalls[0][2] != audit.loginFailedCalls[1][2]
    }

    def "failures outside the callback path omit the provider alias"() {
        given:
        MockHttpServletRequest request = new MockHttpServletRequest('GET', '/user/login')
        request.servletPath = '/user/login'
        MockHttpServletResponse response = new MockHttpServletResponse()

        when:
        handler.onAuthenticationFailure(request, response, oauth2Exception('invalid_request', null))

        then:
        audit.loginFailedCalls.size() == 1
        audit.loginFailedCalls[0][0] == null
        audit.loginFailedCalls[0][1] == 'invalid_request'
    }

    private static OAuth2AuthenticationException oauth2Exception(final String code, final String description) {
        new OAuth2AuthenticationException(new OAuth2Error(code, description, null))
    }

    private double loginFailureCount(final String reason) {
        Counter counter = registry.find(OidcMetrics.LOGIN_METRIC)
                .tags('outcome', 'failure', 'reason', reason)
                .counter()
        counter == null ? 0.0d : counter.count()
    }

    /**
     * Records login-failure publications so the handler's audit contract is directly observable
     * without a log sink or a code-generation mock library.
     */
    private static class CapturingAuditPublisher extends OidcAuditPublisher {
        final List<List<String>> loginFailedCalls = []

        CapturingAuditPublisher() {
            super(OidcTestConfigurations.enabledConfiguration(),
                    new OidcClientSecretResolver(),
                    Clock.fixed(Instant.EPOCH, ZoneOffset.UTC))
        }

        @Override
        void loginFailed(final String providerAlias, final String reason, final String correlationId) {
            loginFailedCalls.add([providerAlias, reason, correlationId])
        }
    }
}
