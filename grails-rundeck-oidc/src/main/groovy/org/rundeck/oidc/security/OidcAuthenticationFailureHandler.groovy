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

import groovy.transform.CompileStatic
import jakarta.servlet.ServletException
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.rundeck.oidc.audit.OidcAuditPublisher
import org.rundeck.oidc.metrics.OidcMetrics
import org.springframework.security.core.AuthenticationException
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler

import java.util.regex.Pattern

/**
 * Answers every failed OIDC login with the sanitized error page, a bounded reason code and a
 * correlation identifier that ties the user-visible page to the {@code login_failed} audit
 * record and the {@code rundeck.oidc.login} failure counter.
 *
 * <p>The reason code is derived exclusively from Spring's bounded OAuth2 error codes and from
 * the module's own user-service denial reasons; exception messages beyond the known denial
 * prefix, query parameters and request content are never consulted, so a hostile provider
 * response cannot influence the reason space. The correlation identifier is generated fresh for
 * every failure: none is ever taken from the request.</p>
 */
@CompileStatic
class OidcAuthenticationFailureHandler extends SimpleUrlAuthenticationFailureHandler {

    static final String ERROR_PAGE = '/oidc/error'

    /** Prefix of the denial messages produced by {@link RundeckOidcUserService}. */
    static final String USER_SERVICE_REJECTION_PREFIX = 'OIDC user rejected: '

    private static final Pattern REGISTRATION_ID = Pattern.compile('^[a-z0-9][a-z0-9-]{0,31}$')
    private static final String CALLBACK_PATH_PREFIX = '/login/oauth2/code/'

    /** Bounded reasons the module's user service can embed in its denial message. */
    private static final Set<String> USER_SERVICE_REASONS = Collections.unmodifiableSet(new LinkedHashSet<>([
            'unknown_registration',
            'missing_subject',
            'missing_issuer',
            'invalid_groups',
            'too_many_groups',
            'invalid_group_name',
            'no_mapped_role',
    ]))

    /**
     * Maps the bounded OAuth2 error codes emitted by Spring Security 6.5.11 onto the module's
     * metric/audit reason vocabulary.
     */
    private static final Map<String, String> ERROR_CODE_REASONS = Collections.unmodifiableMap([
            invalid_state_parameter      : 'invalid_state',
            invalid_nonce                : 'invalid_nonce',
            invalid_id_token             : 'invalid_id_token',
            invalid_token_response       : 'invalid_token_response',
            authorization_request_not_found: 'authorization_request_not_found',
            invalid_request              : 'invalid_request',
            client_registration_not_found: 'unknown_registration',
            access_denied                : 'access_denied',
    ])

    /**
     * Maps metric reasons onto the even coarser allow-list the sanitized error page may render.
     */
    private static final Map<String, String> PAGE_REASON_CODES = Collections.unmodifiableMap([
            invalid_state                  : 'invalid_state',
            invalid_nonce                  : 'invalid_nonce',
            invalid_id_token               : 'id_token_rejected',
            invalid_token_response         : 'provider_unavailable',
            authorization_request_not_found: 'invalid_state',
            access_denied                  : 'access_denied',
            no_mapped_role                 : 'no_mapped_role',
    ])

    private final OidcAuditPublisher audit
    private final OidcMetrics metrics

    OidcAuthenticationFailureHandler(final OidcAuditPublisher audit, final OidcMetrics metrics) {
        this.audit = Objects.requireNonNull(audit, 'audit')
        this.metrics = Objects.requireNonNull(metrics, 'metrics')
        setDefaultFailureUrl(ERROR_PAGE)
    }

    @Override
    void onAuthenticationFailure(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final AuthenticationException exception
    ) throws ServletException, IOException {
        final String reason = reasonFor(exception)
        final String correlationId = UUID.randomUUID().toString()
        final String providerAlias = providerAliasFrom(request)

        audit.loginFailed(providerAlias, reason, correlationId)
        metrics.recordLogin('failure', reason)

        response.setHeader('Cache-Control', 'no-store')
        final String target = "${ERROR_PAGE}?reason=${pageReasonCode(reason)}&correlationId=${correlationId}"
        getRedirectStrategy().sendRedirect(request, response, target)
    }

    /**
     * Derives the bounded metric/audit reason from an authentication failure.
     *
     * @param exception the authentication failure, possibly {@code null}
     * @return a member of the bounded reason vocabulary, {@code unknown} otherwise
     */
    static String reasonFor(final AuthenticationException exception) {
        if (!(exception instanceof OAuth2AuthenticationException)) {
            return 'unknown'
        }
        final OAuth2AuthenticationException oauth2Exception = (OAuth2AuthenticationException) exception
        final String description = oauth2Exception.error?.description
        if (description != null && description.startsWith(USER_SERVICE_REJECTION_PREFIX)) {
            final String embedded = description.substring(USER_SERVICE_REJECTION_PREFIX.length()).trim()
            return USER_SERVICE_REASONS.contains(embedded) ? embedded : 'unknown'
        }
        final String errorCode = oauth2Exception.error?.errorCode
        final String mapped = errorCode == null ? null : ERROR_CODE_REASONS.get(errorCode)
        return mapped == null ? 'unknown' : mapped
    }

    /**
     * Maps a metric reason onto the coarser reason allow-list the error page may display.
     *
     * @param reason the bounded metric reason
     * @return a member of the error page allow-list
     */
    static String pageReasonCode(final String reason) {
        final String mapped = reason == null ? null : PAGE_REASON_CODES.get(reason)
        return mapped == null ? 'unknown' : mapped
    }

    /**
     * Extracts the provider alias from the callback path. Only values matching the registration
     * identifier pattern are accepted; anything else yields {@code null} and the audit record
     * simply omits the provider field.
     *
     * @param request the failed callback request
     * @return the bounded provider alias, or {@code null}
     */
    static String providerAliasFrom(final HttpServletRequest request) {
        if (request == null) {
            return null
        }
        final String servletPath = (request.servletPath ?: '') + (request.pathInfo ?: '')
        if (!servletPath.startsWith(CALLBACK_PATH_PREFIX)) {
            return null
        }
        final String registrationId = servletPath.substring(CALLBACK_PATH_PREFIX.length())
        return REGISTRATION_ID.matcher(registrationId).matches() ? registrationId : null
    }
}
