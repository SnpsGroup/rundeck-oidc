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
import groovy.util.logging.Slf4j
import jakarta.servlet.ServletException
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import jakarta.servlet.http.HttpSession
import org.rundeck.oidc.audit.OidcAuditPublisher
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.metrics.OidcMetrics
import org.rundeck.oidc.session.OidcAbsoluteSessionTimeoutFilter
import org.rundeck.oidc.session.OidcSessionIndex
import org.springframework.security.core.Authentication
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken
import org.springframework.security.oauth2.core.oidc.IdTokenClaimNames
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler

import java.time.Clock

/**
 * Hardens the session created by a successful OIDC login and records it in the session index.
 *
 * <ul>
 *   <li>The container idle timeout is pinned to {@code session.idleTimeoutMinutes} regardless
 *       of the deployment default; session fixation protection already rotated the identifier
 *       in the login filter's session strategy before this handler runs.</li>
 *   <li>The authentication start timestamp is written to the session so the absolute timeout
 *       filter can enforce {@code session.absoluteTimeoutHours}.</li>
 *   <li>The session is indexed by canonical principal and, when present, by the OpenID Provider
 *       session id ({@code sid} claim) so back-channel logout can locate it.</li>
 * </ul>
 *
 * Redirect behaviour (saved request, default target) is inherited unchanged.
 */
@Slf4j
@CompileStatic
class OidcAuthenticationSuccessHandler extends SavedRequestAwareAuthenticationSuccessHandler {

    private final OidcConfiguration configuration
    private final OidcSessionIndex sessionIndex
    private final Clock clock
    private final OidcAuditPublisher audit
    private final OidcMetrics metrics

    OidcAuthenticationSuccessHandler(final OidcConfiguration configuration, final OidcSessionIndex sessionIndex) {
        this(configuration, sessionIndex, Clock.systemUTC())
    }

    OidcAuthenticationSuccessHandler(
            final OidcConfiguration configuration,
            final OidcSessionIndex sessionIndex,
            final Clock clock
    ) {
        this(configuration, sessionIndex, clock, OidcAuditPublisher.noop(), OidcMetrics.noop())
    }

    OidcAuthenticationSuccessHandler(
            final OidcConfiguration configuration,
            final OidcSessionIndex sessionIndex,
            final Clock clock,
            final OidcAuditPublisher audit,
            final OidcMetrics metrics
    ) {
        this.configuration = Objects.requireNonNull(configuration, 'configuration')
        this.sessionIndex = Objects.requireNonNull(sessionIndex, 'sessionIndex')
        this.clock = Objects.requireNonNull(clock, 'clock')
        this.audit = Objects.requireNonNull(audit, 'audit')
        this.metrics = Objects.requireNonNull(metrics, 'metrics')
    }

    @Override
    void onAuthenticationSuccess(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final Authentication authentication
    ) throws ServletException, IOException {
        hardenSession(request, authentication)
        super.onAuthenticationSuccess(request, response, authentication)
    }

    private void hardenSession(final HttpServletRequest request, final Authentication authentication) {
        if (!(authentication instanceof OAuth2AuthenticationToken)) {
            return
        }
        final HttpSession session = request.getSession(false)
        if (session == null) {
            return
        }
        final OAuth2AuthenticationToken token = (OAuth2AuthenticationToken) authentication
        session.setMaxInactiveInterval(configuration.sessionIdleTimeoutMinutes * 60)
        session.setAttribute(OidcAbsoluteSessionTimeoutFilter.SESSION_STARTED_AT_ATTRIBUTE, clock.millis())
        sessionIndex.register(
                session.id,
                authentication.name,
                opSessionId(token),
                token.authorizedClientRegistrationId
        )
        log.debug('Registered OIDC session for registration [{}]', token.authorizedClientRegistrationId)
        publishLoginSucceeded(token, session)
    }

    /**
     * Records the completed login once the hardened session exists: the audit event carries the
     * HMAC-protected identity and the mapped Rundeck roles, and the login counter records the
     * success outcome.
     *
     * @param token the successful OIDC authentication
     * @param session the hardened session created for the login
     */
    private void publishLoginSucceeded(final OAuth2AuthenticationToken token, final HttpSession session) {
        final OidcUser user = token.principal instanceof OidcUser ? (OidcUser) token.principal : null
        final List<String> roles = new ArrayList<>()
        for (GrantedAuthority authority : token.authorities) {
            roles.add(authority.authority)
        }
        audit.loginSucceeded(
                token.authorizedClientRegistrationId,
                user?.getClaimAsString(IdTokenClaimNames.ISS),
                user?.getClaimAsString(IdTokenClaimNames.SUB),
                roles,
                session.id
        )
        metrics.recordLogin('success', OidcMetrics.REASON_NONE)
    }

    private static String opSessionId(final OAuth2AuthenticationToken token) {
        if (!(token.principal instanceof OidcUser)) {
            return null
        }
        final String sid = ((OidcUser) token.principal).getClaimAsString(OidcBackChannelLogoutFilter.OP_SESSION_ID_CLAIM)
        return (sid == null || sid.isEmpty()) ? null : sid
    }
}
