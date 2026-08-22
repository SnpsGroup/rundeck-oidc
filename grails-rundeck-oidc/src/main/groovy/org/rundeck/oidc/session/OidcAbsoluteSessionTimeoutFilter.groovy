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

package org.rundeck.oidc.session

import groovy.transform.CompileStatic
import groovy.util.logging.Slf4j
import jakarta.servlet.FilterChain
import jakarta.servlet.ServletException
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import jakarta.servlet.http.HttpSession
import org.rundeck.oidc.audit.OidcAuditPublisher
import org.rundeck.oidc.config.OidcConfiguration
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.web.filter.OncePerRequestFilter

import java.time.Clock

/**
 * Enforces the absolute OIDC session lifetime ({@code session.absoluteTimeoutHours}).
 *
 * <p>Idle timeout is carried by the servlet container ({@code maxInactiveInterval}); the
 * absolute timeout is enforced here from the start timestamp written by the OIDC
 * authentication success handler. Only sessions that carry the OIDC marker attribute are
 * evaluated, so local/break-glass sessions and unauthenticated requests are untouched.</p>
 *
 * <p>An expired session is invalidated immediately and the security context cleared; the
 * request then proceeds anonymously so the standard entry point sends the user back through
 * login. This filter must run after the security context is loaded and after concurrent
 * session control.</p>
 */
@Slf4j
@CompileStatic
class OidcAbsoluteSessionTimeoutFilter extends OncePerRequestFilter {

    /**
     * Session attribute holding the epoch millisecond at which the OIDC authentication that
     * created the session succeeded.
     */
    static final String SESSION_STARTED_AT_ATTRIBUTE = 'org.rundeck.oidc.session.startedAt'

    private final OidcConfiguration configuration
    private final OidcSessionIndex sessionIndex
    private final Clock clock
    private final OidcAuditPublisher audit
    private final long absoluteTimeoutMillis

    OidcAbsoluteSessionTimeoutFilter(final OidcConfiguration configuration, final OidcSessionIndex sessionIndex) {
        this(configuration, sessionIndex, Clock.systemUTC())
    }

    OidcAbsoluteSessionTimeoutFilter(
            final OidcConfiguration configuration,
            final OidcSessionIndex sessionIndex,
            final Clock clock
    ) {
        this(configuration, sessionIndex, clock, OidcAuditPublisher.noop())
    }

    OidcAbsoluteSessionTimeoutFilter(
            final OidcConfiguration configuration,
            final OidcSessionIndex sessionIndex,
            final Clock clock,
            final OidcAuditPublisher audit
    ) {
        this.configuration = Objects.requireNonNull(configuration, 'configuration')
        this.sessionIndex = Objects.requireNonNull(sessionIndex, 'sessionIndex')
        this.clock = Objects.requireNonNull(clock, 'clock')
        this.audit = Objects.requireNonNull(audit, 'audit')
        this.absoluteTimeoutMillis = configuration.sessionAbsoluteTimeoutHours * 3600L * 1000L
    }

    @Override
    protected void doFilterInternal(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final FilterChain filterChain
    ) throws ServletException, IOException {
        final HttpSession session = request.getSession(false)
        if (session != null && absoluteTimeoutExceeded(session)) {
            expireSession(session)
        }
        filterChain.doFilter(request, response)
    }

    private boolean absoluteTimeoutExceeded(final HttpSession session) {
        final Object startedAt
        try {
            startedAt = session.getAttribute(SESSION_STARTED_AT_ATTRIBUTE)
        } catch (IllegalStateException ignored) {
            return false
        }
        if (!(startedAt instanceof Long)) {
            return false
        }
        return clock.millis() - (Long) startedAt > absoluteTimeoutMillis
    }

    private void expireSession(final HttpSession session) {
        final String sessionId = session.id
        sessionIndex.remove(sessionId)
        SecurityContextHolder.clearContext()
        try {
            session.invalidate()
        } catch (IllegalStateException ignored) {
            // Session was already invalidated concurrently; the index entry is already removed.
        }
        audit.sessionExpired(sessionId)
        log.info('OIDC session reached its absolute timeout and was invalidated')
    }
}
