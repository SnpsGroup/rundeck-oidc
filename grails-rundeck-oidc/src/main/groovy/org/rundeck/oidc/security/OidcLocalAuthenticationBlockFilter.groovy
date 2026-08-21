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
import jakarta.servlet.FilterChain
import jakarta.servlet.ServletException
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.web.util.matcher.AntPathRequestMatcher
import org.springframework.web.filter.OncePerRequestFilter

/**
 * Denies the legacy local form-login endpoint while native OIDC is the primary authentication
 * mode and break-glass is disabled.
 *
 * <p>The filter is registered only by {@code OidcSecurityConfigurer} when
 * {@code rundeck.security.oidc.breakGlass.enabled=false}. When the local realm provider is also
 * withheld from the authentication manager, valid local credentials have no provider to
 * authenticate them; this filter adds an explicit fail-closed 403 for any request that does
 * reach it, so denial does not depend on provider absence alone. Hiding the login form is not
 * a security control.</p>
 */
@Slf4j
@CompileStatic
class OidcLocalAuthenticationBlockFilter extends OncePerRequestFilter {

    private static final AntPathRequestMatcher LOCAL_LOGIN_MATCHER = new AntPathRequestMatcher('/j_security_check')

    @Override
    protected void doFilterInternal(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final FilterChain filterChain
    ) throws ServletException, IOException {
        if (LOCAL_LOGIN_MATCHER.matches(request)) {
            log.warn('Denied local form login attempt while native OIDC is the primary authentication mode')
            SecurityContextHolder.clearContext()
            response.setStatus(HttpServletResponse.SC_FORBIDDEN)
            return
        }
        filterChain.doFilter(request, response)
    }
}
