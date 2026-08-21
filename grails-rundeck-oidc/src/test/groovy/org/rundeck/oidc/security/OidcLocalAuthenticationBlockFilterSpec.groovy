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

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.security.authentication.TestingAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import spock.lang.Specification

class OidcLocalAuthenticationBlockFilterSpec extends Specification {

    private final OidcLocalAuthenticationBlockFilter filter = new OidcLocalAuthenticationBlockFilter()

    def cleanup() {
        SecurityContextHolder.clearContext()
    }

    def "denies the local form login endpoint with 403 and clears the context"() {
        given:
        SecurityContextHolder.getContext().setAuthentication(
                new TestingAuthenticationToken('admin', 'secret', 'rundeck-admin'))
        HttpServletRequest request = requestWithPath('/j_security_check')
        HttpServletResponse response = Mock(HttpServletResponse)
        FilterChain chain = Mock(FilterChain)

        when:
        filter.doFilter(request, response, chain)

        then:
        1 * response.setStatus(HttpServletResponse.SC_FORBIDDEN)
        0 * chain.doFilter(_, _)
        SecurityContextHolder.context.authentication == null
    }

    def "lets unrelated requests continue down the chain"() {
        given:
        HttpServletRequest request = requestWithPath('/menu/home')
        HttpServletResponse response = Mock(HttpServletResponse)
        FilterChain chain = Mock(FilterChain)

        when:
        filter.doFilter(request, response, chain)

        then:
        1 * chain.doFilter(request, response)
        0 * response.setStatus(_)
    }

    def "does not deny other endpoints that merely contain the login path as a substring"() {
        given:
        HttpServletRequest request = requestWithPath('/user/login')
        HttpServletResponse response = Mock(HttpServletResponse)
        FilterChain chain = Mock(FilterChain)

        when:
        filter.doFilter(request, response, chain)

        then:
        1 * chain.doFilter(request, response)
        0 * response.setStatus(_)
    }

    private HttpServletRequest requestWithPath(final String servletPath) {
        HttpServletRequest request = Mock(HttpServletRequest)
        request.getServletPath() >> servletPath
        request.getPathInfo() >> null
        request.getMethod() >> 'POST'
        request
    }
}
