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
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.rundeck.oidc.config.OidcConfiguration
import org.springframework.security.web.savedrequest.HttpSessionRequestCache
import org.springframework.security.web.savedrequest.SavedRequest

import java.net.URI
import java.net.URISyntaxException

/**
 * Saved-request cache that only replays safe local destinations after an OIDC login.
 *
 * <p>The core exception-translation filter stores the originally requested URL built from the
 * client-supplied Host header and the request scheme as the container saw it. Behind a TLS
 * edge proxy that URL carries the internal scheme/port ({@code http://host:4440/...}), and a
 * forged Host header (DNS rebinding, misconfigured upstream) would put an attacker-controlled
 * origin into the post-login redirect.</p>
 *
 * <p>This cache therefore never trusts the stored origin: the replay target is rebuilt as the
 * validated canonical base URL plus the stored path and query string, and only after the path
 * passes {@link OidcLocalPathSanitizer} for the request's context path. Unsafe paths (network
 * paths, schemes, dot segments, control characters, paths outside the context path) make
 * {@code getRequest} return {@code null}, so
 * {@code SavedRequestAwareAuthenticationSuccessHandler} falls back to the default target and an
 * unsafe saved request can never become the post-login redirect.</p>
 */
@CompileStatic
final class OidcSanitizingRequestCache extends HttpSessionRequestCache {

    private final OidcConfiguration configuration

    /**
     * @param configuration validated native OIDC configuration providing the canonical base URL
     */
    OidcSanitizingRequestCache(final OidcConfiguration configuration) {
        this.configuration = Objects.requireNonNull(configuration, 'configuration')
    }

    @Override
    SavedRequest getRequest(final HttpServletRequest request, final HttpServletResponse response) {
        final SavedRequest savedRequest = super.getRequest(request, response)
        if (savedRequest == null) {
            return null
        }
        final String contextPath = request.contextPath ?: ''
        final String sanitizedPath = sanitizedLocalTarget(savedRequest.redirectUrl, contextPath)
        if (sanitizedPath == null) {
            return null
        }
        return new CanonicalRedirectSavedRequest(savedRequest, canonicalTarget(sanitizedPath, contextPath))
    }

    /**
     * Extracts and sanitizes the local path (with query string) of a stored redirect URL.
     *
     * @param redirectUrl the absolute URL saved by the exception-translation filter
     * @param contextPath the context path of the request retrieving the saved entry
     * @return the sanitized local target, or {@code null} when the URL cannot be used safely
     */
    String sanitizedLocalTarget(final String redirectUrl, final String contextPath) {
        if (redirectUrl == null || redirectUrl.isEmpty()) {
            return null
        }
        final URI storedUri
        try {
            storedUri = new URI(redirectUrl)
        } catch (URISyntaxException ignored) {
            return null
        }
        final String path = storedUri.rawPath
        if (path == null || path.isEmpty()) {
            return null
        }
        final String candidate = storedUri.rawQuery == null ? path : "${path}?${storedUri.rawQuery}"
        return OidcLocalPathSanitizer.sanitizeLocalPath(candidate, contextPath)
    }

    /**
     * Combines the canonical base URL with the sanitized local target. When the deployment is
     * context-scoped the canonical base already ends with the context path, so the context
     * prefix is stripped from the local target instead of being duplicated.
     *
     * @param localTarget sanitized local path, optionally with query string
     * @param contextPath the context path of the request retrieving the saved entry
     * @return the absolute redirect target on the canonical origin
     */
    String canonicalTarget(final String localTarget, final String contextPath) {
        final String base = configuration.canonicalBaseUrl.toString().replaceAll('/+$', '')
        String target = localTarget
        if (!contextPath.isEmpty() && base.endsWith(contextPath) &&
                (target == contextPath || target.startsWith("${contextPath}/") || target.startsWith("${contextPath}?"))) {
            target = target.substring(contextPath.length())
            if (target.isEmpty()) {
                return base
            }
            if (target.startsWith('?')) {
                return "${base}/${target}"
            }
        }
        "${base}${target}"
    }

    /**
     * Delegates every aspect of the stored request except the redirect target, which is pinned
     * to the canonical origin with the sanitized local path.
     */
    @CompileStatic
    private static final class CanonicalRedirectSavedRequest implements SavedRequest {

        private final SavedRequest delegate
        private final String canonicalRedirectUrl

        CanonicalRedirectSavedRequest(final SavedRequest delegate, final String canonicalRedirectUrl) {
            this.delegate = Objects.requireNonNull(delegate, 'delegate')
            this.canonicalRedirectUrl = Objects.requireNonNull(canonicalRedirectUrl, 'canonicalRedirectUrl')
        }

        @Override
        String getRedirectUrl() {
            canonicalRedirectUrl
        }

        @Override
        List<jakarta.servlet.http.Cookie> getCookies() {
            delegate.cookies
        }

        @Override
        String getMethod() {
            delegate.method
        }

        @Override
        List<String> getHeaderValues(final String name) {
            delegate.getHeaderValues(name)
        }

        @Override
        Collection<String> getHeaderNames() {
            delegate.headerNames
        }

        @Override
        List<Locale> getLocales() {
            delegate.locales
        }

        @Override
        String[] getParameterValues(final String name) {
            delegate.getParameterValues(name)
        }

        @Override
        Map<String, String[]> getParameterMap() {
            delegate.parameterMap
        }
    }
}
