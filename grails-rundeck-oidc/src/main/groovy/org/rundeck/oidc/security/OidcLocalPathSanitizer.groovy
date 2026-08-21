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

import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/**
 * Validates saved-request redirect targets before reuse after login.
 *
 * Only a local path (optionally with query string) inside the context path is accepted. Scheme
 * references are rejected by the leading-slash requirement, network-path references ({@code //host})
 * by the double-slash check. Backslashes, CR/LF, dot segments and their URL-encoded equivalents
 * are rejected in both raw and decoded form, and malformed percent sequences fail closed.
 */
@CompileStatic
final class OidcLocalPathSanitizer {
    private OidcLocalPathSanitizer() {}

    /**
     * @param rawPath candidate redirect target exactly as received
     * @param contextPath application context path, empty when serving the root
     * @return the sanitized local path, or {@code null} when the candidate is unsafe
     */
    static String sanitizeLocalPath(final String rawPath, final String contextPath) {
        if (rawPath == null || rawPath.isEmpty()) {
            return null
        }
        final String decoded
        try {
            decoded = URLDecoder.decode(rawPath, StandardCharsets.UTF_8)
        } catch (IllegalArgumentException ignored) {
            return null
        }
        final String context = contextPath ?: ''
        if (!acceptable(rawPath, context) || !acceptable(decoded, context)) {
            return null
        }
        return rawPath
    }

    private static boolean acceptable(final String value, final String context) {
        if (!value.startsWith('/')) {
            return false
        }
        if (value.startsWith('//')) {
            return false
        }
        if (value.contains('\\')) {
            return false
        }
        if (value.contains('\r') || value.contains('\n')) {
            return false
        }
        if (containsDotSegment(value)) {
            return false
        }
        if (!context.isEmpty() && value != context && !value.startsWith(context + '/')) {
            return false
        }
        return true
    }

    private static boolean containsDotSegment(final String value) {
        for (String segment : value.split('/')) {
            if (segment == '..' || segment == '.') {
                return true
            }
        }
        return false
    }
}
