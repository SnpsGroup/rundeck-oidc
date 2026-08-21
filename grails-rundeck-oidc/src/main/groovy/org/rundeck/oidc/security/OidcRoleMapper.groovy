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
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcProviderConfiguration

/**
 * Maps a provider groups claim to Rundeck roles using exact string matching only.
 *
 * <ul>
 *   <li>No regex, glob, substring or case-insensitive matching is performed; unmatched groups
 *       simply produce no authority.</li>
 *   <li>Structurally hostile claims (scalars, objects, non-string elements, control characters,
 *       role delimiters, empty names, oversized names or counts) are denied outright with a
 *       bounded reason code.</li>
 *   <li>Mapped roles are only emitted when they also appear in the configured allowlist.</li>
 * </ul>
 */
@CompileStatic
final class OidcRoleMapper {
    private final OidcConfiguration configuration
    private final OidcProviderConfiguration provider

    OidcRoleMapper(final OidcConfiguration configuration, final OidcProviderConfiguration provider) {
        this.configuration = Objects.requireNonNull(configuration, 'configuration')
        this.provider = Objects.requireNonNull(provider, 'provider')
    }

    /**
     * @param groupsClaim raw value of the configured groups claim
     * @return the mapping result with ordered, deduplicated roles or a denial reason
     */
    Result map(final Object groupsClaim) {
        if (groupsClaim == null) {
            return Result.allow(Collections.emptySet())
        }
        if (!(groupsClaim instanceof List)) {
            return Result.deny('invalid_groups')
        }
        final List<?> groups = (List<?>) groupsClaim
        if (groups.size() > configuration.maxGroups) {
            return Result.deny('too_many_groups')
        }
        final Set<String> uniqueGroups = new LinkedHashSet<>()
        for (Object group : groups) {
            if (!(group instanceof CharSequence)) {
                return Result.deny('invalid_groups')
            }
            final String name = group.toString()
            if (name.isEmpty() || name.length() > configuration.maxGroupLength || hasControlCharacters(name) || containsDelimiter(name)) {
                return Result.deny('invalid_group_name')
            }
            uniqueGroups.add(name)
        }

        final Set<String> mappedRoles = new LinkedHashSet<>()
        for (String group : uniqueGroups) {
            final String role = provider.roleMappings.get(group)
            if (role != null && configuration.allowedRoles.contains(role)) {
                mappedRoles.add(role)
            }
        }
        return Result.allow(mappedRoles)
    }

    private static boolean hasControlCharacters(final String value) {
        for (int i = 0; i < value.length(); i++) {
            final char character = value.charAt(i)
            if (character < 0x20 || character == 0x7f) {
                return true
            }
        }
        return false
    }

    private static boolean containsDelimiter(final String value) {
        return value.indexOf(',') >= 0 || value.indexOf(';') >= 0 || value.indexOf('=') >= 0
    }

    /**
     * Immutable outcome of a mapping attempt; a denial reason is a bounded code without claim content.
     */
    @CompileStatic
    static final class Result {
        final Set<String> roles
        final String denialReason

        private Result(final Set<String> roles, final String denialReason) {
            this.roles = Collections.unmodifiableSet(new LinkedHashSet<>(roles))
            this.denialReason = denialReason
        }

        boolean isDenied() {
            return denialReason != null
        }

        private static Result allow(final Set<String> roles) {
            return new Result(roles, null)
        }

        private static Result deny(final String reason) {
            return new Result(Collections.emptySet(), reason)
        }
    }
}
