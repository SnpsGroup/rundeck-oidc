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

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.util.Base64

/**
 * Computes the canonical Rundeck principal name for an OIDC identity.
 *
 * <p>The name is {@code oidc:<base64url(SHA-256(issuer || 0x00 || sub))>}: stable across
 * providers, free of raw issuer/subject data, and identical whether derived at login (user
 * service) or at back-channel logout (token claims), which is what lets a back-channel
 * invalidation locate the sessions created for the same identity.</p>
 */
@CompileStatic
final class OidcCanonicalPrincipalNames {

    static final String CANONICAL_NAME_PREFIX = 'oidc:'

    private OidcCanonicalPrincipalNames() {}

    /**
     * Derives the canonical principal name from issuer and subject claim values.
     *
     * @param issuer the {@code iss} claim value, never null or empty
     * @param subject the {@code sub} claim value, never null or empty
     * @return the canonical principal name
     */
    static String of(final String issuer, final String subject) {
        if (issuer == null || issuer.isEmpty()) {
            throw new IllegalArgumentException('issuer must not be null or empty')
        }
        if (subject == null || subject.isEmpty()) {
            throw new IllegalArgumentException('subject must not be null or empty')
        }
        final MessageDigest digest
        try {
            digest = MessageDigest.getInstance('SHA-256')
        } catch (NoSuchAlgorithmException ignored) {
            throw new IllegalStateException('SHA-256 is not available', ignored)
        }
        digest.update(issuer.getBytes(StandardCharsets.UTF_8))
        digest.update((byte) 0)
        digest.update(subject.getBytes(StandardCharsets.UTF_8))
        return CANONICAL_NAME_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(digest.digest())
    }
}
