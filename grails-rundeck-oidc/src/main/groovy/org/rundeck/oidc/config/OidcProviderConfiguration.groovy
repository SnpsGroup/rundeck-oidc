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

package org.rundeck.oidc.config

import groovy.transform.CompileStatic

import java.net.URI

/**
 * Immutable configuration for one OpenID Connect provider registration.
 *
 * The client secret itself is deliberately not represented here; only its external file reference is retained.
 */
@CompileStatic
final class OidcProviderConfiguration {
    final String registrationId
    final String displayName
    final URI issuerUri
    final String clientId
    final String clientAuthenticationMethod
    final String clientSecretFile
    final Set<String> scopes
    final String displayNameClaim
    final String emailClaim
    final String groupsClaim
    final String idTokenJwsAlgorithm
    final String logoutTokenJwsAlgorithm
    final Set<String> requiredAcr
    final Set<String> requiredAmr
    final Map<String, String> roleMappings

    OidcProviderConfiguration(
            final String registrationId,
            final String displayName,
            final URI issuerUri,
            final String clientId,
            final String clientAuthenticationMethod,
            final String clientSecretFile,
            final Set<String> scopes,
            final String displayNameClaim,
            final String emailClaim,
            final String groupsClaim,
            final String idTokenJwsAlgorithm,
            final String logoutTokenJwsAlgorithm,
            final Set<String> requiredAcr,
            final Set<String> requiredAmr,
            final Map<String, String> roleMappings
    ) {
        this.registrationId = registrationId
        this.displayName = displayName
        this.issuerUri = issuerUri
        this.clientId = clientId
        this.clientAuthenticationMethod = clientAuthenticationMethod
        this.clientSecretFile = clientSecretFile
        this.scopes = Collections.unmodifiableSet(new LinkedHashSet<>(scopes))
        this.displayNameClaim = displayNameClaim
        this.emailClaim = emailClaim
        this.groupsClaim = groupsClaim
        this.idTokenJwsAlgorithm = idTokenJwsAlgorithm
        this.logoutTokenJwsAlgorithm = logoutTokenJwsAlgorithm
        this.requiredAcr = Collections.unmodifiableSet(new LinkedHashSet<>(requiredAcr))
        this.requiredAmr = Collections.unmodifiableSet(new LinkedHashSet<>(requiredAmr))
        this.roleMappings = Collections.unmodifiableMap(new LinkedHashMap<>(roleMappings))
    }
}
