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
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.core.oidc.OidcUserInfo
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser
import org.springframework.security.oauth2.core.oidc.user.OidcUser

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.util.Base64
import java.util.function.Function

/**
 * Post-processes the OIDC user produced by Spring into the Rundeck principal.
 *
 * <ul>
 *   <li>Authorities come exclusively from the exact-match role mapping; default authorities
 *       ({@code SCOPE_*}, {@code OIDC_USER}, {@code OAUTH2_USER}) never reach the principal.</li>
 *   <li>The principal name is canonical and derived from {@code (issuer, sub)}:
 *       {@code oidc:<base64url(SHA-256(issuer || 0x00 || sub))>}.</li>
 *   <li>Hostile group claims, missing subject/issuer and (when required) absent mapped roles deny
 *       authentication before any session is created.</li>
 * </ul>
 */
@CompileStatic
class RundeckOidcUserService extends OidcUserService {
    private static final String CANONICAL_NAME_PREFIX = 'oidc:'
    private static final String NAME_ATTRIBUTE_KEY = 'sub'
    private static final String SUBJECT_CLAIM = 'sub'
    private static final String ISSUER_CLAIM = 'iss'

    private final OidcConfiguration configuration
    private final Map<String, OidcRoleMapper> roleMappers
    private final Function<OidcUserRequest, OidcUser> delegate

    RundeckOidcUserService(final OidcConfiguration configuration) {
        this(configuration, null)
    }

    RundeckOidcUserService(final OidcConfiguration configuration, final Function<OidcUserRequest, OidcUser> delegate) {
        this.configuration = Objects.requireNonNull(configuration, 'configuration')
        final Map<String, OidcRoleMapper> mappers = new LinkedHashMap<>()
        for (Map.Entry<String, OidcProviderConfiguration> entry : configuration.providers.entrySet()) {
            mappers.put(entry.key, new OidcRoleMapper(configuration, entry.value))
        }
        this.roleMappers = Collections.unmodifiableMap(mappers)
        this.delegate = delegate
    }

    @Override
    OidcUser loadUser(final OidcUserRequest userRequest) throws OAuth2AuthenticationException {
        final OidcUser raw = delegate != null ? delegate.apply(userRequest) : super.loadUser(userRequest)
        final String registrationId = userRequest.clientRegistration.registrationId
        final OidcProviderConfiguration provider = configuration.providers.get(registrationId)
        if (provider == null) {
            throw rejected('unknown_registration')
        }

        final String subject = raw.getClaimAsString(SUBJECT_CLAIM)
        final String issuer = raw.getClaimAsString(ISSUER_CLAIM)
        if (subject == null || subject.isEmpty()) {
            throw rejected('missing_subject')
        }
        if (issuer == null || issuer.isEmpty()) {
            throw rejected('missing_issuer')
        }

        final OidcRoleMapper.Result mapping = roleMappers.get(registrationId).map(raw.claims.get(provider.groupsClaim))
        if (mapping.denied) {
            throw rejected(mapping.denialReason)
        }
        if (configuration.requireMappedRole && mapping.roles.isEmpty()) {
            throw rejected('no_mapped_role')
        }

        final List<GrantedAuthority> authorities = new ArrayList<>()
        for (String role : mapping.roles) {
            authorities.add(new SimpleGrantedAuthority(role))
        }
        final OidcIdToken idToken = raw.idToken
        final OidcUserInfo userInfo = raw.userInfo
        return new CanonicalOidcUser(
                authorities,
                idToken,
                userInfo,
                NAME_ATTRIBUTE_KEY,
                canonicalName(issuer, subject))
    }

    private static OAuth2AuthenticationException rejected(final String reason) {
        return new OAuth2AuthenticationException(
                new OAuth2Error('access_denied', "OIDC user rejected: ${reason}", null))
    }

    private static String canonicalName(final String issuer, final String subject) {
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

    /**
     * A {@link DefaultOidcUser} whose name is the stable canonical principal name.
     */
    @CompileStatic
    private static final class CanonicalOidcUser extends DefaultOidcUser {
        private static final long serialVersionUID = 1L

        private final String canonicalName

        CanonicalOidcUser(
                final Collection<? extends GrantedAuthority> authorities,
                final OidcIdToken idToken,
                final OidcUserInfo userInfo,
                final String nameAttributeKey,
                final String canonicalName
        ) {
            super(authorities, idToken, userInfo, nameAttributeKey)
            this.canonicalName = canonicalName
        }

        @Override
        String getName() {
            return canonicalName
        }
    }
}
