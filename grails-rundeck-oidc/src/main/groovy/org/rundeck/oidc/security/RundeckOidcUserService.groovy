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
import org.rundeck.oidc.audit.OidcAuditPublisher
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcProviderConfiguration
import org.rundeck.oidc.metrics.OidcMetrics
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
    private static final String NAME_ATTRIBUTE_KEY = 'sub'
    private static final String SUBJECT_CLAIM = 'sub'
    private static final String ISSUER_CLAIM = 'iss'

    private final OidcConfiguration configuration
    private final Map<String, OidcRoleMapper> roleMappers
    private final Function<OidcUserRequest, OidcUser> delegate
    private final OidcAuditPublisher audit
    private final OidcMetrics metrics

    RundeckOidcUserService(final OidcConfiguration configuration) {
        this(configuration, null)
    }

    RundeckOidcUserService(final OidcConfiguration configuration, final Function<OidcUserRequest, OidcUser> delegate) {
        this(configuration, delegate, OidcAuditPublisher.noop(), OidcMetrics.noop())
    }

    RundeckOidcUserService(
            final OidcConfiguration configuration,
            final Function<OidcUserRequest, OidcUser> delegate,
            final OidcAuditPublisher audit,
            final OidcMetrics metrics
    ) {
        this.configuration = Objects.requireNonNull(configuration, 'configuration')
        final Map<String, OidcRoleMapper> mappers = new LinkedHashMap<>()
        for (Map.Entry<String, OidcProviderConfiguration> entry : configuration.providers.entrySet()) {
            mappers.put(entry.key, new OidcRoleMapper(configuration, entry.value))
        }
        this.roleMappers = Collections.unmodifiableMap(mappers)
        this.delegate = delegate
        this.audit = Objects.requireNonNull(audit, 'audit')
        this.metrics = Objects.requireNonNull(metrics, 'metrics')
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
            denyRoleMapping(registrationId, issuer, subject, mapping.denialReason)
            throw rejected(mapping.denialReason)
        }
        if (configuration.requireMappedRole && mapping.roles.isEmpty()) {
            denyRoleMapping(registrationId, issuer, subject, 'no_mapped_role')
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
                OidcCanonicalPrincipalNames.of(issuer, subject))
    }

    /**
     * Records a role-mapping denial before any session is created: the bounded reason reaches
     * both the audit trail and the mapping-denied counter, never the raw group claim.
     *
     * @param registrationId the provider registration of the denied identity
     * @param issuer the {@code iss} claim of the denied identity
     * @param subject the {@code sub} claim of the denied identity
     * @param reason the bounded denial reason code
     */
    private void denyRoleMapping(
            final String registrationId,
            final String issuer,
            final String subject,
            final String reason
    ) {
        audit.roleMappingDenied(registrationId, issuer, subject, reason)
        metrics.recordMappingDenied(reason)
    }

    private static OAuth2AuthenticationException rejected(final String reason) {
        return new OAuth2AuthenticationException(
                new OAuth2Error('access_denied', "OIDC user rejected: ${reason}", null))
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
