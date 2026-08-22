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
import jakarta.servlet.ServletException
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.rundeck.oidc.audit.OidcAuditPublisher
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcProviderConfiguration
import org.rundeck.oidc.metrics.OidcMetrics
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository
import org.springframework.security.oauth2.core.oidc.IdTokenClaimNames
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import org.springframework.security.web.authentication.logout.SimpleUrlLogoutSuccessHandler

import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Base64

/**
 * Completes RP-initiated logout at the OpenID Provider after the local session, cookie and
 * security context have already been cleared by the logout handlers.
 *
 * <p>The redirect target is the provider's discovered end-session endpoint with three exact
 * parameters: {@code client_id}, the configured {@code post_logout_redirect_uri} (never
 * derived from the request) and a fresh random {@code state}. The IdP session itself is only
 * terminated by the provider; no ID token hint is sent because the module does not retain
 * tokens.</p>
 *
 * <p>Inherited risk, accepted by design: {@code GET /user/logout} stays a GET endpoint so the
 * core {@code base.gsp} and Vue components are untouched. A third-party site can therefore
 * force a logout (logout-CSRF), but it can neither obtain access nor perform any
 * authenticated action. Moving logout to POST requires a separate core/UI change and must not
 * be mixed into the OIDC patch.</p>
 *
 * <p>Falls back to the standard post-logout page when the authentication is not an OIDC one
 * (e.g. break-glass local login) or when the provider has no end-session endpoint.</p>
 */
@Slf4j
@CompileStatic
class OidcLogoutSuccessHandler extends SimpleUrlLogoutSuccessHandler {

    static final String END_SESSION_ENDPOINT_METADATA_KEY = 'end_session_endpoint'
    private static final int STATE_BYTES = 32

    private final OidcConfiguration configuration
    private final ClientRegistrationRepository clientRegistrationRepository
    private final SecureRandom secureRandom = new SecureRandom()
    private final OidcAuditPublisher audit
    private final OidcMetrics metrics

    OidcLogoutSuccessHandler(
            final OidcConfiguration configuration,
            final ClientRegistrationRepository clientRegistrationRepository
    ) {
        this(configuration, clientRegistrationRepository, OidcAuditPublisher.noop(), OidcMetrics.noop())
    }

    OidcLogoutSuccessHandler(
            final OidcConfiguration configuration,
            final ClientRegistrationRepository clientRegistrationRepository,
            final OidcAuditPublisher audit,
            final OidcMetrics metrics
    ) {
        this.configuration = Objects.requireNonNull(configuration, 'configuration')
        this.clientRegistrationRepository = Objects.requireNonNull(
                clientRegistrationRepository, 'clientRegistrationRepository')
        this.audit = Objects.requireNonNull(audit, 'audit')
        this.metrics = Objects.requireNonNull(metrics, 'metrics')
    }

    @Override
    void onLogoutSuccess(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final Authentication authentication
    ) throws ServletException, IOException {
        final String idpLogoutUrl = resolveIdpLogoutUrl(authentication)
        if (idpLogoutUrl == null) {
            // Local-only logout (non-OIDC authentication, RP logout disabled or provider without
            // an end-session endpoint): the Rundeck session was already cleared by the handlers.
            audit.localLogout(authentication?.name)
            metrics.recordLogout('local', 'success')
            super.onLogoutSuccess(request, response, authentication)
            return
        }
        auditRpLogout(authentication, request)
        metrics.recordLogout('rp', 'success')
        response.setHeader('Cache-Control', 'no-store')
        response.sendRedirect(idpLogoutUrl)
    }

    /**
     * Records the RP-initiated logout that hands the user back to the provider end-session
     * endpoint, protecting the identity and the session identifier with the audit HMAC. The
     * session itself was already invalidated by the logout handlers; the requested session id
     * (carried by the logout request cookie) remains available for correlation.
     *
     * @param authentication the authentication that was active at logout time
     * @param request the logout request carrying the session cookie
     */
    private void auditRpLogout(final Authentication authentication, final HttpServletRequest request) {
        if (authentication == null || !(authentication.principal instanceof OidcUser)) {
            return
        }
        final OidcUser user = (OidcUser) authentication.principal
        final String issuer = user.getClaimAsString(IdTokenClaimNames.ISS)
        final OidcProviderConfiguration provider = providerForIssuer(issuer)
        audit.rpLogout(
                provider?.registrationId,
                issuer,
                user.getClaimAsString(IdTokenClaimNames.SUB),
                request?.requestedSessionId
        )
    }

    private String resolveIdpLogoutUrl(final Authentication authentication) {
        if (!configuration.logoutRpInitiatedEnabled) {
            return null
        }
        if (authentication == null || !(authentication.principal instanceof OidcUser)) {
            return null
        }
        final OidcUser user = (OidcUser) authentication.principal
        final String issuer = user.getClaimAsString(IdTokenClaimNames.ISS)
        final OidcProviderConfiguration provider = providerForIssuer(issuer)
        if (provider == null) {
            return null
        }
        final ClientRegistration registration =
                clientRegistrationRepository.findByRegistrationId(provider.registrationId)
        if (registration == null) {
            return null
        }
        final Object endSessionEndpoint =
                registration.providerDetails.configurationMetadata.get(END_SESSION_ENDPOINT_METADATA_KEY)
        if (endSessionEndpoint == null || endSessionEndpoint.toString().trim().isEmpty()) {
            return null
        }
        buildEndSessionUrl(endSessionEndpoint.toString().trim(), provider.clientId)
    }

    private OidcProviderConfiguration providerForIssuer(final String issuer) {
        if (issuer == null || issuer.isEmpty()) {
            return null
        }
        final String normalizedIssuer = stripTrailingSlash(issuer)
        for (OidcProviderConfiguration provider : configuration.providers.values()) {
            if (provider.issuerUri != null && stripTrailingSlash(provider.issuerUri.toString()) == normalizedIssuer) {
                return provider
            }
        }
        return null
    }

    private String buildEndSessionUrl(final String endSessionEndpoint, final String clientId) {
        final byte[] stateBytes = new byte[STATE_BYTES]
        secureRandom.nextBytes(stateBytes)
        final String state = Base64.getUrlEncoder().withoutPadding().encodeToString(stateBytes)
        final String separator = endSessionEndpoint.contains('?') ? '&' : '?'
        return endSessionEndpoint +
                separator + 'client_id=' + urlEncode(clientId) +
                '&post_logout_redirect_uri=' + urlEncode(configuration.logoutPostLogoutRedirectUri.toString()) +
                '&state=' + urlEncode(state)
    }

    private static String urlEncode(final String value) {
        URLEncoder.encode(value, StandardCharsets.UTF_8)
    }

    private static String stripTrailingSlash(final String value) {
        value.replaceAll('/+$', '')
    }
}
