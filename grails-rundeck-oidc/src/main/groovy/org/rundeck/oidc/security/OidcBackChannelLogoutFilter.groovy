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

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier
import com.nimbusds.jose.proc.JWSKeySelector
import com.nimbusds.jose.proc.JWSVerificationKeySelector
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor
import groovy.transform.CompileStatic
import groovy.util.logging.Slf4j
import jakarta.servlet.FilterChain
import jakarta.servlet.ServletException
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.rundeck.oidc.audit.OidcAuditPublisher
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcProviderConfiguration
import org.rundeck.oidc.metrics.OidcInstrumentedJwkSource
import org.rundeck.oidc.metrics.OidcMetrics
import org.rundeck.oidc.session.OidcLogoutReplayCache
import org.rundeck.oidc.session.OidcSessionIndex
import org.springframework.security.core.session.SessionInformation
import org.springframework.security.core.session.SessionRegistry
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtClaimNames
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.jwt.JwtException
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder
import org.springframework.security.oauth2.core.oidc.IdTokenClaimNames
import org.springframework.web.filter.OncePerRequestFilter

import java.time.Clock
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.function.Consumer
import java.util.function.Function
import java.util.regex.Pattern

/**
 * Implements the OpenID Connect Back-Channel Logout 1.0 receiving side for single-node
 * Rundeck.
 *
 * <p>The IdP posts a signed {@code logout_token} to
 * {@code POST /oidc/backchannel-logout/{registrationId}}. The filter validates, in order:
 * registration known and back-channel enabled (otherwise 404), method (otherwise 405), token
 * presence, JWS signature against the provider JWKS with the configured algorithm only, the
 * Rundeck claim policy (issuer string match, audience contains the client id, the
 * back-channel {@code events} claim, {@code iat} present and inside the configured age
 * window, bounded {@code jti}, {@code sid} and/or {@code sub}, and the spec-mandated absence
 * of {@code nonce}), and replay protection on {@code jti}. Only then are the local sessions
 * of the identity expired.</p>
 *
 * <p>Session termination is expressed through the shared {@link SessionRegistry}: each matched
 * session's {@link SessionInformation} is expired, and the {@code ConcurrentSessionFilter}
 * registered by the OIDC configuration denies the very next request carrying that session.
 * The filter never implements cryptography itself; signature verification is delegated to the
 * public {@code JwtDecoder}/JOSE stack.</p>
 *
 * <p>The endpoint answers 200 for every accepted token, including tokens whose identity has
 * no live session, so the IdP does not retry; protocol failures answer 400/404/405 with a
 * bounded reason and never echo the token.</p>
 */
@Slf4j
@CompileStatic
class OidcBackChannelLogoutFilter extends OncePerRequestFilter {

    static final String BACKCHANNEL_LOGOUT_PATH_PREFIX = '/oidc/backchannel-logout/'
    static final String LOGOUT_TOKEN_PARAMETER = 'logout_token'
    static final String BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout'

    /** The OpenID Provider session id claim carried by ID and logout tokens. */
    static final String OP_SESSION_ID_CLAIM = 'sid'

    /**
     * Accepted JOSE types for logout tokens: absent, {@code JWT} and the spec-suggested
     * {@code logout+jwt}; anything else (e.g. {@code at+jwt}) is rejected.
     */
    private static final DefaultJOSEObjectTypeVerifier<SecurityContext> LOGOUT_TOKEN_TYPE_VERIFIER =
            new DefaultJOSEObjectTypeVerifier<SecurityContext>(
                    null, JOSEObjectType.JWT, new JOSEObjectType('logout+jwt'))

    private static final Pattern REGISTRATION_ID = Pattern.compile('^[a-z0-9][a-z0-9-]{0,31}$')
    private static final Pattern CONTROL_CHARACTER = Pattern.compile('.*[\\p{Cntrl}].*')
    private static final int MAXIMUM_JTI_LENGTH = 512
    private static final int MAXIMUM_IDENTIFIER_CLAIM_LENGTH = 255

    private final OidcConfiguration configuration
    private final ClientRegistrationRepository clientRegistrationRepository
    private final OidcSessionIndex sessionIndex
    private final OidcLogoutReplayCache replayCache
    private final SessionRegistry sessionRegistry
    private final Clock clock
    private final Function<ClientRegistration, JwtDecoder> jwtDecoderFactory
    private final OidcAuditPublisher audit
    private final OidcMetrics metrics
    private final Map<String, JwtDecoder> decodersByRegistration = new ConcurrentHashMap<>()

    OidcBackChannelLogoutFilter(
            final OidcConfiguration configuration,
            final ClientRegistrationRepository clientRegistrationRepository,
            final OidcSessionIndex sessionIndex,
            final OidcLogoutReplayCache replayCache,
            final SessionRegistry sessionRegistry
    ) {
        this(configuration, clientRegistrationRepository, sessionIndex, replayCache, sessionRegistry,
                Clock.systemUTC(), null)
    }

    OidcBackChannelLogoutFilter(
            final OidcConfiguration configuration,
            final ClientRegistrationRepository clientRegistrationRepository,
            final OidcSessionIndex sessionIndex,
            final OidcLogoutReplayCache replayCache,
            final SessionRegistry sessionRegistry,
            final Clock clock,
            final Function<ClientRegistration, JwtDecoder> jwtDecoderFactory
    ) {
        this(configuration, clientRegistrationRepository, sessionIndex, replayCache, sessionRegistry,
                clock, jwtDecoderFactory, OidcAuditPublisher.noop(), OidcMetrics.noop())
    }

    OidcBackChannelLogoutFilter(
            final OidcConfiguration configuration,
            final ClientRegistrationRepository clientRegistrationRepository,
            final OidcSessionIndex sessionIndex,
            final OidcLogoutReplayCache replayCache,
            final SessionRegistry sessionRegistry,
            final Clock clock,
            final Function<ClientRegistration, JwtDecoder> jwtDecoderFactory,
            final OidcAuditPublisher audit,
            final OidcMetrics metrics
    ) {
        this.configuration = Objects.requireNonNull(configuration, 'configuration')
        this.clientRegistrationRepository = Objects.requireNonNull(
                clientRegistrationRepository, 'clientRegistrationRepository')
        this.sessionIndex = Objects.requireNonNull(sessionIndex, 'sessionIndex')
        this.replayCache = Objects.requireNonNull(replayCache, 'replayCache')
        this.sessionRegistry = Objects.requireNonNull(sessionRegistry, 'sessionRegistry')
        this.clock = Objects.requireNonNull(clock, 'clock')
        this.jwtDecoderFactory = jwtDecoderFactory
        this.audit = Objects.requireNonNull(audit, 'audit')
        this.metrics = Objects.requireNonNull(metrics, 'metrics')
    }

    @Override
    protected void doFilterInternal(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final FilterChain filterChain
    ) throws ServletException, IOException {
        final String path = servletPath(request)
        if (!path.startsWith(BACKCHANNEL_LOGOUT_PATH_PREFIX)) {
            filterChain.doFilter(request, response)
            return
        }
        response.setHeader('Cache-Control', 'no-store')

        final String registrationId = path.substring(BACKCHANNEL_LOGOUT_PATH_PREFIX.length())
        if (!REGISTRATION_ID.matcher(registrationId).matches() ||
                !configuration.logoutBackChannelEnabled ||
                !configuration.providers.containsKey(registrationId)) {
            response.sendError(HttpServletResponse.SC_NOT_FOUND)
            return
        }
        if (request.method != 'POST') {
            response.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED)
            return
        }

        final OidcProviderConfiguration provider = configuration.providers.get(registrationId)
        final ClientRegistration registration = clientRegistrationRepository.findByRegistrationId(registrationId)
        if (registration == null) {
            response.sendError(HttpServletResponse.SC_NOT_FOUND)
            return
        }

        final String logoutToken = request.getParameter(LOGOUT_TOKEN_PARAMETER)
        if (logoutToken == null || logoutToken.trim().isEmpty()) {
            rejectToken(response, registrationId, null, 'missing_token')
            return
        }

        final Jwt jwt
        try {
            jwt = decoderFor(registration).decode(logoutToken)
        } catch (JwtException | IllegalArgumentException ignored) {
            // The signature did not verify; claims are untrusted and stay out of the audit record.
            rejectToken(response, registrationId, null, 'invalid_token')
            return
        }

        final String policyViolation = validateClaims(jwt, provider)
        if (policyViolation != null) {
            log.info('Rejected back-channel logout token [provider:{}, reason:{}]',
                    registrationId, policyViolation)
            rejectToken(response, registrationId, jwt, policyViolation)
            return
        }

        final String jti = jwt.getClaimAsString(JwtClaimNames.JTI)
        if (!replayCache.tryConsume(jti)) {
            log.info('Rejected replayed back-channel logout token [provider:{}]', registrationId)
            rejectToken(response, registrationId, jwt, 'replayed_token')
            return
        }

        final int expiredSessions = expireSessionsFor(jwt)
        audit.backChannelLogout(
                registrationId,
                jwt.getClaimAsString(IdTokenClaimNames.ISS),
                jwt.getClaimAsString(IdTokenClaimNames.SUB),
                'accepted',
                null
        )
        metrics.recordLogout('backchannel', 'success')
        log.info('Back-channel logout accepted [provider:{}, expiredSessions:{}]',
                registrationId, expiredSessions)
        response.setStatus(HttpServletResponse.SC_OK)
        response.writer.print('ok')
        response.flushBuffer()
    }

    /**
     * Answers a protocol failure and records it: every terminal rejection of a logout token
     * reaches the audit trail (HMAC-protecting any signature-verified identity) and the logout
     * counter with mode {@code backchannel}.
     *
     * @param response the response receiving the bounded protocol error
     * @param registrationId the addressed registration identifier
     * @param jwt the signature-verified logout token, or {@code null} when it never verified
     * @param reason the bounded rejection reason code
     */
    private void rejectToken(
            final HttpServletResponse response,
            final String registrationId,
            final Jwt jwt,
            final String reason
    ) throws IOException {
        audit.backChannelLogout(
                registrationId,
                jwt?.getClaimAsString(IdTokenClaimNames.ISS),
                jwt?.getClaimAsString(IdTokenClaimNames.SUB),
                'rejected',
                reason
        )
        metrics.recordLogout('backchannel', 'rejected')
        sendProtocolError(response, HttpServletResponse.SC_BAD_REQUEST, reason)
    }

    /**
     * Applies the Rundeck policy over the already signature-verified logout token claims.
     *
     * @param jwt the decoded logout token
     * @param provider the provider configuration for the registration
     * @return {@code null} when every check passes, otherwise a bounded reason code
     */
    private String validateClaims(final Jwt jwt, final OidcProviderConfiguration provider) {
        final String issuer = jwt.getClaimAsString(IdTokenClaimNames.ISS)
        if (issuer == null || issuer.isEmpty() ||
                stripTrailingSlash(issuer) != stripTrailingSlash(provider.issuerUri.toString())) {
            return 'invalid_issuer'
        }
        if (!jwt.audience.contains(provider.clientId)) {
            return 'invalid_audience'
        }
        final Object events = jwt.getClaim('events')
        if (!(events instanceof Map) || !((Map<?, ?>) events).containsKey(BACKCHANNEL_LOGOUT_EVENT)) {
            return 'missing_events'
        }
        final Instant issuedAt = jwt.issuedAt
        if (issuedAt == null) {
            return 'missing_iat'
        }
        final long nowSeconds = clock.instant().epochSecond
        final long skew = configuration.allowedClockSkewSeconds
        if (issuedAt.epochSecond > nowSeconds + skew) {
            return 'iat_in_future'
        }
        if (issuedAt.epochSecond < nowSeconds - skew - configuration.logoutMaximumLogoutTokenAgeSeconds) {
            return 'iat_too_old'
        }
        final String jti = jwt.getClaimAsString(JwtClaimNames.JTI)
        if (!boundedIdentifier(jti, MAXIMUM_JTI_LENGTH)) {
            return 'missing_jti'
        }
        final String subject = jwt.getClaimAsString(IdTokenClaimNames.SUB)
        final String opSessionId = jwt.getClaimAsString(OP_SESSION_ID_CLAIM)
        final boolean subjectPresent = boundedIdentifier(subject, MAXIMUM_IDENTIFIER_CLAIM_LENGTH)
        final boolean sessionPresent = boundedIdentifier(opSessionId, MAXIMUM_IDENTIFIER_CLAIM_LENGTH)
        if (!subjectPresent && !sessionPresent) {
            return 'missing_subject_and_session'
        }
        if (jwt.hasClaim(IdTokenClaimNames.NONCE)) {
            return 'nonce_not_allowed'
        }
        return null
    }

    private int expireSessionsFor(final Jwt jwt) {
        final Set<String> sessionIds = new LinkedHashSet<>()
        final String subject = jwt.getClaimAsString(IdTokenClaimNames.SUB)
        final String issuer = jwt.getClaimAsString(IdTokenClaimNames.ISS)
        if (boundedIdentifier(subject, MAXIMUM_IDENTIFIER_CLAIM_LENGTH)) {
            sessionIds.addAll(sessionIndex.sessionIdsForPrincipal(
                    OidcCanonicalPrincipalNames.of(issuer, subject)))
        }
        final String opSessionId = jwt.getClaimAsString(OP_SESSION_ID_CLAIM)
        if (boundedIdentifier(opSessionId, MAXIMUM_IDENTIFIER_CLAIM_LENGTH)) {
            sessionIds.addAll(sessionIndex.sessionIdsForOpSession(opSessionId))
        }
        int expired = 0
        for (String sessionId : sessionIds) {
            final SessionInformation information = sessionRegistry.getSessionInformation(sessionId)
            if (information != null) {
                information.expireNow()
                expired++
            }
            sessionIndex.remove(sessionId)
        }
        expired
    }

    private JwtDecoder decoderFor(final ClientRegistration registration) {
        decodersByRegistration.computeIfAbsent(registration.registrationId) { String id ->
            buildDecoder(registration)
        }
    }

    private JwtDecoder buildDecoder(final ClientRegistration registration) {
        if (jwtDecoderFactory != null) {
            return jwtDecoderFactory.apply(registration)
        }
        final Consumer<ConfigurableJWTProcessor<SecurityContext>> typeVerifierCustomizer =
                new Consumer<ConfigurableJWTProcessor<SecurityContext>>() {
                    @Override
                    void accept(final ConfigurableJWTProcessor<SecurityContext> processor) {
                        processor.setJWSTypeVerifier(LOGOUT_TOKEN_TYPE_VERIFIER)
                        instrumentJwkSource(processor)
                    }
                }
        NimbusJwtDecoder.withJwkSetUri(registration.providerDetails.jwkSetUri)
                .jwsAlgorithm(SignatureAlgorithm.RS256)
                .jwtProcessorCustomizer(typeVerifierCustomizer)
                .build()
    }

    /** Asymmetric JWS algorithms probed when rebuilding the instrumented key selector. */
    private static final List<JWSAlgorithm> PROBED_JWS_ALGORITHMS = Collections.unmodifiableList([
            JWSAlgorithm.RS256, JWSAlgorithm.RS384, JWSAlgorithm.RS512,
            JWSAlgorithm.ES256, JWSAlgorithm.ES384, JWSAlgorithm.ES512,
            JWSAlgorithm.PS256, JWSAlgorithm.PS384, JWSAlgorithm.PS512,
            JWSAlgorithm.EdDSA,
    ])

    /**
     * Wraps the provider JWK source of the processor's key selector so key-set resolutions feed
     * {@code rundeck.oidc.jwks_refresh}. The selector is rebuilt around the instrumented source
     * with exactly the algorithms the original allows (probed via {@code isAllowed}, because
     * {@code getExpectedJWSAlgorithm()} throws for selectors holding more than one algorithm);
     * any other selector shape is left untouched rather than reconstructed.
     *
     * @param processor the JWT processor being configured
     */
    private void instrumentJwkSource(final ConfigurableJWTProcessor<SecurityContext> processor) {
        if (metrics.noop) {
            return
        }
        final JWSKeySelector<SecurityContext> keySelector = processor.getJWSKeySelector()
        if (!(keySelector instanceof JWSVerificationKeySelector)) {
            return
        }
        final JWSVerificationKeySelector<SecurityContext> verificationSelector =
                (JWSVerificationKeySelector<SecurityContext>) keySelector
        final Set<JWSAlgorithm> allowedAlgorithms = new LinkedHashSet<>()
        for (JWSAlgorithm candidate : PROBED_JWS_ALGORITHMS) {
            if (verificationSelector.isAllowed(candidate)) {
                allowedAlgorithms.add(candidate)
            }
        }
        if (allowedAlgorithms.isEmpty()) {
            return
        }
        final JWKSource<SecurityContext> instrumentedSource = new OidcInstrumentedJwkSource<SecurityContext>(
                verificationSelector.getJWKSource(), metrics)
        processor.setJWSKeySelector(new JWSVerificationKeySelector<SecurityContext>(
                allowedAlgorithms, instrumentedSource))
    }

    private static boolean boundedIdentifier(final String value, final int maximumLength) {
        if (value == null || value.trim().isEmpty() || value.length() > maximumLength) {
            return false
        }
        return !CONTROL_CHARACTER.matcher(value).matches()
    }

    private static String servletPath(final HttpServletRequest request) {
        final String servletPath = request.servletPath ?: ''
        final String pathInfo = request.pathInfo ?: ''
        servletPath + pathInfo
    }

    private static String stripTrailingSlash(final String value) {
        value.replaceAll('/+$', '')
    }

    private static void sendProtocolError(
            final HttpServletResponse response,
            final int status,
            final String reason
    ) throws IOException {
        response.setStatus(status)
        response.contentType = 'text/plain;charset=UTF-8'
        response.writer.print(reason)
        response.flushBuffer()
    }
}
