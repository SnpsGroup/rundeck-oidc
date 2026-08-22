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

package org.rundeck.oidc.audit

import groovy.transform.CompileStatic
import groovy.util.logging.Slf4j
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.secrets.OidcClientSecretResolver
import org.slf4j.Logger
import org.slf4j.LoggerFactory

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Clock
import java.time.Instant
import java.util.regex.Pattern

/**
 * Publishes the structured audit events of the native OIDC module on the dedicated
 * {@code org.rundeck.oidc.audit} logger, one single-line record per event.
 *
 * <p><strong>Bounded content.</strong> Every record carries at most the plan-defined fields:
 * timestamp, correlation identifier, outcome, reason code, provider alias, HMAC-protected
 * subject, mapped roles and HMAC-protected session identifier. Secrets, authorization codes,
 * tokens, cookies, {@code state}, {@code nonce}, PKCE verifiers, full claims and raw group
 * names are never accepted by the event API and therefore cannot reach the log.</p>
 *
 * <p><strong>Subject protection.</strong> Subjects are HMAC-SHA256 protected with the
 * operational key loaded from {@code audit.hmacKeyFile}, using domain separation
 * ({@code subject}, {@code principal} and {@code session} prefixes) so a MAC computed for one
 * domain cannot be reused in another. The composition for OIDC identities is
 * {@code issuer || 0x00 || sub}, mirroring the canonical principal. Key material is loaded once
 * at startup and fails fast when the file is missing or unsafe; it is distinct from every
 * provider client secret (enforced at validation).</p>
 *
 * <p><strong>Key rotation.</strong> While {@code audit.previousHmacKeyFile} is configured
 * (temporary dual-read window), {@link #verifyProtected} accepts MACs produced by either the
 * current or the previous key, so historical records stay correlatable across a rotation.
 * New events are always written with the current key.</p>
 */
@Slf4j
@CompileStatic
class OidcAuditPublisher {

    /** Dedicated audit channel; operators route this logger to the audit sink. */
    static final String AUDIT_LOGGER_NAME = 'org.rundeck.oidc.audit'

    static final String EVENT_LOGIN_STARTED = 'login_started'
    static final String EVENT_LOGIN_SUCCEEDED = 'login_succeeded'
    static final String EVENT_LOGIN_FAILED = 'login_failed'
    static final String EVENT_ROLE_MAPPING_DENIED = 'role_mapping_denied'
    static final String EVENT_LOCAL_LOGOUT = 'local_logout'
    static final String EVENT_RP_LOGOUT = 'rp_logout'
    static final String EVENT_BACKCHANNEL_LOGOUT = 'backchannel_logout'
    static final String EVENT_SESSION_EXPIRED = 'session_expired'

    private static final Pattern CORRELATION_ID_PATTERN = Pattern.compile('[A-Za-z0-9-]{8,64}')
    private static final String HMAC_ALGORITHM = 'HmacSHA256'
    private static final char[] HEX_DIGITS = '0123456789abcdef'.toCharArray()

    /** The fixed field order of every audit record; null or blank values are omitted. */
    private static final List<String> FIELD_ORDER = Collections.unmodifiableList(
            ['event', 'ts', 'correlation', 'outcome', 'reason', 'provider', 'subject', 'roles', 'session'])

    private static final Logger AUDIT_LOGGER = LoggerFactory.getLogger(AUDIT_LOGGER_NAME)

    private final byte[] currentKey
    private final byte[] previousKey
    private final Clock clock
    private final boolean noop

    /**
     * Loads the audit HMAC key material at startup; any unsafe or missing key file fails fast.
     *
     * @param configuration validated OIDC configuration carrying the audit key file paths
     * @param secretResolver the bounded secret file reader shared with client secrets
     */
    OidcAuditPublisher(final OidcConfiguration configuration, final OidcClientSecretResolver secretResolver) {
        this(configuration, secretResolver, Clock.systemUTC())
    }

    OidcAuditPublisher(
            final OidcConfiguration configuration,
            final OidcClientSecretResolver secretResolver,
            final Clock clock
    ) {
        Objects.requireNonNull(configuration, 'configuration')
        Objects.requireNonNull(secretResolver, 'secretResolver')
        this.clock = Objects.requireNonNull(clock, 'clock')
        this.currentKey = secretResolver.resolve(Path.of(configuration.auditHmacKeyFile))
                .getBytes(StandardCharsets.UTF_8)
        this.previousKey = (configuration.auditPreviousHmacKeyFile == null ||
                configuration.auditPreviousHmacKeyFile.trim().isEmpty())
                ? null
                : secretResolver.resolve(Path.of(configuration.auditPreviousHmacKeyFile))
                        .getBytes(StandardCharsets.UTF_8)
        this.noop = false
    }

    private OidcAuditPublisher() {
        this.currentKey = null
        this.previousKey = null
        this.clock = Clock.systemUTC()
        this.noop = true
    }

    /**
     * A publisher that discards every event; used by components constructed outside the enabled
     * OIDC wiring (unit tests, default constructors) so callers never need null checks.
     *
     * @return the no-op audit publisher
     */
    static OidcAuditPublisher noop() {
        return new OidcAuditPublisher()
    }

    /**
     * Records the start of an authorization-code flow for a provider.
     *
     * @param providerAlias the registration identifier of the selected provider
     * @param correlationId the correlation identifier for this login attempt
     */
    void loginStarted(final String providerAlias, final String correlationId) {
        emit(baseFields(EVENT_LOGIN_STARTED, 'started', null, providerAlias, correlationId))
    }

    /**
     * Records a completed OIDC login.
     *
     * @param providerAlias the registration identifier used for the login
     * @param issuer the {@code iss} claim of the authenticated identity
     * @param subject the {@code sub} claim of the authenticated identity
     * @param mappedRoles the Rundeck roles granted by the exact-match mapping
     * @param sessionId the local HTTP session identifier created for the login
     */
    void loginSucceeded(
            final String providerAlias,
            final String issuer,
            final String subject,
            final Collection<String> mappedRoles,
            final String sessionId
    ) {
        final Map<String, String> fields = baseFields(EVENT_LOGIN_SUCCEEDED, 'success', null, providerAlias, null)
        fields.put('subject', protectSubject(issuer, subject))
        if (mappedRoles != null && !mappedRoles.isEmpty()) {
            fields.put('roles', String.join(',', mappedRoles))
        }
        fields.put('session', protectSession(sessionId))
        emit(fields)
    }

    /**
     * Records a failed OIDC login with its bounded reason code.
     *
     * @param providerAlias the registration identifier of the attempted provider, when known
     * @param reason the bounded failure reason code
     * @param correlationId the correlation identifier shown on the sanitized error page
     */
    void loginFailed(final String providerAlias, final String reason, final String correlationId) {
        emit(baseFields(EVENT_LOGIN_FAILED, 'failure', reason, providerAlias, correlationId))
    }

    /**
     * Records a role-mapping denial before any session is created.
     *
     * @param providerAlias the registration identifier of the provider
     * @param issuer the {@code iss} claim of the denied identity
     * @param subject the {@code sub} claim of the denied identity
     * @param reason the bounded denial reason code
     */
    void roleMappingDenied(
            final String providerAlias,
            final String issuer,
            final String subject,
            final String reason
    ) {
        final Map<String, String> fields = baseFields(EVENT_ROLE_MAPPING_DENIED, 'denied', reason, providerAlias, null)
        fields.put('subject', protectSubject(issuer, subject))
        emit(fields)
    }

    /**
     * Records a local logout (Rundeck session only): break-glass logins, OIDC-disabled
     * authentications and providers without an end-session endpoint.
     *
     * @param principalName the authenticated principal name, HMAC-protected before logging
     */
    void localLogout(final String principalName) {
        final Map<String, String> fields = baseFields(EVENT_LOCAL_LOGOUT, 'success', null, null, null)
        fields.put('subject', protectPrincipal(principalName))
        emit(fields)
    }

    /**
     * Records an RP-initiated logout that hands the user back to the provider end-session
     * endpoint.
     *
     * @param providerAlias the registration identifier of the provider
     * @param issuer the {@code iss} claim of the identity logging out
     * @param subject the {@code sub} claim of the identity logging out
     * @param sessionId the local HTTP session identifier being terminated
     */
    void rpLogout(
            final String providerAlias,
            final String issuer,
            final String subject,
            final String sessionId
    ) {
        final Map<String, String> fields = baseFields(EVENT_RP_LOGOUT, 'success', null, providerAlias, null)
        fields.put('subject', protectSubject(issuer, subject))
        fields.put('session', protectSession(sessionId))
        emit(fields)
    }

    /**
     * Records the terminal decision on a back-channel logout token.
     *
     * @param providerAlias the registration identifier addressed by the token
     * @param issuer the {@code iss} claim carried by the logout token, when present
     * @param subject the {@code sub} claim carried by the logout token, when present
     * @param outcome {@code accepted} or {@code rejected}
     * @param reason the bounded reason code for rejections, {@code null} when accepted
     */
    void backChannelLogout(
            final String providerAlias,
            final String issuer,
            final String subject,
            final String outcome,
            final String reason
    ) {
        final Map<String, String> fields = baseFields(EVENT_BACKCHANNEL_LOGOUT, outcome, reason, providerAlias, null)
        fields.put('subject', protectSubject(issuer, subject))
        emit(fields)
    }

    /**
     * Records the expiration of an OIDC session that reached its absolute lifetime.
     *
     * @param sessionId the local HTTP session identifier that expired
     */
    void sessionExpired(final String sessionId) {
        final Map<String, String> fields = baseFields(EVENT_SESSION_EXPIRED, 'expired', null, null, null)
        fields.put('session', protectSession(sessionId))
        emit(fields)
    }

    /**
     * HMAC-protects an OIDC identity composed as {@code issuer || 0x00 || sub}; {@code null}
     * or empty input yields {@code null} so the field is omitted from the record.
     *
     * @param issuer the identity issuer claim
     * @param subject the identity subject claim
     * @return the lowercase hex MAC, or {@code null} when the identity is absent
     */
    String protectSubject(final String issuer, final String subject) {
        if (subject == null || subject.isEmpty()) {
            return null
        }
        final String composed = (issuer == null ? '' : issuer) + '\u0000' + subject
        return protect('subject', composed)
    }

    /**
     * HMAC-protects a local HTTP session identifier; raw session identifiers never reach the
     * audit record.
     *
     * @param sessionId the local session identifier
     * @return the lowercase hex MAC, or {@code null} when the identifier is absent
     */
    String protectSession(final String sessionId) {
        return protect('session', sessionId)
    }

    /**
     * HMAC-protects an authenticated principal name for local-only logouts, where the identity
     * may be a non-OIDC (break-glass) user; raw names never reach the audit record.
     *
     * @param principalName the authenticated principal name
     * @return the lowercase hex MAC, or {@code null} when the name is absent
     */
    String protectPrincipal(final String principalName) {
        return protect('principal', principalName)
    }

    /**
     * Verifies a hex MAC against the current key and, during the dual-read rotation window,
     * against the previous key as well. Comparison is constant-time.
     *
     * @param domain the domain separation prefix originally used ({@code subject}, {@code session}, {@code principal})
     * @param value the original (unprotected) value
     * @param hexMac the recorded MAC to verify
     * @return {@code true} when either active key produced the MAC
     */
    boolean verifyProtected(final String domain, final String value, final String hexMac) {
        if (noop || value == null || value.isEmpty() || hexMac == null || hexMac.isEmpty()) {
            return false
        }
        final byte[] recorded = hexMac.getBytes(StandardCharsets.UTF_8)
        final byte[] expectedCurrent = macBytes(domain, value, currentKey)
        if (MessageDigest.isEqual(recorded, hex(expectedCurrent).getBytes(StandardCharsets.UTF_8))) {
            return true
        }
        if (previousKey == null) {
            return false
        }
        final byte[] expectedPrevious = macBytes(domain, value, previousKey)
        return MessageDigest.isEqual(recorded, hex(expectedPrevious).getBytes(StandardCharsets.UTF_8))
    }

    private String protect(final String domain, final String value) {
        if (noop || value == null || value.isEmpty()) {
            return null
        }
        return hex(macBytes(domain, value, currentKey))
    }

    private static byte[] macBytes(final String domain, final String value, final byte[] key) {
        final Mac mac = Mac.getInstance(HMAC_ALGORITHM)
        mac.init(new SecretKeySpec(key, HMAC_ALGORITHM))
        mac.update(domain.getBytes(StandardCharsets.UTF_8))
        mac.update((byte) 0x00)
        return mac.doFinal(value.getBytes(StandardCharsets.UTF_8))
    }

    private Map<String, String> baseFields(
            final String event,
            final String outcome,
            final String reason,
            final String providerAlias,
            final String correlationId
    ) {
        final Map<String, String> fields = new LinkedHashMap<>()
        fields.put('event', event)
        fields.put('ts', Instant.ofEpochMilli(clock.millis()).toString())
        if (correlationId != null && CORRELATION_ID_PATTERN.matcher(correlationId).matches()) {
            fields.put('correlation', correlationId)
        }
        if (outcome != null && !outcome.isEmpty()) {
            fields.put('outcome', outcome)
        }
        if (reason != null && !reason.isEmpty()) {
            fields.put('reason', reason)
        }
        if (providerAlias != null && !providerAlias.isEmpty()) {
            fields.put('provider', providerAlias)
        }
        return fields
    }

    /**
     * Renders and publishes one record; the single funnel every event passes through. Values are
     * sanitized against CR/LF/tab before formatting so no field can forge a second record.
     *
     * @param fields the event fields keyed by name
     */
    protected void emit(final Map<String, String> fields) {
        if (noop) {
            return
        }
        AUDIT_LOGGER.info(format(fields))
    }

    /**
     * Renders a record in the fixed field order, omitting absent fields.
     *
     * @param fields the event fields keyed by name
     * @return the single-line audit record
     */
    protected String format(final Map<String, String> fields) {
        final StringBuilder line = new StringBuilder(160)
        for (String name : FIELD_ORDER) {
            final String value = fields.get(name)
            if (value == null || value.isEmpty()) {
                continue
            }
            if (line.length() > 0) {
                line.append(' ')
            }
            line.append(name).append('=').append(sanitize(value))
        }
        return line.toString()
    }

    private static String sanitize(final String value) {
        return value.replace('\r', '_').replace('\n', '_').replace('\t', '_')
    }

    private static String hex(final byte[] bytes) {
        final char[] encoded = new char[bytes.length * 2]
        for (int i = 0; i < bytes.length; i++) {
            final int value = bytes[i] & 0xff
            encoded[i * 2] = HEX_DIGITS[value >>> 4]
            encoded[i * 2 + 1] = HEX_DIGITS[value & 0x0f]
        }
        return new String(encoded)
    }
}
