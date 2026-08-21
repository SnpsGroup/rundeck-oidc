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
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.core.OAuth2TokenValidator
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtClaimNames

import java.time.Clock
import java.time.Instant

/**
 * Rundeck-specific ID token policy applied on top of the signature validation performed by the decoder.
 *
 * <ul>
 *   <li>The protected header must carry exactly the configured asymmetric algorithm ({@code RS256});
 *       {@code none} and symmetric algorithms never pass, and {@code jku}/{@code x5u} header
 *       parameters supplied by the token are rejected outright.</li>
 *   <li>The issuer must match the validated provider issuer, the client id must appear in
 *       {@code aud}, and any {@code azp} must equal the client id.</li>
 *   <li>{@code sub} must be non-empty and bounded; {@code exp}/{@code nbf}/{@code iat} are enforced
 *       with the configured clock skew; {@code auth_time} is required and bounded whenever a
 *       maximum authentication age is configured.</li>
 *   <li>{@code acr} must be one of the configured required values; {@code amr} must intersect the
 *       configured required methods (any-of semantics).</li>
 * </ul>
 *
 * Error descriptions are bounded reason codes and never echo token material.
 */
@CompileStatic
final class RundeckOidcIdTokenValidator implements OAuth2TokenValidator<Jwt> {
    static final String ERROR_CODE = 'invalid_id_token'
    private static final String ALGORITHM_HEADER = 'alg'
    private static final String JKU_HEADER = 'jku'
    private static final String X5U_HEADER = 'x5u'
    private static final String AZP_CLAIM = 'azp'
    private static final String AUTH_TIME_CLAIM = 'auth_time'
    private static final String ACR_CLAIM = 'acr'
    private static final String AMR_CLAIM = 'amr'
    private static final int MAXIMUM_SUBJECT_LENGTH = 255

    private final Clock clock
    private final OidcConfiguration configuration
    private final OidcProviderConfiguration provider

    RundeckOidcIdTokenValidator(final OidcConfiguration configuration, final OidcProviderConfiguration provider) {
        this(Clock.systemUTC(), configuration, provider)
    }

    RundeckOidcIdTokenValidator(
            final Clock clock,
            final OidcConfiguration configuration,
            final OidcProviderConfiguration provider
    ) {
        this.clock = Objects.requireNonNull(clock, 'clock')
        this.configuration = Objects.requireNonNull(configuration, 'configuration')
        this.provider = Objects.requireNonNull(provider, 'provider')
    }

    @Override
    OAuth2TokenValidatorResult validate(final Jwt idToken) {
        Objects.requireNonNull(idToken, 'idToken must not be null')
        final List<OAuth2Error> errors = new ArrayList<>()
        final Instant now = clock.instant()
        final long skew = configuration.allowedClockSkewSeconds

        validateHeader(idToken, errors)
        validateIssuer(idToken, errors)
        validateSubject(idToken, errors)
        validateAudience(idToken, errors)
        validateAuthorizedParty(idToken, errors)
        validateTemporal(idToken, now, skew, errors)
        validateAuthenticationAge(idToken, now, skew, errors)
        validateAcr(idToken, errors)
        validateAmr(idToken, errors)

        return errors.isEmpty()
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(errors)
    }

    private void validateHeader(final Jwt idToken, final List<OAuth2Error> errors) {
        final Object algorithm = idToken.headers.get(ALGORITHM_HEADER)
        if (algorithm == null || algorithm.toString() != provider.idTokenJwsAlgorithm) {
            errors.add(error('signature algorithm does not match the configured provider algorithm'))
        }
        if (idToken.headers.containsKey(JKU_HEADER) || idToken.headers.containsKey(X5U_HEADER)) {
            errors.add(error('token supplied a remote key location header'))
        }
    }

    private void validateIssuer(final Jwt idToken, final List<OAuth2Error> errors) {
        // Claim-based string comparison: JwtClaimAccessor.getIssuer() coerces the claim to a URL,
        // which is wrong for issuers that are not URLs.
        final String issuer = idToken.getClaimAsString(JwtClaimNames.ISS)
        if (provider.issuerUri == null || issuer == null
                || issuer != provider.issuerUri.toString()) {
            errors.add(error('issuer does not match the configured provider issuer'))
        }
    }

    private void validateSubject(final Jwt idToken, final List<OAuth2Error> errors) {
        final String subject = idToken.subject
        if (subject == null || subject.isEmpty() || subject.length() > MAXIMUM_SUBJECT_LENGTH) {
            errors.add(error('subject is missing or exceeds the allowed length'))
        }
    }

    private void validateAudience(final Jwt idToken, final List<OAuth2Error> errors) {
        final List<String> audience = idToken.audience
        if (audience == null || !audience.contains(provider.clientId)) {
            errors.add(error('audience does not include the configured client id'))
        }
    }

    private void validateAuthorizedParty(final Jwt idToken, final List<OAuth2Error> errors) {
        if (idToken.hasClaim(AZP_CLAIM) && idToken.getClaimAsString(AZP_CLAIM) != provider.clientId) {
            errors.add(error('authorized party does not match the configured client id'))
        }
    }

    private void validateTemporal(
            final Jwt idToken,
            final Instant now,
            final long skew,
            final List<OAuth2Error> errors
    ) {
        final Instant expiresAt = idToken.expiresAt
        if (expiresAt == null || now.isAfter(expiresAt.plusSeconds(skew))) {
            errors.add(error('token is expired'))
        }
        final Instant notBefore = idToken.notBefore
        if (notBefore != null && now.plusSeconds(skew).isBefore(notBefore)) {
            errors.add(error('token is not yet valid'))
        }
        final Instant issuedAt = idToken.issuedAt
        if (issuedAt == null) {
            errors.add(error('token is missing the issued-at claim'))
        } else if (issuedAt.isAfter(now.plusSeconds(skew))) {
            errors.add(error('issued-at claim is in the future'))
        }
    }

    private void validateAuthenticationAge(
            final Jwt idToken,
            final Instant now,
            final long skew,
            final List<OAuth2Error> errors
    ) {
        if (configuration.maximumAuthenticationAgeSeconds <= 0) {
            return
        }
        final Instant authenticationTime = idToken.getClaimAsInstant(AUTH_TIME_CLAIM)
        if (authenticationTime == null) {
            errors.add(error('authentication time claim is required'))
            return
        }
        final Instant maximumAge = authenticationTime
                .plusSeconds(configuration.maximumAuthenticationAgeSeconds)
                .plusSeconds(skew)
        if (now.isAfter(maximumAge)) {
            errors.add(error('authentication age exceeds the configured maximum'))
        }
    }

    private void validateAcr(final Jwt idToken, final List<OAuth2Error> errors) {
        if (provider.requiredAcr.isEmpty()) {
            return
        }
        final String acr = idToken.getClaimAsString(ACR_CLAIM)
        if (acr == null || !provider.requiredAcr.contains(acr)) {
            errors.add(error('authentication context class does not satisfy the configured requirement'))
        }
    }

    private void validateAmr(final Jwt idToken, final List<OAuth2Error> errors) {
        if (provider.requiredAmr.isEmpty()) {
            return
        }
        final List<String> methods = idToken.getClaimAsStringList(AMR_CLAIM)
        boolean satisfied = false
        if (methods != null) {
            for (String method : methods) {
                if (provider.requiredAmr.contains(method)) {
                    satisfied = true
                    break
                }
            }
        }
        if (!satisfied) {
            errors.add(error('authentication methods do not satisfy the configured requirement'))
        }
    }

    private static OAuth2Error error(final String description) {
        return new OAuth2Error(ERROR_CODE, description, null)
    }
}
