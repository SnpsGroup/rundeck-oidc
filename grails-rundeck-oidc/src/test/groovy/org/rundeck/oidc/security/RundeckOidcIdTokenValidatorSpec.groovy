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

import org.rundeck.oidc.config.OidcConfiguration
import org.springframework.security.oauth2.jwt.Jwt
import spock.lang.Specification

import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset

class RundeckOidcIdTokenValidatorSpec extends Specification {
    private static final class MutableClock extends Clock {
        volatile Instant current = Instant.parse('2026-08-21T12:00:00Z')

        @Override
        Instant instant() { current }

        @Override
        ZoneId getZone() { ZoneOffset.UTC }

        @Override
        Clock withZone(final ZoneId zone) { this }
    }

    private static final String DEFAULT_ISSUER = 'https://auth.snpsgroup.com/realms/platform'

    private final MutableClock clock = new MutableClock()

    def "accepts a well-formed ID token"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(
                28800, ['urn:snps:phr'], ['mfa'], 60)

        expect:
        validator.validate(idToken([
                azp    : 'rundeck-ops',
                auth_time: clock.current.epochSecond - 60,
                acr    : 'urn:snps:phr',
                amr    : ['pwd', 'mfa']
        ])).hasErrors() == false
    }

    def "rejects a wrong issuer"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(28800, [], [], 60)

        expect:
        validator.validate(idToken([:], 'https://evil.example/realms/other')).hasErrors()
    }

    def "rejects a token whose audience misses the client id"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(28800, [], [], 60)

        expect:
        validator.validate(idToken([audience: ['other-client']])).hasErrors()
    }

    def "rejects an authorized party different from the client id"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(28800, [], [], 60)

        expect:
        validator.validate(idToken([azp: 'other-client'])).hasErrors()
    }

    def "rejects a missing or oversized subject"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(28800, [], [], 60)

        expect:
        validator.validate(idToken([subject: ''])).hasErrors()
        validator.validate(idToken([subject: 'x' * 256])).hasErrors()
    }

    def "rejects an expired token beyond the allowed skew"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(0, [], [], 60)

        when:
        Jwt expired = idToken(
                [:], DEFAULT_ISSUER,
                clock.current.minusSeconds(600),
                null,
                clock.current.minusSeconds(1200))

        then:
        validator.validate(expired).hasErrors()
    }

    def "accepts a token expiring within the allowed skew"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(0, [], [], 60)

        expect:
        !validator.validate(idToken(
                [:], DEFAULT_ISSUER,
                clock.current.minusSeconds(30))).hasErrors()
    }

    def "rejects a token not yet valid"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(28800, [], [], 60)

        expect:
        validator.validate(idToken([notBefore: clock.current.plusSeconds(3600)])).hasErrors()
    }

    def "rejects an issued-at in the future beyond the skew"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(0, [], [], 60)

        expect:
        validator.validate(idToken(
                [:], DEFAULT_ISSUER,
                clock.current.plusSeconds(3900),
                null,
                clock.current.plusSeconds(3600))).hasErrors()
        !validator.validate(idToken(
                [:], DEFAULT_ISSUER,
                clock.current.plusSeconds(3600),
                null,
                clock.current.plusSeconds(30))).hasErrors()
    }

    def "rejects a token without issued-at"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(28800, [], [], 60)

        expect:
        validator.validate(idToken([issuedAt: 'omit'])).hasErrors()
    }

    def "rejects a stale authentication when a maximum age is configured"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(3600, [], [], 60)

        expect:
        validator.validate(idToken([auth_time: clock.current.epochSecond - 7200])).hasErrors()
    }

    def "requires auth_time when a maximum age is configured"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(3600, [], [], 60)

        expect:
        validator.validate(idToken([:])).hasErrors()
    }

    def "does not require auth_time when no maximum age is configured"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(0, [], [], 60)

        expect:
        !validator.validate(idToken([:])).hasErrors()
    }

    def "rejects an authentication age only beyond the allowed combination of age and skew"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(3600, [], [], 60)

        expect:
        !validator.validate(idToken([auth_time: clock.current.epochSecond - 3600 - 30])).hasErrors()
        validator.validate(idToken([auth_time: clock.current.epochSecond - 3600 - 120])).hasErrors()
    }

    def "rejects an acr outside the required set"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(0, ['urn:snps:phr'], [], 60)

        expect:
        validator.validate(idToken([acr: 'urn:other'])).hasErrors()
        validator.validate(idToken([acr: null])).hasErrors()
        !validator.validate(idToken([acr: 'urn:snps:phr'])).hasErrors()
    }

    def "rejects an amr disjoint from the required methods"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(0, [], ['mfa', 'hwk'], 60)

        expect:
        validator.validate(idToken([amr: ['pwd']])).hasErrors()
        validator.validate(idToken([amr: null])).hasErrors()
        !validator.validate(idToken([amr: ['pwd', 'hwk']])).hasErrors()
    }

    def "rejects a token signed with a disallowed algorithm"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(28800, [], [], 60)

        expect:
        validator.validate(idToken([:], null, null, null, null, 'HS256')).hasErrors()
        validator.validate(idToken([:], null, null, null, null, 'none')).hasErrors()
    }

    def "rejects tokens carrying jku or x5u header parameters"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(28800, [], [], 60)

        expect:
        validator.validate(idToken([:], null, null, null, null, 'RS256', [( 'jku' ): 'https://evil.example/jwks'])).hasErrors()
        validator.validate(idToken([:], null, null, null, null, 'RS256', [('x5u'): 'https://evil.example/cert'])).hasErrors()
    }

    def "never echoes token material in error descriptions"() {
        given:
        RundeckOidcIdTokenValidator validator = validator(3600, ['urn:snps:phr'], ['mfa'], 60)

        when:
        def result = validator.validate(idToken([acr: 'urn:wrong'], 'https://evil.example/realms/other'))

        then:
        result.hasErrors()
        result.errors.every { !it.description.contains('secret-token-value') }
    }

    private RundeckOidcIdTokenValidator validator(
            final int maximumAuthenticationAgeSeconds,
            final List<String> requiredAcr,
            final List<String> requiredAmr,
            final int allowedClockSkewSeconds
    ) {
        OidcConfiguration configuration = OidcConfiguration.from([
                enabled: true,
                primaryAuthenticationMode: 'native_oidc',
                canonicalBaseUrl: 'https://ops.snpsgroup.com',
                maximumAuthenticationAgeSeconds: maximumAuthenticationAgeSeconds,
                allowedClockSkewSeconds: allowedClockSkewSeconds,
                providers: [keycloak: [
                        issuerUri: 'https://auth.snpsgroup.com/realms/platform',
                        clientId: 'rundeck-ops',
                        idTokenJwsAlgorithm: 'RS256',
                        requiredAcr: requiredAcr,
                        requiredAmr: requiredAmr
                ]]
        ], false, false, true)
        new RundeckOidcIdTokenValidator(clock, configuration, configuration.providers.get('keycloak'))
    }

    private Jwt idToken(
            final Map<String, Object> overrides = [:],
            final String issuer = 'https://auth.snpsgroup.com/realms/platform',
            final Instant expiresAt = null,
            final Instant notBefore = null,
            final Instant issuedAt = null,
            final String algorithm = 'RS256',
            final Map<String, Object> headerExtras = [:]
    ) {
        Jwt.Builder builder = Jwt.withTokenValue('secret-token-value')
                .header('alg', algorithm)
        headerExtras.each { String name, Object value -> builder.header(name, value) }
        if (issuer != null) {
            builder.issuer(issuer)
        }
        builder.subject(overrides.getOrDefault('subject', 'user-123') as String)
        builder.audience((overrides.getOrDefault('audience', ['rundeck-ops'])) as List<String>)
        final Object issuedOverride = overrides.get('issuedAt')
        if (issuedOverride != 'omit') {
            final Instant effectiveIssuedAt = issuedOverride instanceof Instant
                    ? (Instant) issuedOverride
                    : (issuedAt != null ? issuedAt : clock.current.minusSeconds(60))
            builder.issuedAt(effectiveIssuedAt)
        }
        builder.expiresAt(expiresAt != null ? expiresAt : clock.current.plusSeconds(300))
        if (notBefore != null) {
            builder.notBefore(notBefore)
        }
        ['azp', 'auth_time', 'acr', 'amr'].each { String claim ->
            if (overrides.containsKey(claim)) {
                Object value = overrides.get(claim)
                if (value != null) {
                    builder.claim(claim, value)
                }
            }
        }
        return builder.build()
    }
}
