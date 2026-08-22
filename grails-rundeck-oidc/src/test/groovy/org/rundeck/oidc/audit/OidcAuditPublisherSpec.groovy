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

import org.rundeck.oidc.OidcTestConfigurations
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcConfigurationException
import org.rundeck.oidc.secrets.OidcClientSecretResolver
import spock.lang.Specification
import spock.lang.Subject

import java.nio.file.Files
import java.nio.file.Path
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

@Subject(OidcAuditPublisher)
class OidcAuditPublisherSpec extends Specification {

    private static final Instant NOW = Instant.ofEpochSecond(1_700_000_000L)
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC)
    private static final String ISSUER = 'https://auth.snpsgroup.com/realms/platform'

    private final OidcClientSecretResolver resolver = new OidcClientSecretResolver()

    private static Path keyFile(final String content) {
        OidcTestConfigurations.auditKeyFile().with {
            Files.writeString(it, content)
            it
        }
    }

    private OidcConfiguration configuration(final Map<String, Object> auditOverrides = [:]) {
        final Map<String, Object> audit = [hmacKeyFile: keyFile('primary-key\n').toString()]
        audit.putAll(auditOverrides)
        OidcTestConfigurations.enabledConfiguration([audit: audit])
    }

    def "fails fast when the HMAC key file is missing or unsafe"() {
        given:
        OidcConfiguration config = configuration([hmacKeyFile: temporaryDirectory().resolve('absent').toString()])

        when:
        new OidcAuditPublisher(config, resolver, CLOCK)

        then:
        thrown(OidcConfigurationException)
    }

    def "protects subjects deterministically with domain separation"() {
        given:
        OidcAuditPublisher publisher = new OidcAuditPublisher(configuration(), resolver, CLOCK)

        expect: 'the same identity always maps to the same MAC'
        publisher.protectSubject(ISSUER, 'user-123') == publisher.protectSubject(ISSUER, 'user-123')

        and: 'distinct subjects, issuers and domains never collide'
        publisher.protectSubject(ISSUER, 'user-123') != publisher.protectSubject(ISSUER, 'user-456')
        publisher.protectSubject(ISSUER, 'user-123') != publisher.protectSubject('https://other.example/realms/x', 'user-123')
        publisher.protectSubject(ISSUER, 'session-1') != publisher.protectSession('session-1')

        and: 'absent subjects are omitted, never MACed'
        publisher.protectSubject(ISSUER, null) == null
        publisher.protectSubject(ISSUER, '') == null
        publisher.protectSession(null) == null
    }

    def "a different HMAC key produces a different MAC for the same identity"() {
        given:
        OidcAuditPublisher first = new OidcAuditPublisher(
                configuration([hmacKeyFile: keyFile('key-a\n').toString()]), resolver, CLOCK)
        OidcAuditPublisher second = new OidcAuditPublisher(
                configuration([hmacKeyFile: keyFile('key-b\n').toString()]), resolver, CLOCK)

        expect:
        first.protectSubject(ISSUER, 'user-123') != second.protectSubject(ISSUER, 'user-123')
    }

    def "verifies MACs against the current and the previous key during dual-read rotation"() {
        given:
        Path previous = keyFile('previous-key\n')
        OidcConfiguration before = configuration([hmacKeyFile: previous.toString()])
        OidcAuditPublisher rotated = new OidcAuditPublisher(
                configuration([hmacKeyFile: keyFile('current-key\n').toString(),
                               previousHmacKeyFile: previous.toString()]),
                resolver, CLOCK)

        when: 'a record was written before the rotation'
        String macFromPreviousKey = new OidcAuditPublisher(before, resolver, CLOCK).protectSession('session-9')

        then: 'it still correlates under dual-read, and current-key MACs verify too'
        rotated.verifyProtected('session', 'session-9', macFromPreviousKey)
        rotated.verifyProtected('session', 'session-9', rotated.protectSession('session-9'))

        and: 'wrong values or MACs never verify'
        !rotated.verifyProtected('session', 'session-10', macFromPreviousKey)
        !rotated.verifyProtected('session', 'session-9', 'deadbeef')
        !rotated.verifyProtected('session', null, macFromPreviousKey)
    }

    def "does not verify previous-key MACs outside the dual-read window"() {
        given:
        Path previous = keyFile('previous-key\n')
        String oldMac = new OidcAuditPublisher(
                configuration([hmacKeyFile: previous.toString()]), resolver, CLOCK).protectSession('session-9')
        OidcAuditPublisher current = new OidcAuditPublisher(configuration(), resolver, CLOCK)

        expect:
        !current.verifyProtected('session', 'session-9', oldMac)
    }

    def "login events carry only the bounded, protected fields"() {
        given:
        CapturingAuditPublisher publisher = new CapturingAuditPublisher(configuration(), resolver, CLOCK)

        when:
        publisher.loginStarted('keycloak', 'correlation-123')
        publisher.loginSucceeded('keycloak', ISSUER, 'user-123', ['rundeck-operator', 'rundeck-admin'], 'session-1')
        publisher.loginFailed('keycloak', 'no_mapped_role', 'correlation-456')

        then:
        publisher.emitted*.get('event') == [
                OidcAuditPublisher.EVENT_LOGIN_STARTED,
                OidcAuditPublisher.EVENT_LOGIN_SUCCEEDED,
                OidcAuditPublisher.EVENT_LOGIN_FAILED,
        ]
        publisher.emitted.every { it.get('ts') == NOW.toString() }

        and: 'the started event names the provider without identity data'
        publisher.emitted[0].get('provider') == 'keycloak'
        publisher.emitted[0].get('outcome') == 'started'
        !publisher.emitted[0].containsKey('subject')

        and: 'the success event protects subject and session and joins mapped roles'
        publisher.emitted[1].get('subject') == publisher.protectSubject(ISSUER, 'user-123')
        publisher.emitted[1].get('session') == publisher.protectSession('session-1')
        publisher.emitted[1].get('roles') == 'rundeck-operator,rundeck-admin'
        publisher.emitted[1].get('outcome') == 'success'

        and: 'the failure event carries the bounded reason and correlation identifier'
        publisher.emitted[2].get('reason') == 'no_mapped_role'
        publisher.emitted[2].get('correlation') == 'correlation-456'
        publisher.emitted[2].get('outcome') == 'failure'
    }

    def "invalid correlation identifiers are omitted rather than logged"() {
        given:
        CapturingAuditPublisher publisher = new CapturingAuditPublisher(configuration(), resolver, CLOCK)

        when:
        publisher.loginFailed('keycloak', 'unknown', 'forge\r\ninjection=1')

        then:
        !publisher.emitted[0].containsKey('correlation')
    }

    def "role mapping denial, logout and expiry events stay bounded"() {
        given:
        CapturingAuditPublisher publisher = new CapturingAuditPublisher(configuration(), resolver, CLOCK)

        when:
        publisher.roleMappingDenied('keycloak', ISSUER, 'user-123', 'too_many_groups')
        publisher.localLogout('admin')
        publisher.rpLogout('keycloak', ISSUER, 'user-123', 'session-7')
        publisher.backChannelLogout('keycloak', ISSUER, 'user-123', 'rejected', 'replayed_token')
        publisher.backChannelLogout('keycloak', ISSUER, 'user-123', 'accepted', null)
        publisher.sessionExpired('session-7')

        then:
        publisher.emitted*.get('event') == [
                OidcAuditPublisher.EVENT_ROLE_MAPPING_DENIED,
                OidcAuditPublisher.EVENT_LOCAL_LOGOUT,
                OidcAuditPublisher.EVENT_RP_LOGOUT,
                OidcAuditPublisher.EVENT_BACKCHANNEL_LOGOUT,
                OidcAuditPublisher.EVENT_BACKCHANNEL_LOGOUT,
                OidcAuditPublisher.EVENT_SESSION_EXPIRED,
        ]
        publisher.emitted[0].get('subject') == publisher.protectSubject(ISSUER, 'user-123')
        publisher.emitted[0].get('reason') == 'too_many_groups'
        publisher.emitted[1].get('subject') == publisher.protectPrincipal('admin')
        publisher.emitted[2].get('session') == publisher.protectSession('session-7')
        publisher.emitted[3].get('outcome') == 'rejected'
        publisher.emitted[3].get('reason') == 'replayed_token'
        publisher.emitted[4].get('outcome') == 'accepted'
        !publisher.emitted[4].containsKey('reason')
        publisher.emitted[5].get('session') == publisher.protectSession('session-7')
    }

    def "records render in the fixed field order, omitting absent values"() {
        given:
        OidcAuditPublisher publisher = new OidcAuditPublisher(configuration(), resolver, CLOCK)
        Map<String, String> fields = [
                session    : 'sess-mac',
                event      : OidcAuditPublisher.EVENT_LOGIN_SUCCEEDED,
                ts         : NOW.toString(),
                subject    : 'subject-mac',
                outcome    : 'success',
                roles      : 'rundeck-operator',
                ignored    : 'never-rendered',
                correlation: '',
        ]

        when:
        String line = publisher.format(fields)

        then: 'only known fields appear, in order, and unknown keys never render'
        line == "event=login_succeeded ts=${NOW} outcome=success subject=subject-mac roles=rundeck-operator session=sess-mac".toString()
    }

    def "record values cannot forge a second line"() {
        given:
        OidcAuditPublisher publisher = new OidcAuditPublisher(configuration(), resolver, CLOCK)

        when:
        String line = publisher.format([event: 'login_failed', reason: 'a\r\nb\tc'])

        then:
        line == 'event=login_failed reason=a__b_c'
    }

    def "the no-op publisher discards everything without error"() {
        given:
        OidcAuditPublisher publisher = OidcAuditPublisher.noop()

        when:
        publisher.loginStarted('keycloak', 'correlation-123')
        publisher.loginSucceeded('keycloak', ISSUER, 'user-123', ['rundeck-operator'], 'session-1')
        publisher.loginFailed('keycloak', 'unknown', 'correlation-456')
        publisher.sessionExpired('session-1')

        then:
        noExceptionThrown()
        publisher.protectSubject(ISSUER, 'user-123') == null
        publisher.protectSession('session-1') == null
        !publisher.verifyProtected('session', 'session-1', 'anything')
    }

    def "the no-op publisher also discards mapping, logout and backchannel events"() {
        given:
        OidcAuditPublisher publisher = OidcAuditPublisher.noop()

        when:
        publisher.roleMappingDenied('keycloak', ISSUER, 'user-123', 'no_mapped_role')
        publisher.localLogout('admin')
        publisher.rpLogout('keycloak', ISSUER, 'user-123', 'session-9')
        publisher.backChannelLogout('keycloak', ISSUER, 'user-123', 'accepted', null)
        publisher.backChannelLogout('keycloak', null, null, 'rejected', 'invalid_token')

        then:
        noExceptionThrown()
        publisher.protectPrincipal('admin') == null
    }

    def "login success omits the roles field when no roles are mapped"() {
        given:
        CapturingAuditPublisher publisher = new CapturingAuditPublisher(configuration(), resolver, CLOCK)

        when:
        publisher.loginSucceeded('keycloak', ISSUER, 'user-123', roles, 'session-1')

        then:
        !publisher.emitted[0].containsKey('roles')

        where:
        roles << [null, []]
    }

    def "verify rejects null or empty MAC material"() {
        given:
        OidcAuditPublisher publisher = new OidcAuditPublisher(configuration(), resolver, CLOCK)
        String validMac = publisher.protectSession('session-1')

        expect:
        !publisher.verifyProtected('session', 'session-1', null)
        !publisher.verifyProtected('session', 'session-1', '')
        !publisher.verifyProtected('session', '', validMac)
        publisher.verifyProtected('session', 'session-1', validMac)
    }

    def "subjects without an issuer still produce a stable MAC"() {
        given:
        OidcAuditPublisher publisher = new OidcAuditPublisher(configuration(), resolver, CLOCK)

        expect:
        publisher.protectSubject(null, 'user-123') == publisher.protectSubject(null, 'user-123')
        publisher.protectSubject(null, 'user-123') != publisher.protectSubject(ISSUER, 'user-123')
    }

    def "events without correlation identifiers omit the field entirely"() {
        given:
        CapturingAuditPublisher publisher = new CapturingAuditPublisher(configuration(), resolver, CLOCK)

        when:
        publisher.sessionExpired('session-1')
        publisher.localLogout('admin')

        then:
        publisher.emitted.every { !it.containsKey('correlation') }
        publisher.emitted*.get('event') == [
                OidcAuditPublisher.EVENT_SESSION_EXPIRED,
                OidcAuditPublisher.EVENT_LOCAL_LOGOUT,
        ]
    }

    private static Path temporaryDirectory() {
        Files.createTempDirectory('oidc-audit-spec')
    }

    /**
     * Captures emitted field maps instead of logging, so event composition is directly
     * observable in tests.
     */
    private static class CapturingAuditPublisher extends OidcAuditPublisher {
        final List<Map<String, String>> emitted = []

        CapturingAuditPublisher(
                final OidcConfiguration configuration,
                final OidcClientSecretResolver resolver,
                final Clock clock
        ) {
            super(configuration, resolver, clock)
        }

        @Override
        protected void emit(final Map<String, String> fields) {
            emitted.add(new LinkedHashMap<>(fields))
        }
    }
}
