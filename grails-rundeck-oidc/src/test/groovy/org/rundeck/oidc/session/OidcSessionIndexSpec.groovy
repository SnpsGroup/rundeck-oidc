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

package org.rundeck.oidc.session

import org.springframework.mock.web.MockHttpSession
import org.springframework.security.web.session.HttpSessionDestroyedEvent
import spock.lang.Specification
import spock.lang.Subject

import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

@Subject(OidcSessionIndex)
class OidcSessionIndexSpec extends Specification {

    private Clock clock = Clock.fixed(Instant.ofEpochMilli(1000L), ZoneOffset.UTC)
    private OidcSessionIndex index = new OidcSessionIndex(clock, 3)

    def "registers and finds sessions by canonical principal"() {
        when:
        index.register('session-1', 'oidc:alice', 'op-session-a', 'keycloak')
        index.register('session-2', 'oidc:alice', null, 'keycloak')
        index.register('session-3', 'oidc:bob', 'op-session-b', 'keycloak')

        then:
        index.sessionIdsForPrincipal('oidc:alice') == ['session-1', 'session-2'] as Set
        index.sessionIdsForPrincipal('oidc:bob') == ['session-3'] as Set
        index.sessionIdsForPrincipal('oidc:nobody').isEmpty()
        index.sessionIdsForPrincipal(null).isEmpty()
        index.sessionIdsForPrincipal('').isEmpty()
    }

    def "registers and finds sessions by OpenID Provider session id"() {
        given:
        index.register('session-1', 'oidc:alice', 'op-session-a', 'keycloak')

        expect:
        index.sessionIdsForOpSession('op-session-a') == ['session-1'] as Set
        index.sessionIdsForOpSession('unknown').isEmpty()
        index.sessionIdsForOpSession(null).isEmpty()
        index.sessionIdsForOpSession('').isEmpty()
    }

    def "returns immutable snapshots that do not track later mutations"() {
        given:
        index.register('session-1', 'oidc:alice', 'op-session-a', 'keycloak')

        when:
        Set<String> snapshot = index.sessionIdsForPrincipal('oidc:alice')
        index.register('session-2', 'oidc:alice', null, 'keycloak')

        then: 'the snapshot is unaffected by later registrations'
        snapshot == ['session-1'] as Set

        when:
        snapshot.add('forged')

        then:
        thrown(UnsupportedOperationException)
    }

    def "removes a session from every dimension"() {
        given:
        index.register('session-1', 'oidc:alice', 'op-session-a', 'keycloak')

        when:
        index.remove('session-1')

        then:
        index.sessionIdsForPrincipal('oidc:alice').isEmpty()
        index.sessionIdsForOpSession('op-session-a').isEmpty()
        index.size() == 0

        and: 'removing unknown or null identifiers is safe'
        index.remove('unknown')
        index.remove(null)
        index.size() == 0
    }

    def "re-registering a session id replaces the previous entry"() {
        given:
        index.register('session-1', 'oidc:alice', 'op-session-a', 'keycloak')

        when:
        index.register('session-1', 'oidc:bob', 'op-session-b', 'keycloak')

        then:
        index.sessionIdsForPrincipal('oidc:alice').isEmpty()
        index.sessionIdsForOpSession('op-session-a').isEmpty()
        index.sessionIdsForPrincipal('oidc:bob') == ['session-1'] as Set
        index.sessionIdsForOpSession('op-session-b') == ['session-1'] as Set
        index.size() == 1
    }

    def "evicts the oldest entry deterministically when the cap is reached"() {
        given: 'a full index (cap 3)'
        index.register('session-1', 'oidc:one', null, 'keycloak')
        index.register('session-2', 'oidc:two', null, 'keycloak')
        index.register('session-3', 'oidc:three', null, 'keycloak')

        when:
        index.register('session-4', 'oidc:four', null, 'keycloak')

        then: 'the oldest registration is evicted'
        index.size() == 3
        index.sessionIdsForPrincipal('oidc:one').isEmpty()
        index.sessionIdsForPrincipal('oidc:four') == ['session-4'] as Set
    }

    def "drops entries when the container destroys the session"() {
        given:
        index.register('session-1', 'oidc:alice', 'op-session-a', 'keycloak')
        MockHttpSession destroyedSession = new MockHttpSession()
        destroyedSession.id = 'session-1'

        when:
        index.onApplicationEvent(new HttpSessionDestroyedEvent(destroyedSession))

        then:
        index.sessionIdsForPrincipal('oidc:alice').isEmpty()
        index.sessionIdsForOpSession('op-session-a').isEmpty()
        index.size() == 0

        and: 'null events are tolerated'
        index.onApplicationEvent(null)
        noExceptionThrown()
    }

    def "rejects invalid constructor arguments"() {
        when:
        new OidcSessionIndex(clock, maximum)

        then:
        thrown(IllegalArgumentException)

        where:
        maximum << [0, -1]
    }

    def "requires session id and principal on registration"() {
        when:
        index.register(sessionId, principal, null, 'keycloak')

        then:
        thrown(NullPointerException)

        where:
        sessionId   | principal
        null        | 'oidc:alice'
        'session-1' | null
    }

    def "empty OpenID Provider session ids are never indexed"() {
        when:
        index.register('session-1', 'oidc:alice', '', 'keycloak')

        then: 'the principal dimension is indexed, the empty op-session stays out'
        index.sessionIdsForPrincipal('oidc:alice') == ['session-1'] as Set
        index.sessionIdsForOpSession('').isEmpty()

        when: 'the entry carrying the empty op-session is removed'
        index.remove('session-1')

        then: 'the removal tolerates the missing op-session dimension'
        index.sessionIdsForPrincipal('oidc:alice').isEmpty()
        index.size() == 0

        when: 'a non-empty op session id is registered and later removed'
        index.register('session-2', 'oidc:bob', 'op-session-b', 'keycloak')
        index.remove('session-2')

        then: 'no stale op-session references survive'
        index.sessionIdsForOpSession('op-session-b').isEmpty()
        index.sessionIdsForPrincipal('oidc:bob').isEmpty()
    }

    def "removing an unknown session is a no-op"() {
        when:
        index.remove('never-registered')
        index.remove(null)

        then:
        noExceptionThrown()
        index.size() == 0
    }

    def "eviction of entries without an op session id keeps the op-session index intact"() {
        when: 'the cap is reached with op-session-less entries first'
        index.register('session-1', 'oidc:one', null, 'keycloak')
        index.register('session-2', 'oidc:two', 'op-session-two', 'keycloak')
        index.register('session-3', 'oidc:three', null, 'keycloak')
        index.register('session-4', 'oidc:four', 'op-session-four', 'keycloak')

        then: 'the oldest entry is evicted and remaining op sessions resolve'
        index.sessionIdsForPrincipal('oidc:one').isEmpty()
        index.sessionIdsForOpSession('op-session-two') == ['session-2'] as Set
        index.sessionIdsForOpSession('op-session-four') == ['session-4'] as Set
    }
}
