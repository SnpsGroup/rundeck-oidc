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

import spock.lang.Specification
import spock.lang.Subject
import spock.lang.Unroll

@Subject(OidcCanonicalPrincipalNames)
class OidcCanonicalPrincipalNamesSpec extends Specification {

    def "derives a stable prefixed name for the same identity"() {
        expect:
        OidcCanonicalPrincipalNames.of('https://auth.example/realms/a', 'user-1') ==
                OidcCanonicalPrincipalNames.of('https://auth.example/realms/a', 'user-1')
        OidcCanonicalPrincipalNames.of('https://auth.example/realms/a', 'user-1')
                .startsWith(OidcCanonicalPrincipalNames.CANONICAL_NAME_PREFIX)
    }

    def "distinct identities never collide"() {
        expect: 'swapping issuer and subject cannot produce the same name'
        OidcCanonicalPrincipalNames.of('issuer-a', 'subject-b') !=
                OidcCanonicalPrincipalNames.of('subject-b', 'issuer-a')
        OidcCanonicalPrincipalNames.of('https://auth.example/realms/a', 'user-1') !=
                OidcCanonicalPrincipalNames.of('https://auth.example/realms/b', 'user-1')
        OidcCanonicalPrincipalNames.of('https://auth.example/realms/a', 'user-1') !=
                OidcCanonicalPrincipalNames.of('https://auth.example/realms/a', 'user-2')
    }

    def "concatenated issuer/subject pairs cannot forge a different identity"() {
        expect: 'the 0x00 separator prevents issuer||sub boundary shifting'
        OidcCanonicalPrincipalNames.of('https://a.example/x', 'y') !=
                OidcCanonicalPrincipalNames.of('https://a.example/x\u0001', 'y')
    }

    @Unroll
    def "rejects absent issuer (#issuer) or subject (#subject)"() {
        when:
        OidcCanonicalPrincipalNames.of(issuer, subject)

        then:
        thrown(IllegalArgumentException)

        where:
        issuer   | subject
        null     | 'user-1'
        ''       | 'user-1'
        'iss'    | null
        'iss'    | ''
    }
}
