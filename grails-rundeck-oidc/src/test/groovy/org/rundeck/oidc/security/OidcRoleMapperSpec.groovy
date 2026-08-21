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
import spock.lang.Specification

class OidcRoleMapperSpec extends Specification {
    def "maps an absent claim to no roles without denial"() {
        expect:
        with(mapper().map(null)) {
            !denied
            roles.isEmpty()
        }
    }

    def "maps only exact configured groups"() {
        expect:
        mapper().map(['/rundeck/operators', '/other/team']).roles == ['rundeck-operator'] as Set
    }

    def "case variants never match"() {
        expect:
        mapper().map(['/Rundeck/Operators']).roles.isEmpty()
    }

    def "prefix and suffix variants never match"() {
        expect:
        mapper().map(['/rundeck/operators-extra', 'x/rundeck/operators', 'rundeck/operators']).roles.isEmpty()
    }

    def "duplicates collapse into a single authority"() {
        expect:
        mapper().map(['/rundeck/operators', '/rundeck/operators']).roles == ['rundeck-operator'] as Set
    }

    def "multiple groups mapping to the same role collapse"() {
        given:
        OidcRoleMapper roleMapper = mapper([
                roleMappings: [
                        '/rundeck/operators'  : 'rundeck-operator',
                        '/rundeck/superscalars': 'rundeck-operator'
                ]
        ])

        expect:
        roleMapper.map(['/rundeck/operators', '/rundeck/superscalars']).roles == ['rundeck-operator'] as Set
    }

    def "structurally hostile claims are denied"() {
        expect:
        mapper().map(claim).denied
        mapper().map(claim).denialReason == 'invalid_groups'

        where:
        claim << ['scalar', [name: 'object'], 42, [['nested']]]
    }

    def "non-string elements deny the whole claim"() {
        expect:
        mapper().map(['/rundeck/operators', 42]).denied
        mapper().map([[name: 'x']]).denied
    }

    def "exceeding the group budget denies"() {
        expect:
        mapper([:], [maxGroups: 2]).map(['/a', '/b', '/c']).denied
        mapper([:], [maxGroups: 2]).map(['/a', '/b']).denialReason == null
    }

    def "oversized group names deny"() {
        given:
        String oversized = '/' + 'x' * 64

        expect:
        mapper([:], [maxGroupLength: 64]).map([oversized]).denied
    }

    def "control characters deny"() {
        expect:
        mapper().map(["/rundeck/operator\u0000s"]).denied
        mapper().map(["/rundeck/operator\u007fs"]).denied
        mapper().map(["/rundeck/operators\n"]).denied
    }

    def "role delimiters deny"() {
        expect:
        mapper().map(["/rundeck,operators"]).denied
        mapper().map(["/rundeck;operators"]).denied
        mapper().map(["/rundeck=operators"]).denied
    }

    def "empty group names deny"() {
        expect:
        mapper().map(['']).denied
    }

    def "mapped roles outside the allowlist are skipped"() {
        given:
        OidcRoleMapper roleMapper = mapper([roleMappings: ['/guests': 'rundeck-guest']])

        expect:
        with(roleMapper.map(['/guests'])) {
            !denied
            roles.isEmpty()
        }
    }

    def "unmapped well-formed groups simply produce no authority"() {
        expect:
        with(mapper().map(['/nope/team'])) {
            !denied
            roles.isEmpty()
        }
    }

    def "reads the groups claim from the configured claim name"() {
        given:
        OidcRoleMapper roleMapper = mapper([groupsClaim: 'realm_access'])

        expect:
        roleMapper.map(['/rundeck/operators']).roles == ['rundeck-operator'] as Set
    }

    private OidcRoleMapper mapper(final Map<String, Object> providerOverrides = [:], final Map<String, Object> configurationOverrides = [:]) {
        Map<String, Object> values = [
                enabled                 : true,
                primaryAuthenticationMode: 'native_oidc',
                canonicalBaseUrl        : 'https://ops.snpsgroup.com',
                maxGroups               : 8,
                maxGroupLength          : 64,
                allowedRoles            : ['rundeck-operator', 'rundeck-admin'],
                providers               : [keycloak: ([
                        issuerUri  : 'https://auth.snpsgroup.com/realms/platform',
                        clientId   : 'rundeck-ops',
                        roleMappings: ['/rundeck/operators': 'rundeck-operator']
                ] + providerOverrides)]
        ] + configurationOverrides
        OidcConfiguration configuration = OidcConfiguration.from(values, false, false, true)
        return new OidcRoleMapper(configuration, configuration.providers.get('keycloak'))
    }
}
