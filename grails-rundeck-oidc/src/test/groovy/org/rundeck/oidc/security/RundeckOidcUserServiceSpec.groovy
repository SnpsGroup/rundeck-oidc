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
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.core.oidc.OidcUserInfo
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import spock.lang.Specification

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import java.util.function.Function

class RundeckOidcUserServiceSpec extends Specification {
    private static final String DEFAULT_ISSUER = 'https://auth.snpsgroup.com/realms/platform'

    def "principal carries only mapped authorities and the canonical name"() {
        given:
        RundeckOidcUserService userService = service(true, rawUser(['/rundeck/operators']))

        when:
        OidcUser principal = userService.loadUser(userRequest())

        then:
        principal.authorities.collect { GrantedAuthority authority -> authority.authority } == ['rundeck-operator']
        principal.name == canonicalName(DEFAULT_ISSUER, 'user-123')
        principal.getClaimAsString('preferred_username') == 'alice'
    }

    def "default authorities never reach the principal"() {
        given:
        RundeckOidcUserService userService = service(true, rawUser(['/rundeck/operators']))

        when:
        OidcUser principal = userService.loadUser(userRequest())

        then:
        !principal.authorities.any { GrantedAuthority authority ->
            authority.authority.startsWith('SCOPE_') || authority.authority == 'OIDC_USER' || authority.authority == 'OAUTH2_USER'
        }
    }

    def "denies login when no role is mapped and requireMappedRole is enabled"() {
        given:
        RundeckOidcUserService userService = service(true, rawUser(['/nope/team']))

        when:
        userService.loadUser(userRequest())

        then:
        def exception = thrown(org.springframework.security.oauth2.core.OAuth2AuthenticationException)
        exception.error.description.contains('no_mapped_role')
    }

    def "allows a role-less principal when requireMappedRole is disabled"() {
        given:
        RundeckOidcUserService userService = service(false, rawUser(['/nope/team']))

        when:
        OidcUser principal = userService.loadUser(userRequest())

        then:
        principal.authorities.isEmpty()
        principal.name == canonicalName(DEFAULT_ISSUER, 'user-123')
    }

    def "denies hostile groups claims before creating a session"() {
        given:
        RundeckOidcUserService userService = service(true, rawUser('scalar-groups'))

        when:
        userService.loadUser(userRequest())

        then:
        def exception = thrown(org.springframework.security.oauth2.core.OAuth2AuthenticationException)
        exception.error.description.contains('invalid_groups')
    }

    def "denies a missing subject or issuer"() {
        given:
        RundeckOidcUserService subjectless = service(true, rawUser(['/rundeck/operators'], ''))
        RundeckOidcUserService issuerless = service(true, rawUser(['/rundeck/operators'], 'user-123', null))

        when:
        subjectless.loadUser(userRequest())

        then:
        thrown(org.springframework.security.oauth2.core.OAuth2AuthenticationException)

        when:
        issuerless.loadUser(userRequest())

        then:
        thrown(org.springframework.security.oauth2.core.OAuth2AuthenticationException)
    }

    def "canonical name is stable across display-name changes and distinct across subjects"() {
        given:
        RundeckOidcUserService userService = service(true, rawUser(['/rundeck/operators']))
        RundeckOidcUserService renamed = service(true, rawUser(['/rundeck/operators'], 'user-123', DEFAULT_ISSUER, 'bob'))
        RundeckOidcUserService otherSubject = service(true, rawUser(['/rundeck/operators'], 'user-999', DEFAULT_ISSUER, 'alice'))

        when:
        String first = userService.loadUser(userRequest()).name
        String second = renamed.loadUser(userRequest()).name
        String third = otherSubject.loadUser(userRequest()).name

        then:
        first == second
        first != third
        first.startsWith('oidc:')
        first.length() <= 48
    }

    def "denies an unknown registration id"() {
        given:
        OidcConfiguration configuration = configuration(true)
        OidcUserRequest request = userRequest('evil')
        RundeckOidcUserService service = new RundeckOidcUserService(
                configuration, { OidcUserRequest r -> rawUser(['/rundeck/operators']) } as Function<OidcUserRequest, OidcUser>)

        when:
        service.loadUser(request)

        then:
        def exception = thrown(org.springframework.security.oauth2.core.OAuth2AuthenticationException)
        exception.error.description.contains('unknown_registration')
    }

    private RundeckOidcUserService service(final boolean requireMappedRole, final OidcUser rawUser) {
        return new RundeckOidcUserService(
                configuration(requireMappedRole),
                { OidcUserRequest ignored -> rawUser } as Function<OidcUserRequest, OidcUser>)
    }

    private static OidcConfiguration configuration(final boolean requireMappedRole) {
        OidcConfiguration.from([
                enabled                 : true,
                primaryAuthenticationMode: 'native_oidc',
                canonicalBaseUrl        : 'https://ops.snpsgroup.com',
                requireMappedRole       : requireMappedRole,
                maxGroups               : 8,
                maxGroupLength          : 64,
                allowedRoles            : ['rundeck-operator'],
                providers               : [keycloak: [
                        issuerUri  : DEFAULT_ISSUER,
                        clientId   : 'rundeck-ops',
                        roleMappings: ['/rundeck/operators': 'rundeck-operator']
                ]]
        ], false, false, true)
    }

    private static OidcUserRequest userRequest(final String registrationId = 'keycloak') {
        OidcIdToken idToken = new OidcIdToken(
                'id-token-value',
                Instant.now().minusSeconds(60),
                Instant.now().plusSeconds(300),
                [iss: DEFAULT_ISSUER, sub: 'user-123'])
        return new OidcUserRequest(
                registrationFor(registrationId),
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, 'token-value', Instant.now().minusSeconds(60), Instant.now().plusSeconds(300)),
                idToken)
    }

    private static ClientRegistration registrationFor(final String registrationId) {
        return ClientRegistration.withRegistrationId(registrationId)
                .clientId('rundeck-ops')
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri('{baseUrl}/login/oauth2/code/{registrationId}')
                .authorizationUri('https://auth.snpsgroup.com/authorize')
                .tokenUri('https://auth.snpsgroup.com/token')
                .build()
    }

    private static OidcUser rawUser(
            final Object groups,
            final String sub = 'user-123',
            final String issuer = DEFAULT_ISSUER,
            final String preferredUsername = 'alice'
    ) {
        Map<String, Object> claims = new LinkedHashMap<>()
        if (issuer != null) {
            claims.put('iss', issuer)
        }
        claims.put('sub', sub)
        claims.put('preferred_username', preferredUsername)
        claims.put('groups', groups)
        OidcIdToken idToken = new OidcIdToken('id-token-value', Instant.now().minusSeconds(60), Instant.now().plusSeconds(300), claims)
        List<GrantedAuthority> defaults = [new SimpleGrantedAuthority('OIDC_USER'), new SimpleGrantedAuthority('SCOPE_openid')]
        return new DefaultOidcUser(defaults, idToken, new OidcUserInfo([email: 'alice@snpsgroup.com']), 'preferred_username')
    }

    private static String canonicalName(final String issuer, final String sub) {
        MessageDigest digest = MessageDigest.getInstance('SHA-256')
        digest.update(issuer.getBytes(StandardCharsets.UTF_8))
        digest.update((byte) 0)
        digest.update(sub.getBytes(StandardCharsets.UTF_8))
        return 'oidc:' + Base64.getUrlEncoder().withoutPadding().encodeToString(digest.digest())
    }
}
