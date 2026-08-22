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

import grails.core.GrailsApplication
import grails.plugin.springsecurity.SecurityFilterPosition
import grails.plugin.springsecurity.SpringSecurityUtils
import grails.plugin.springsecurity.web.GrailsSecurityFilterChain
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.secrets.OidcClientSecretResolver
import org.rundeck.oidc.session.OidcAbsoluteSessionTimeoutFilter
import org.rundeck.oidc.session.OidcLogoutReplayCache
import org.rundeck.oidc.session.OidcSessionIndex
import org.springframework.context.support.GenericApplicationContext
import org.springframework.security.authentication.AuthenticationManager
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.authentication.ProviderManager
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.session.SessionRegistryImpl
import org.springframework.security.oauth2.client.oidc.authentication.OidcAuthorizationCodeAuthenticationProvider
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler
import org.springframework.security.web.session.ConcurrentSessionFilter
import spock.lang.Specification
import spock.lang.TempDir
import spock.lang.Subject

import jakarta.servlet.Filter
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import jakarta.servlet.http.HttpSession
import java.nio.file.Files
import java.nio.file.Path
import java.util.function.Function

@Subject(OidcSecurityConfigurer)
class OidcSecurityConfigurerSpec extends Specification {

    @TempDir
    Path temporaryDirectory

    private ProviderManager authenticationManager
    private SessionRegistryImpl sessionRegistry
    private GrailsSecurityFilterChain filterChain

    def setup() {
        sessionRegistry = new SessionRegistryImpl()
        filterChain = new GrailsSecurityFilterChain('/**', [Mock(Filter), Mock(Filter)])
        authenticationManager = new ProviderManager([Mock(AuthenticationProvider)])
    }

    def cleanup() {
        SpringSecurityUtils.configuredOrderedFilters.clear()
        SpringSecurityUtils.securityConfig = new ConfigObject()
    }

    def "registers the OIDC runtime with explicit orders when enabled"() {
        given:
        OidcConfiguration configuration = configuration([breakGlass: [enabled: false]])
        GenericApplicationContext context = oidcContext(configuration)

        when:
        GrailsApplication application = grailsApplication(context)
        OidcSecurityConfigurer.configure(application, authenticationManager)
        SortedMap<Integer, Filter> registeredFilters = SpringSecurityUtils.configuredOrderedFilters

        then:
        registeredFilters.keySet() as List == [
                SecurityFilterPosition.CONCURRENT_SESSION_FILTER.order,
                SecurityFilterPosition.CONCURRENT_SESSION_FILTER.order + 1,
                SecurityFilterPosition.LOGOUT_FILTER.order - 1,
                SecurityFilterPosition.OAUTH2_AUTHORIZATION_REQUEST_FILTER.order,
                SecurityFilterPosition.OAUTH2_LOGIN_FILTER.order,
        ]

        and: 'the merged chain respects the registered order'
        List<Filter> filters = filterChain.filters
        filters.indexOf(context.getBean('concurrentSessionFilter', Filter)) <
                filters.indexOf(context.getBean('oidcAbsoluteSessionTimeoutFilter', Filter))
        filters.indexOf(context.getBean('oidcAbsoluteSessionTimeoutFilter', Filter)) <
                filters.indexOf(context.getBean('oidcLocalAuthenticationBlockFilter', Filter))
        filters.indexOf(context.getBean('oidcLocalAuthenticationBlockFilter', Filter)) <
                filters.indexOf(context.getBean('oidcAuthorizationRequestRedirectFilter', Filter))
        filters.indexOf(context.getBean('oidcAuthorizationRequestRedirectFilter', Filter)) <
                filters.indexOf(context.getBean('oidcLoginAuthenticationFilter', Filter))

        and: 'the OIDC provider joins the shared authentication manager'
        authenticationManager.providers.any { it instanceof OidcAuthorizationCodeAuthenticationProvider }
    }

    def "registers the back-channel logout filter only when enabled"() {
        given:
        OidcConfiguration configuration = configuration([logout: [backChannelEnabled: enabled]])
        GenericApplicationContext context = oidcContext(configuration)

        when:
        OidcSecurityConfigurer.configure(grailsApplication(context), authenticationManager)

        then:
        SpringSecurityUtils.configuredOrderedFilters.containsKey(
                SecurityFilterPosition.LOGOUT_FILTER.order - 2) == enabled

        where:
        enabled << [true, false]
    }

    def "skips the local login block when break-glass is enabled"() {
        given:
        OidcConfiguration configuration = configuration([breakGlass: [enabled: true]])
        GenericApplicationContext context = oidcContext(configuration)

        when:
        OidcConfiguration result = OidcSecurityConfigurer.configure(grailsApplication(context), authenticationManager)

        then:
        result.breakGlassEnabled
        !SpringSecurityUtils.configuredOrderedFilters.containsKey(SecurityFilterPosition.LOGOUT_FILTER.order - 1)
        SpringSecurityUtils.configuredOrderedFilters.containsKey(
                SecurityFilterPosition.OAUTH2_LOGIN_FILTER.order)
    }

    def "does nothing when the module configuration bean is absent"() {
        given:
        GenericApplicationContext context = new GenericApplicationContext()
        context.refresh()

        when:
        OidcConfiguration result = OidcSecurityConfigurer.configure(grailsApplication(context), authenticationManager)

        then:
        result == null
        SpringSecurityUtils.configuredOrderedFilters.isEmpty()
    }

    def "does nothing when the registered configuration is disabled"() {
        given:
        OidcConfiguration disabled = OidcConfiguration.from([enabled: false], false, false, true)
        GenericApplicationContext context = new GenericApplicationContext()
        context.beanFactory.registerSingleton('rundeckOidcConfiguration', disabled)
        context.refresh()

        when:
        OidcConfiguration result = OidcSecurityConfigurer.configure(grailsApplication(context), authenticationManager)

        then:
        result == null
        SpringSecurityUtils.configuredOrderedFilters.isEmpty()
    }

    def "configuring twice fails fast and never duplicates the authentication provider"() {
        given:
        OidcConfiguration configuration = configuration([breakGlass: [enabled: false]])
        GenericApplicationContext context = oidcContext(configuration)
        GrailsApplication application = grailsApplication(context)

        when: 'the first composition succeeds'
        OidcSecurityConfigurer.configure(application, authenticationManager)

        then:
        authenticationManager.providers.count { it instanceof OidcAuthorizationCodeAuthenticationProvider } == 1

        when: 'a second composition is attempted against the same chain'
        OidcSecurityConfigurer.configure(application, authenticationManager)

        then: 'it fails fast at filter registration and the provider stays registered exactly once'
        thrown(AssertionError)
        authenticationManager.providers.count { it instanceof OidcAuthorizationCodeAuthenticationProvider } == 1
    }

    def "reuses the concurrent session filter already registered by enforceMaxSessions"() {
        given:
        OidcConfiguration configuration = configuration([:])
        GenericApplicationContext context = oidcContext(configuration)
        GrailsApplication application = grailsApplication(context)
        SpringSecurityUtils.clientRegisterFilter(
                'concurrentSessionFilter', SecurityFilterPosition.CONCURRENT_SESSION_FILTER.order)

        when:
        OidcSecurityConfigurer.configure(application, authenticationManager)

        then:
        noExceptionThrown()
        filterChain.filters.count { it.is(context.getBean('concurrentSessionFilter', Filter)) } == 1
        SpringSecurityUtils.configuredOrderedFilters.size() == 5
    }

    def "rejects an authentication manager that cannot host the OIDC provider"() {
        given:
        OidcConfiguration configuration = configuration([:])
        GenericApplicationContext context = oidcContext(configuration)

        when:
        OidcSecurityConfigurer.configure(grailsApplication(context), Mock(AuthenticationManager))

        then:
        thrown(IllegalStateException)
    }

    def "composes the ID token validator for a known registration only"() {
        given:
        OidcConfiguration configuration = configuration([:])

        expect:
        OidcSecurityConfigurer.buildIdTokenValidator(configuration, registration('keycloak')) != null

        when:
        OidcSecurityConfigurer.buildIdTokenValidator(configuration, registration('other'))

        then:
        thrown(IllegalStateException)
    }

    def "builds an ID token decoder for every enabled registration"() {
        given:
        OidcConfiguration configuration = configuration([:])

        expect:
        OidcSecurityConfigurer.buildIdTokenDecoderFactory(configuration).
                createDecoder(registration('keycloak')) != null
    }

    def "the session strategy bounds concurrent sessions and evicts the oldest session"() {
        given:
        OidcConfiguration configuration = configuration([session: [maximumSessions: 1]])
        def strategy = OidcSecurityConfigurer.buildSessionAuthenticationStrategy(configuration, sessionRegistry)
        def authentication = new UsernamePasswordAuthenticationToken('oidc:principal', 'credentials')

        when:
        strategy.onAuthentication(authentication, requestWithSession('session-1'), Mock(HttpServletResponse))
        strategy.onAuthentication(authentication, requestWithSession('session-2'), Mock(HttpServletResponse))

        then:
        sessionRegistry.getSessionInformation('session-1').expired
        !sessionRegistry.getSessionInformation('session-2').expired
    }

    def "the callback matcher accepts only exact enabled registration paths"() {
        given:
        OidcConfiguration configuration = twoProviderConfiguration()

        expect:
        def matcher = OidcSecurityConfigurer.buildCallbackRequestMatcher(configuration)
        matcher.matches(requestWithPath('/login/oauth2/code/keycloak'))
        matcher.matches(requestWithPath('/login/oauth2/code/second-idp'))
        !matcher.matches(requestWithPath('/login/oauth2/code/unknown'))
        !matcher.matches(requestWithPath('/login/oauth2/code/keycloak/extra'))
    }

    private GrailsApplication grailsApplication(final GenericApplicationContext context) {
        GrailsApplication application = Stub(GrailsApplication) {
            getMainContext() >> context
        }
        SpringSecurityUtils.setApplication(application)
        SpringSecurityUtils.securityConfig = chainMapConfig()
        application
    }

    private static ConfigObject chainMapConfig() {
        ConfigObject config = new ConfigObject()
        config.filterChain.chainMap = [[pattern: '/**', filters: 'JOINED_FILTERS,-csrf']]
        config
    }

    private GenericApplicationContext oidcContext(final OidcConfiguration configuration) {
        InMemoryClientRegistrationRepository registrationRepository = registrationRepository(configuration)
        AuthenticationProvider authenticationProvider = new OidcAuthenticationProviderFactoryBean(
                configuration: configuration,
                oidcUserService: new RundeckOidcUserService(configuration)).object
        OAuth2AuthorizationRequestRedirectFilter redirectFilter = new OAuth2AuthorizationRequestRedirectFilter(
                new RundeckOidcAuthorizationRequestResolver(registrationRepository, configuration))
        OAuth2LoginAuthenticationFilter loginFilter = new OidcLoginAuthenticationFilterFactoryBean(
                configuration: configuration,
                clientRegistrationRepository: registrationRepository,
                authorizedClientRepository: new DiscardingOAuth2AuthorizedClientRepository(),
                authorizationRequestRepository: new BoundedOidcAuthorizationRequestRepository(configuration),
                authenticationManager: authenticationManager,
                sessionRegistry: sessionRegistry,
                authenticationSuccessHandler: new SavedRequestAwareAuthenticationSuccessHandler(),
                authenticationFailureHandler: new SimpleUrlAuthenticationFailureHandler('/oidc/error')).object
        OidcSessionIndex sessionIndex = new OidcSessionIndex()
        OidcAbsoluteSessionTimeoutFilter absoluteTimeoutFilter =
                new OidcAbsoluteSessionTimeoutFilter(configuration, sessionIndex)
        OidcBackChannelLogoutFilter backChannelLogoutFilter = new OidcBackChannelLogoutFilter(
                configuration,
                registrationRepository,
                sessionIndex,
                new OidcLogoutReplayCache(configuration),
                sessionRegistry)

        GenericApplicationContext context = new GenericApplicationContext()
        context.beanFactory.registerSingleton('rundeckOidcConfiguration', configuration)
        context.beanFactory.registerSingleton('oidcAuthenticationProvider', authenticationProvider)
        context.beanFactory.registerSingleton('concurrentSessionFilter', new ConcurrentSessionFilter(sessionRegistry))
        context.beanFactory.registerSingleton('oidcAbsoluteSessionTimeoutFilter', absoluteTimeoutFilter)
        context.beanFactory.registerSingleton('oidcBackChannelLogoutFilter', backChannelLogoutFilter)
        context.beanFactory.registerSingleton('oidcLocalAuthenticationBlockFilter', new OidcLocalAuthenticationBlockFilter())
        context.beanFactory.registerSingleton('oidcAuthorizationRequestRedirectFilter', redirectFilter)
        context.beanFactory.registerSingleton('oidcLoginAuthenticationFilter', loginFilter)
        context.beanFactory.registerSingleton('securityFilterChains', [filterChain])
        context.refresh()
        context
    }

    private OidcConfiguration configuration(final Map<String, Object> overrides) {
        Path secretFile = temporaryDirectory.resolve('client-secret')
        Files.writeString(secretFile, 'test-secret\n')
        Map<String, Object> values = [
                enabled: true,
                primaryAuthenticationMode: 'native_oidc',
                canonicalBaseUrl: 'https://ops.snpsgroup.com',
                allowedRoles: ['rundeck-operator'],
                network: [allowedProviderHosts: ['auth.snpsgroup.com']],
                providers: [
                        keycloak: [
                                displayName: 'Keycloak',
                                issuerUri: 'https://auth.snpsgroup.com/realms/platform',
                                clientId: 'rundeck-ops',
                                clientSecretFile: secretFile.toString(),
                                scopes: ['openid', 'profile'],
                                roleMappings: ['/rundeck/operators': 'rundeck-operator'],
                        ]
                ],
        ]
        values.putAll(overrides)
        OidcConfiguration.from(values, false, false, true)
    }

    private OidcConfiguration twoProviderConfiguration() {
        Path secretFile = temporaryDirectory.resolve('client-secret')
        Files.writeString(secretFile, 'test-secret\n')
        OidcConfiguration.from([
                enabled: true,
                primaryAuthenticationMode: 'native_oidc',
                canonicalBaseUrl: 'https://ops.snpsgroup.com',
                allowedRoles: ['rundeck-operator'],
                network: [allowedProviderHosts: ['auth.snpsgroup.com']],
                providers: [
                        keycloak: keycloakProvider(secretFile),
                        'second-idp': [
                                displayName: 'Second',
                                issuerUri: 'https://auth.snpsgroup.com/realms/second',
                                clientId: 'rundeck-ops-2',
                                clientSecretFile: secretFile.toString(),
                                scopes: ['openid'],
                                roleMappings: ['/rundeck/admins': 'rundeck-operator'],
                        ]
                ],
        ], false, false, true)
    }

    private static Map<String, Object> keycloakProvider(final Path secretFile) {
        [
                displayName: 'Keycloak',
                issuerUri: 'https://auth.snpsgroup.com/realms/platform',
                clientId: 'rundeck-ops',
                clientSecretFile: secretFile.toString(),
                scopes: ['openid', 'profile'],
                roleMappings: ['/rundeck/operators': 'rundeck-operator'],
        ]
    }

    private InMemoryClientRegistrationRepository registrationRepository(final OidcConfiguration configuration) {
        Map<String, ClientRegistration.Builder> discovered = [
                'https://auth.snpsgroup.com/realms/platform': discoveredRegistration('keycloak'),
                'https://auth.snpsgroup.com/realms/second': discoveredRegistration('second-idp'),
        ]
        Function<String, ClientRegistration.Builder> discovery = { String issuer ->
            discovered.get(issuer)
        } as Function<String, ClientRegistration.Builder>
        new OidcClientRegistrationRepositoryFactoryBean(
                configuration: configuration,
                clientSecretResolver: new OidcClientSecretResolver(),
                discovery: discovery).object
    }

    private static ClientRegistration.Builder discoveredRegistration(final String registrationId) {
        ClientRegistration.withRegistrationId(registrationId)
                .clientId('discovered-client')
                .clientSecret('discovered-secret')
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri('{baseUrl}/login/oauth2/code/{registrationId}')
                .scope('openid')
                .authorizationUri('https://auth.snpsgroup.com/authorize')
                .tokenUri('https://auth.snpsgroup.com/token')
                .jwkSetUri('https://auth.snpsgroup.com/jwks')
                .userInfoUri('https://auth.snpsgroup.com/userinfo')
                .userNameAttributeName('sub')
    }

    private static ClientRegistration registration(final String registrationId) {
        discoveredRegistration(registrationId).build()
    }

    private HttpServletRequest requestWithPath(final String servletPath) {
        HttpServletRequest request = Mock(HttpServletRequest)
        request.getServletPath() >> servletPath
        request.getPathInfo() >> null
        request.getMethod() >> 'GET'
        request
    }

    private HttpServletRequest requestWithSession(final String sessionId) {
        HttpSession session = Mock(HttpSession)
        session.getId() >> sessionId
        HttpServletRequest request = Mock(HttpServletRequest)
        request.getSession() >> session
        request.getSession(false) >> session
        request
    }
}
