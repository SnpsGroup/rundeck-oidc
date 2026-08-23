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

package org.rundeck.oidc.protocol

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpHandler
import com.sun.net.httpserver.HttpServer
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcConfigurationException
import org.rundeck.oidc.security.BoundedOidcAuthorizationRequestRepository
import org.rundeck.oidc.security.DiscardingOAuth2AuthorizedClientRepository
import org.rundeck.oidc.security.OidcAuthenticationProviderFactoryBean
import org.rundeck.oidc.security.OidcClientRegistrationFactory
import org.rundeck.oidc.security.OidcLoginAuthenticationFilterFactoryBean
import org.rundeck.oidc.security.RundeckOidcUserService
import org.rundeck.oidc.secrets.OidcClientSecretResolver
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.mock.web.MockHttpSession
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.authentication.ProviderManager
import org.springframework.security.core.Authentication
import org.springframework.security.core.AuthenticationException
import org.springframework.security.core.session.SessionRegistryImpl
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken
import org.springframework.security.oauth2.client.authentication.OAuth2LoginAuthenticationToken
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.ClientRegistrations
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationExchange
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationResponse
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler
import spock.lang.Shared
import spock.lang.Specification
import spock.lang.Timeout

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.time.Instant
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.function.Function

/**
 * Hostile-protocol suite for the native OIDC module, exercised against a programmable OpenID
 * Provider (JDK HTTP server) and ephemeral RSA keys generated in the test.
 *
 * <p>Every assertion runs through the module's real components: the authorization-code
 * authentication provider, the strict ID token decoder factory, the Rundeck user service with
 * its role mapping policy, the bounded authorization-request repository and the callback login
 * filter. Keycloak is intentionally not used here; a real IdP cannot be driven into emitting
 * deliberately invalid tokens. The programmable IdP is the JDK's built-in HTTP server because
 * third-party mock servers left accepted connections undispatched on some platforms.</p>
 */
@Timeout(value = 5, unit = TimeUnit.MINUTES)
class OidcProtocolIntegrationSpec extends Specification {

    private static final String CLIENT_ID = 'rundeck-protocol-test'
    private static final String SECOND_CLIENT_ID = 'rundeck-protocol-test-b'
    private static final String REGISTRATION_ID = 'keycloak'
    private static final String SECOND_REGISTRATION_ID = 'keycloak-b'
    private static final String EXPECTED_NONCE = 'expected-protocol-nonce'
    private static final String EXPECTED_STATE = 'expected-protocol-state'
    private static final String SUBJECT = 'operator-subject-1'

    @Shared
    final RSAKey idpKey = generateRsaKey('ephemeral-key-1')
    @Shared
    final RSAKey rotatedIdpKey = generateRsaKey('ephemeral-key-2')
    @Shared
    final RSAKey foreignKey = generateRsaKey('foreign-key-1')

    /** Programmable OpenID Provider bound to the loopback address for the whole suite. */
    @Shared
    HttpServer idp
    @Shared
    String issuer

    OidcConfiguration configuration
    ClientRegistration registration
    AuthenticationProvider provider

    /** Keys currently published on the mock JWKS endpoint. */
    @Shared
    volatile List<RSAKey> publishedKeys = []
    /** Token endpoint behaviour; tests replace it to inject hostile responses. */
    @Shared
    volatile Closure<Map<String, Object>> tokenScenario
    /** Optional mutation applied to the discovery document before serving it. */
    @Shared
    volatile Closure discoveryOverride = null
    /** Captured form of the most recent token request. */
    @Shared
    volatile Map<String, String> lastTokenForm
    /** Raw Authorization header of the most recent token request. */
    @Shared
    volatile String lastTokenAuthorizationHeader

    def setupSpec() {
        idp = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
        issuer = "http://localhost:${idp.address.port}/realms/test"
        idp.createContext('/', new HttpHandler() {
            @Override
            void handle(final HttpExchange exchange) throws IOException {
                routeRequest(exchange)
            }
        })
        idp.executor = Executors.newCachedThreadPool()
        idp.start()
    }

    def cleanupSpec() {
        idp?.stop(0)
    }

    def setup() {
        publishedKeys = [idpKey]
        lastTokenForm = null
        lastTokenAuthorizationHeader = null
        discoveryOverride = null
        tokenScenario = { Map<String, String> form ->
            [status: 200, body: tokenResponseWith(idToken([:]))]
        }
        configuration = buildConfiguration(issuer)
        registration = buildRegistration(issuer, REGISTRATION_ID, CLIENT_ID)
        provider = buildProvider(configuration)
    }

    // ---------------------------------------------------------------- journeys

    def "happy path authorization code exchange produces the mapped Rundeck principal"() {
        when: 'a valid authorization-code exchange completes'
        final OAuth2AuthorizationRequest authorizationRequest = authorizationRequest(registration)
        final Authentication authentication = provider.authenticate(loginToken(authorizationRequest, registration))

        then: 'the authentication carries only the mapped Rundeck role'
        authentication instanceof OAuth2LoginAuthenticationToken
        authentication.authorities*.authority == ['rundeck-operator']
        authentication.name == canonicalPrincipalName(issuer, SUBJECT)

        and: 'the token request used the authorization code, PKCE and client-secret basic auth'
        lastTokenForm['grant_type'] == 'authorization_code'
        lastTokenForm['code'] == 'valid-code'
        lastTokenForm['redirect_uri'] == registration.redirectUri
        pkceVerifierMatchesChallenge(lastTokenForm['code_verifier'], authorizationRequest)
        lastTokenAuthorizationHeader?.startsWith('Basic ')
    }

    def "ID token signed with a key absent from the JWKS is rejected"() {
        given:
        tokenScenario = { Map<String, String> form ->
            [status: 200, body: tokenResponseWith(idToken([:], foreignKey))]
        }

        when:
        provider.authenticate(loginToken(authorizationRequest(registration), registration))

        then:
        thrown(AuthenticationException)
    }

    def "expired ID token is rejected"() {
        given:
        tokenScenario = { Map<String, String> form ->
            [status: 200, body: tokenResponseWith(idToken([exp: Instant.now().epochSecond - 3600]))]
        }

        when:
        provider.authenticate(loginToken(authorizationRequest(registration), registration))

        then:
        thrown(AuthenticationException)
    }

    def "not-yet-valid ID token is rejected"() {
        given:
        tokenScenario = { Map<String, String> form ->
            [status: 200, body: tokenResponseWith(idToken([nbf: Instant.now().epochSecond + 3600]))]
        }

        when:
        provider.authenticate(loginToken(authorizationRequest(registration), registration))

        then:
        thrown(AuthenticationException)
    }

    def "ID token issued excessively in the future is rejected"() {
        given:
        tokenScenario = { Map<String, String> form ->
            [status: 200, body: tokenResponseWith(idToken([iat: Instant.now().epochSecond + 3600]))]
        }

        when:
        provider.authenticate(loginToken(authorizationRequest(registration), registration))

        then:
        thrown(AuthenticationException)
    }

    def "ID token with a wrong issuer is rejected"() {
        given:
        tokenScenario = { Map<String, String> form ->
            [status: 200, body: tokenResponseWith(idToken([iss: "http://localhost:${idp.address.port}/realms/other"]))]
        }

        when:
        provider.authenticate(loginToken(authorizationRequest(registration), registration))

        then:
        thrown(AuthenticationException)
    }

    def "ID token without the client id in the audience is rejected"() {
        given:
        tokenScenario = { Map<String, String> form ->
            [status: 200, body: tokenResponseWith(idToken([aud: ['other-client']]))]
        }

        when:
        provider.authenticate(loginToken(authorizationRequest(registration), registration))

        then:
        thrown(AuthenticationException)
    }

    def "ID token with a wrong authorized party is rejected"() {
        given:
        tokenScenario = { Map<String, String> form ->
            [status: 200, body: tokenResponseWith(idToken([azp: 'other-client']))]
        }

        when:
        provider.authenticate(loginToken(authorizationRequest(registration), registration))

        then:
        thrown(AuthenticationException)
    }

    def "ID token with a mismatched nonce is rejected"() {
        given:
        tokenScenario = { Map<String, String> form ->
            [status: 200, body: tokenResponseWith(idToken([nonce: 'attacker-nonce']))]
        }

        when:
        provider.authenticate(loginToken(authorizationRequest(registration), registration))

        then:
        thrown(AuthenticationException)
    }

    def "symmetrically signed ID token is rejected"() {
        given: 'an HS256 token whose secret never left the test'
        final byte[] macSecret = new byte[64]
        new Random(42).nextBytes(macSecret)
        final SignedJWT symmetricJwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(),
                claimsBuilder([:]).build())
        symmetricJwt.sign(new MACSigner(macSecret))
        tokenScenario = { Map<String, String> form ->
            [status: 200, body: tokenResponseWith(symmetricJwt.serialize())]
        }

        when:
        provider.authenticate(loginToken(authorizationRequest(registration), registration))

        then:
        thrown(AuthenticationException)
    }

    def "token endpoint error response fails closed"() {
        given:
        tokenScenario = { Map<String, String> form ->
            [status: 400, body: [error: 'invalid_grant']]
        }

        when:
        provider.authenticate(loginToken(authorizationRequest(registration), registration))

        then:
        thrown(AuthenticationException)
    }

    def "unreachable token endpoint fails closed"() {
        given: 'a registration whose token endpoint is a closed port'
        final ServerSocket deadSocket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        final int deadPort = deadSocket.localPort
        deadSocket.close()
        final ClientRegistration deadRegistration = ClientRegistration.withClientRegistration(registration)
                .tokenUri("http://localhost:${deadPort}/token")
                .build()

        when:
        provider.authenticate(loginToken(authorizationRequest(deadRegistration), deadRegistration))

        then:
        thrown(AuthenticationException)
    }

    def "PKCE verifier mismatch is rejected by the provider"() {
        given: 'an IdP that enforces the PKCE challenge published with the authorization request'
        final OAuth2AuthorizationRequest authorizationRequest = authorizationRequest(registration)
        final String expectedChallenge = authorizationRequest.additionalParameters['code_challenge']
        tokenScenario = { Map<String, String> form ->
            final String verifier = form['code_verifier']
            final String computed = verifier == null ? null : Base64.urlEncoder.withoutPadding().encodeToString(
                    MessageDigest.getInstance('SHA-256').digest(verifier.getBytes(StandardCharsets.US_ASCII)))
            if (computed != expectedChallenge) {
                return [status: 400, body: [error: 'invalid_grant']]
            }
            return [status: 200, body: tokenResponseWith(idToken([:]))]
        }

        when: 'the verifier sent to the IdP is corrupted in transit'
        // The token client reads code_verifier from the authorization request attributes.
        final Map<String, Object> corruptedAttributes = new LinkedHashMap<>(authorizationRequest.attributes)
        corruptedAttributes.put('code_verifier', 'corrupted-verifier')
        final OAuth2AuthorizationRequest corrupted = OAuth2AuthorizationRequest.from(authorizationRequest)
                .attributes(corruptedAttributes)
                .build()
        provider.authenticate(loginToken(corrupted, registration))

        then: 'the IdP denial surfaces as a closed authentication failure'
        thrown(AuthenticationException)
    }

    def "replayed authorization code is rejected on the second exchange"() {
        given: 'an IdP enforcing one-time authorization codes'
        boolean codeUsed = false
        tokenScenario = { Map<String, String> form ->
            if (codeUsed) {
                return [status: 400, body: [error: 'invalid_grant']]
            }
            codeUsed = true
            return [status: 200, body: tokenResponseWith(idToken([:]))]
        }
        final OAuth2AuthorizationRequest authorizationRequest = authorizationRequest(registration)

        when: 'the same code is exchanged twice'
        Authentication first = null
        first = provider.authenticate(loginToken(authorizationRequest, registration))
        provider.authenticate(loginToken(authorizationRequest, registration))

        then: 'the first exchange succeeds and the replay fails closed'
        first instanceof OAuth2LoginAuthenticationToken
        thrown(AuthenticationException)
    }

    def "JWKS rotation resolves the new signing key"() {
        given: 'a successful login against the initial key'
        final Authentication initialLogin = provider.authenticate(loginToken(authorizationRequest(registration), registration))

        when: 'the IdP rotates to a fresh key'
        publishedKeys = [rotatedIdpKey]
        tokenScenario = { Map<String, String> form ->
            [status: 200, body: tokenResponseWith(idToken([:], rotatedIdpKey))]
        }
        final Authentication rotatedLogin = provider.authenticate(loginToken(authorizationRequest(registration), registration))

        then:
        initialLogin instanceof OAuth2LoginAuthenticationToken
        rotatedLogin instanceof OAuth2LoginAuthenticationToken
        rotatedLogin.name == canonicalPrincipalName(issuer, SUBJECT)
    }

    def "unknown signing kid fails closed after rotation"() {
        given: 'the IdP publishes only the rotated key but signs with a third key'
        publishedKeys = [rotatedIdpKey]
        tokenScenario = { Map<String, String> form ->
            [status: 200, body: tokenResponseWith(idToken([:], foreignKey))]
        }

        when:
        provider.authenticate(loginToken(authorizationRequest(registration), registration))

        then:
        thrown(AuthenticationException)
    }

    def "tampered callback state is rejected before any token exchange"() {
        given: 'the module callback filter with its bounded state repository'
        final BoundedOidcAuthorizationRequestRepository repository =
                new BoundedOidcAuthorizationRequestRepository(configuration)
        final OidcLoginAuthenticationFilterFactoryBean filterFactory = new OidcLoginAuthenticationFilterFactoryBean()
        filterFactory.configuration = configuration
        filterFactory.clientRegistrationRepository = new InMemoryClientRegistrationRepository(registration)
        filterFactory.authorizedClientRepository = new DiscardingOAuth2AuthorizedClientRepository()
        filterFactory.authorizationRequestRepository = repository
        filterFactory.authenticationManager = new ProviderManager(provider)
        filterFactory.sessionRegistry = new SessionRegistryImpl()
        filterFactory.authenticationSuccessHandler = new SavedRequestAwareAuthenticationSuccessHandler()
        filterFactory.authenticationFailureHandler = new SimpleUrlAuthenticationFailureHandler('/oidc/error')
        final filter = filterFactory.getObject()

        and: 'an authorization request stored under the legitimate state'
        final OAuth2AuthorizationRequest authorizationRequest = authorizationRequest(registration)
        final MockHttpServletRequest redirectRequest = new MockHttpServletRequest(
                'GET', "/oauth2/authorization/${REGISTRATION_ID}")
        redirectRequest.session = new MockHttpSession()
        repository.saveAuthorizationRequest(authorizationRequest, redirectRequest, new MockHttpServletResponse())

        and: 'a callback carrying a tampered state'
        final MockHttpServletRequest callback = callbackRequest('tampered-state')
        callback.session = redirectRequest.session

        when:
        filter.attemptAuthentication(callback, new MockHttpServletResponse())

        then: 'the login fails and no request ever reaches the IdP token endpoint'
        final OAuth2AuthenticationException exception = thrown()
        exception.error.errorCode == 'authorization_request_not_found'
        lastTokenForm == null
    }

    def "poisoned discovery endpoints are rejected by the endpoint policy"() {
        given: 'a discovery document served over the wire by the programmable IdP'
        discoveryOverride = poisonedDocument

        and: 'the module factory driven by the real discovery result'
        final OidcClientRegistrationFactory factory = new OidcClientRegistrationFactory(
                new OidcClientSecretResolver(),
                { String issuerUri -> ClientRegistrations.fromOidcIssuerLocation(issuerUri) } as Function)

        when:
        factory.createRegistrations(configuration)

        then: 'registration fails closed before any registration is produced'
        final Exception exception = thrown()
        expectedException.isInstance(exception)
        exception.message.contains(expectedMessage)

        where: 'the authorization endpoint stays legitimate so the poisoned endpoint is the one judged'
        poisonedDocument << [
                { Map document -> poisonTokenEndpoint(document, 'https://attacker.example/token') },
                { Map document -> poisonTokenEndpoint(document, 'http://localhost:1/token') },
                { Map document -> poisonTokenEndpoint(document, 'ht!tp://broken') },
        ]
        // The syntactically broken endpoint is rejected by the metadata parser itself
        // (IllegalArgumentException) before the module policy even sees it; both layers fail closed.
        expectedException << [OidcConfigurationException, OidcConfigurationException, IllegalArgumentException]
        expectedMessage << ['host is not allowed', 'must use HTTPS', 'Unable to resolve Configuration']
    }

    def "valid discovery endpoints on the allowed host are accepted"() {
        given: 'a discovery document whose endpoints stay on the allowed host over HTTPS'
        discoveryOverride = { Map document ->
            document.authorization_endpoint = 'https://localhost:8443/auth'
            document.token_endpoint = 'https://localhost:8443/token'
            document.jwks_uri = 'https://localhost:8443/jwks'
            document.remove('userinfo_endpoint')
            document.remove('end_session_endpoint')
        }
        final OidcClientRegistrationFactory factory = new OidcClientRegistrationFactory(
                new OidcClientSecretResolver(),
                { String issuerUri -> ClientRegistrations.fromOidcIssuerLocation(issuerUri) } as Function)

        when:
        final Map<String, ClientRegistration> registrations = factory.createRegistrations(configuration)

        then:
        registrations.keySet() == [REGISTRATION_ID] as Set
        registrations[REGISTRATION_ID].providerDetails.tokenUri == 'https://localhost:8443/token'
    }

    def "two issuers with the same subject produce distinct canonical principals"() {
        given: 'a second provider sharing everything except the issuer and the client'
        final String secondIssuer = "http://localhost:${idp.address.port}/realms/test-b"
        final ClientRegistration secondRegistration = buildRegistration(secondIssuer, SECOND_REGISTRATION_ID, SECOND_CLIENT_ID)
        final OidcConfiguration dualConfiguration = buildConfiguration(
                [(REGISTRATION_ID): [issuer: issuer, clientId: CLIENT_ID],
                 (SECOND_REGISTRATION_ID): [issuer: secondIssuer, clientId: SECOND_CLIENT_ID]])
        final AuthenticationProvider dualProvider = buildProvider(dualConfiguration)
        tokenScenario = { Map<String, String> form ->
            final boolean secondProvider = form['redirect_uri']?.endsWith("code/${SECOND_REGISTRATION_ID}")
            final String clientId = secondProvider ? SECOND_CLIENT_ID : CLIENT_ID
            final String tokenIssuer = secondProvider ? secondIssuer : issuer
            [status: 200, body: tokenResponseWith(idToken([iss: tokenIssuer, aud: [clientId], azp: clientId]))]
        }

        when: 'the same subject logs in through both issuers'
        final Authentication first = dualProvider.authenticate(loginToken(authorizationRequest(registration), registration))
        final Authentication second = dualProvider.authenticate(loginToken(authorizationRequest(secondRegistration), secondRegistration))

        then: 'their canonical principals differ even though the subjects match'
        first.name == canonicalPrincipalName(issuer, SUBJECT)
        second.name == canonicalPrincipalName(secondIssuer, SUBJECT)
        first.name != second.name
    }

    // ---------------------------------------------------------------- programmable IdP

    /**
     * Routes the IdP endpoints: OIDC discovery, JWKS and the token endpoint whose behaviour is
     * scripted per test through {@code tokenScenario}. Exceptions inside a scenario answer 500
     * so failures surface as closed protocol errors instead of hung connections.
     */
    private void routeRequest(final HttpExchange exchange) {
        try {
            final String path = exchange.requestURI.path
            if (path == '/realms/test/.well-known/openid-configuration'
                    || path == '/realms/test-b/.well-known/openid-configuration') {
                respondJson(exchange, 200, discoveryDocument())
                return
            }
            if (path == '/jwks') {
                respondJson(exchange, 200, [keys: new JWKSet(new ArrayList<>(publishedKeys)).toJSONObject().get('keys')])
                return
            }
            if (path == '/token') {
                final String bodyText = new String(exchange.requestBody.bytes, StandardCharsets.UTF_8)
                final Map<String, String> form = parseForm(bodyText)
                lastTokenForm = form
                lastTokenAuthorizationHeader = exchange.requestHeaders.getFirst('Authorization')
                final Map<String, Object> outcome = tokenScenario.call(form)
                final int status = (outcome.status ?: 200) as int
                respondJson(exchange, status, (Map<String, Object>) outcome.body)
                return
            }
            respondJson(exchange, 404, [error: 'not_found'])
        } catch (final Exception ignored) {
            try {
                respondJson(exchange, 500, [error: 'server_error'])
            } catch (final Exception alsoIgnored) {
                // the exchange is already broken; nothing else to do
            }
        } finally {
            exchange.close()
        }
    }

    private static void respondJson(final HttpExchange exchange, final int status, final Map<String, Object> payload) {
        final byte[] bytes = toJson(payload).getBytes(StandardCharsets.UTF_8)
        exchange.responseHeaders.set('Content-Type', 'application/json')
        exchange.sendResponseHeaders(status, bytes.length)
        exchange.responseBody.withCloseable { OutputStream output -> output.write(bytes) }
    }

    private Map<String, Object> discoveryDocument() {
        final Map<String, Object> document = [
                issuer                                : issuer,
                authorization_endpoint                : "http://localhost:${idp.address.port}/authorize",
                token_endpoint                        : "http://localhost:${idp.address.port}/token",
                jwks_uri                              : "http://localhost:${idp.address.port}/jwks",
                userinfo_endpoint                     : "http://localhost:${idp.address.port}/userinfo",
                end_session_endpoint                  : "http://localhost:${idp.address.port}/logout",
                response_types_supported              : ['code'],
                subject_types_supported               : ['public'],
                id_token_signing_alg_values_supported : ['RS256'],
        ]
        if (discoveryOverride != null) {
            discoveryOverride.call(document)
        }
        return document
    }

    private static void poisonTokenEndpoint(final Map document, final String poisonedEndpoint) {
        document.authorization_endpoint = 'https://localhost:8443/auth'
        document.jwks_uri = 'https://localhost:8443/jwks'
        document.token_endpoint = poisonedEndpoint
        document.remove('userinfo_endpoint')
        document.remove('end_session_endpoint')
    }

    // ---------------------------------------------------------------- fixtures

    private Map<String, Object> tokenResponseWith(final String idTokenValue) {
        [access_token: 'protocol-access-token',
         token_type  : 'Bearer',
         expires_in  : 300,
         id_token    : idTokenValue]
    }

    private OidcConfiguration buildConfiguration(final String issuerValue) {
        buildConfiguration([(REGISTRATION_ID): [issuer: issuerValue, clientId: CLIENT_ID]])
    }

    private OidcConfiguration buildConfiguration(final Map<String, Map<String, String>> providerDefinitions) {
        final Map<String, Object> providers = [:]
        providerDefinitions.each { String registrationId, Map<String, String> definition ->
            providers[registrationId] = [
                    displayName     : "Provider ${registrationId}",
                    issuerUri       : definition.issuer,
                    clientId        : definition.clientId,
                    clientSecretFile: secretFile().toString(),
                    scopes          : ['openid', 'profile'],
                    groupsClaim     : 'groups',
                    roleMappings    : ['/rundeck/operators': 'rundeck-operator',
                                       '/rundeck/admins'   : 'rundeck-admin'],
            ]
        }
        OidcConfiguration.from([
                enabled                  : true,
                primaryAuthenticationMode: 'native_oidc',
                canonicalBaseUrl         : 'https://rundeck.test',
                allowedRoles             : ['rundeck-operator', 'rundeck-admin'],
                audit                    : [hmacKeyFile: secretFile().toString()],
                network                  : [allowedProviderHosts: ['localhost']],
                providers                : providers,
        ], false, false, false)
    }

    private ClientRegistration buildRegistration(
            final String issuerValue, final String registrationId, final String clientId) {
        ClientRegistration.withRegistrationId(registrationId)
                .clientId(clientId)
                .clientSecret('protocol-client-secret')
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://rundeck.test/login/oauth2/code/${registrationId}")
                .scope('openid', 'profile')
                .authorizationUri("http://localhost:${idp.address.port}/authorize")
                .tokenUri("http://localhost:${idp.address.port}/token")
                .jwkSetUri("http://localhost:${idp.address.port}/jwks")
                .issuerUri(issuerValue)
                .build()
    }

    private AuthenticationProvider buildProvider(final OidcConfiguration providerConfiguration) {
        final OidcAuthenticationProviderFactoryBean factory = new OidcAuthenticationProviderFactoryBean()
        factory.configuration = providerConfiguration
        factory.oidcUserService = new RundeckOidcUserService(providerConfiguration)
        factory.getObject()
    }

    private OAuth2AuthorizationRequest authorizationRequest(final ClientRegistration target) {
        final OAuth2AuthorizationRequest.Builder builder = OAuth2AuthorizationRequest.authorizationCode()
                .clientId(target.clientId)
                .authorizationUri(target.providerDetails.authorizationUri)
                .redirectUri(target.redirectUri)
                .scopes(['openid'] as Set)
                .state(EXPECTED_STATE)
        OAuth2AuthorizationRequestCustomizers.withPkce().accept(builder)
        final OAuth2AuthorizationRequest base = builder.build()
        final Map<String, Object> attributes = new LinkedHashMap<>(base.attributes)
        attributes.put(OidcParameterNames.NONCE, EXPECTED_NONCE)
        attributes.put(ClientRegistration.class.getName(), target)
        final Map<String, Object> additionalParameters = new LinkedHashMap<>(base.additionalParameters)
        // The provider echoes the nonce it receives; Spring validates it against the SHA-256 hash
        // of the stored attribute, so the hash is what travels to the IdP and back.
        additionalParameters.put(OidcParameterNames.NONCE, nonceHash(EXPECTED_NONCE))
        OAuth2AuthorizationRequest.from(base)
                .attributes(attributes)
                .additionalParameters(additionalParameters)
                .build()
    }

    private OAuth2LoginAuthenticationToken loginToken(
            final OAuth2AuthorizationRequest authorizationRequest, final ClientRegistration target) {
        final OAuth2AuthorizationResponse response = OAuth2AuthorizationResponse.success('valid-code')
                .redirectUri(authorizationRequest.redirectUri)
                .state(authorizationRequest.state)
                .build()
        new OAuth2LoginAuthenticationToken(
                target, new OAuth2AuthorizationExchange(authorizationRequest, response))
    }

    private MockHttpServletRequest callbackRequest(final String state) {
        final MockHttpServletRequest callback = new MockHttpServletRequest(
                'GET', "/login/oauth2/code/${REGISTRATION_ID}")
        callback.requestURI = "/login/oauth2/code/${REGISTRATION_ID}"
        callback.servletPath = "/login/oauth2/code/${REGISTRATION_ID}"
        callback.setParameter(OAuth2ParameterNames.CODE, 'valid-code')
        callback.setParameter(OAuth2ParameterNames.STATE, state)
        callback
    }

    private Map<String, Object> validClaims() {
        final long now = Instant.now().epochSecond
        [iss             : issuer,
         sub             : SUBJECT,
         aud             : [CLIENT_ID],
         azp             : CLIENT_ID,
         exp             : now + 300,
         iat             : now,
         nbf             : now - 1,
         auth_time       : now,
         nonce           : nonceHash(EXPECTED_NONCE),
         sid             : 'op-session-1',
         groups          : ['/rundeck/operators'],
         preferred_username: 'operator1',
         email           : 'operator1@rundeck-test.local']
    }

    private JWTClaimsSet.Builder claimsBuilder(final Map<String, Object> overrides) {
        final Map<String, Object> claims = validClaims() + overrides
        final JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
        claims.each { String name, Object value -> builder.claim(name, value) }
        builder
    }

    private String idToken(final Map<String, Object> overrides, final RSAKey key = idpKey) {
        final JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(key.keyID)
                .type(JOSEObjectType.JWT)
                .build()
        final SignedJWT jwt = new SignedJWT(header, claimsBuilder(overrides).build())
        jwt.sign(new RSASSASigner(key.toRSAPrivateKey()))
        jwt.serialize()
    }

    private static String canonicalPrincipalName(final String issuerValue, final String subject) {
        final MessageDigest digest = MessageDigest.getInstance('SHA-256')
        digest.update(issuerValue.getBytes(StandardCharsets.UTF_8))
        digest.update((byte) 0x00)
        digest.update(subject.getBytes(StandardCharsets.UTF_8))
        "oidc:${Base64.urlEncoder.withoutPadding().encodeToString(digest.digest())}"
    }

    private static RSAKey generateRsaKey(final String keyId) {
        final KeyPairGenerator generator = KeyPairGenerator.getInstance('RSA')
        generator.initialize(2048)
        final KeyPair keyPair = generator.generateKeyPair()
        new RSAKey.Builder((RSAPublicKey) keyPair.public)
                .privateKey((RSAPrivateKey) keyPair.private)
                .keyID(keyId)
                .build()
    }

    private static Path secretFile() {
        final Path file = Files.createTempFile('oidc-protocol-secret', '.bin')
        file.toFile().deleteOnExit()
        Files.writeString(file, 'protocol-test-secret-material\n')
        file
    }

    private boolean pkceVerifierMatchesChallenge(
            final String verifier, final OAuth2AuthorizationRequest authorizationRequest) {
        if (verifier == null) {
            return false
        }
        final String challenge = (String) authorizationRequest.additionalParameters['code_challenge']
        final String computed = Base64.urlEncoder.withoutPadding().encodeToString(
                MessageDigest.getInstance('SHA-256').digest(verifier.getBytes(StandardCharsets.US_ASCII)))
        computed == challenge
    }

    private static String nonceHash(final String nonce) {
        final MessageDigest digest = MessageDigest.getInstance('SHA-256')
        Base64.urlEncoder.withoutPadding().encodeToString(digest.digest(nonce.getBytes(StandardCharsets.UTF_8)))
    }

    private static Map<String, String> parseForm(final String body) {
        final Map<String, String> values = [:]
        body.split('&').each { String pair ->
            final int separator = pair.indexOf('=')
            if (separator > 0) {
                values[URLDecoder.decode(pair.substring(0, separator), 'UTF-8')] =
                        URLDecoder.decode(pair.substring(separator + 1), 'UTF-8')
            }
        }
        values
    }

    private static String toJson(final Object value) {
        if (value instanceof Map) {
            final StringBuilder json = new StringBuilder('{')
            boolean first = true
            ((Map) value).each { Map.Entry entry ->
                if (!first) {
                    json.append(',')
                }
                first = false
                json.append('"').append(entry.key).append('":').append(toJson(entry.value))
            }
            return json.append('}').toString()
        }
        if (value instanceof List) {
            return '[' + ((List) value).collect { toJson(it) }.join(',') + ']'
        }
        if (value instanceof Number || value instanceof Boolean) {
            return value.toString()
        }
        return '"' + value.toString() + '"'
    }
}
