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

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpServer
import io.micrometer.core.instrument.Counter
import io.micrometer.core.instrument.simple.SimpleMeterRegistry
import org.rundeck.oidc.OidcTestConfigurations
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.metrics.OidcMetrics
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoderFactory
import org.springframework.security.oauth2.jwt.JwtException
import spock.lang.Shared
import spock.lang.Specification
import spock.lang.Subject

import java.nio.charset.StandardCharsets
import java.time.Instant

/**
 * Behavioural coverage of the ID-token decoder factory overload that observes JWK retrieval:
 * successful decodes pass through unchanged, retrieval failures (unreachable JWKS endpoint)
 * increment {@code rundeck.oidc.jwks_refresh{outcome=error}} and other decode failures do not.
 */
@Subject(OidcSecurityConfigurer)
class OidcSecurityConfigurerJwksObservingSpec extends Specification {

    private static final String ISSUER = 'https://auth.snpsgroup.com/realms/platform'
    private static final String CLIENT_ID = 'rundeck-ops'

    @Shared
    private RSAKey signingKey = new RSAKeyGenerator(2048).keyID('observability-key').generate()

    private OidcConfiguration configuration = OidcTestConfigurations.enabledConfiguration()
    private SimpleMeterRegistry registry = new SimpleMeterRegistry()

    def "returns the plain factory when metrics are absent or disabled"() {
        when:
        JwtDecoderFactory<ClientRegistration> withoutMetrics =
                OidcSecurityConfigurer.buildIdTokenDecoderFactory(configuration, metrics)

        then: 'the undecorated factory still produces decoders'
        withoutMetrics.createDecoder(registration('https://auth.snpsgroup.com/jwks')) != null

        where:
        metrics << [null, OidcMetrics.noop()]
    }

    def "counts JWK retrieval failures on the ID token path"() {
        given: 'a registration whose JWKS endpoint refuses connections'
        OidcMetrics metrics = new OidcMetrics(registry, null)
        JwtDecoderFactory<ClientRegistration> factory =
                OidcSecurityConfigurer.buildIdTokenDecoderFactory(configuration, metrics)
        def decoder = factory.createDecoder(registration("http://127.0.0.1:${deadPort()}/jwks"))

        when: 'decoding forces a remote JWK set retrieval that cannot succeed'
        decoder.decode(signedIdToken().serialize())

        then:
        thrown(JwtException)
        jwksRefreshCount('error') == 1.0d
        jwksRefreshCount('success') == 0.0d
    }

    def "passes successful decodes through without counting failures"() {
        given: 'a live JWKS endpoint serving the signing key'
        HttpServer server = serveJwks(new JWKSet(signingKey.toPublicJWK()).toString())
        OidcMetrics metrics = new OidcMetrics(registry, null)
        JwtDecoderFactory<ClientRegistration> factory =
                OidcSecurityConfigurer.buildIdTokenDecoderFactory(configuration, metrics)
        def decoder = factory.createDecoder(registration("http://127.0.0.1:${server.address.port}/jwks"))

        when:
        Jwt jwt = decoder.decode(signedIdToken().serialize())

        then: 'the token is decoded and no retrieval failure is recorded'
        jwt.subject == 'user-123'
        jwksRefreshCount('error') == 0.0d

        cleanup:
        server?.stop(0)
    }

    def "malformed tokens fail without being attributed to JWK retrieval"() {
        given: 'a live JWKS endpoint and a syntactically invalid token'
        HttpServer server = serveJwks(new JWKSet(signingKey.toPublicJWK()).toString())
        OidcMetrics metrics = new OidcMetrics(registry, null)
        JwtDecoderFactory<ClientRegistration> factory =
                OidcSecurityConfigurer.buildIdTokenDecoderFactory(configuration, metrics)
        def decoder = factory.createDecoder(registration("http://127.0.0.1:${server.address.port}/jwks"))

        when:
        decoder.decode('not-a-jwt')

        then: 'the decode failure carries no JWK retrieval cause and is not counted'
        thrown(JwtException)
        jwksRefreshCount('error') == 0.0d

        cleanup:
        server?.stop(0)
    }

    private SignedJWT signedIdToken() {
        Instant now = Instant.now()
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .audience(CLIENT_ID)
                .subject('user-123')
                .issueTime(Date.from(now))
                .claim('auth_time', Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(300)))
                .build()
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.keyID).build(),
                claims)
        jwt.sign(new RSASSASigner(signingKey))
        jwt
    }

    private static ClientRegistration registration(final String jwksUri) {
        ClientRegistration.withRegistrationId('keycloak')
                .clientId(CLIENT_ID)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri('{baseUrl}/login/oauth2/code/keycloak')
                .scope('openid')
                .authorizationUri('https://auth.snpsgroup.com/authorize')
                .tokenUri('https://auth.snpsgroup.com/token')
                .jwkSetUri(jwksUri)
                .userNameAttributeName('sub')
                .build()
    }

    private static HttpServer serveJwks(final String jwksJson) {
        HttpServer server = HttpServer.create(new InetSocketAddress('127.0.0.1', 0), 0)
        server.createContext('/jwks') { exchange ->
            byte[] body = jwksJson.getBytes(StandardCharsets.UTF_8)
            exchange.responseHeaders.add('Content-Type', 'application/json')
            exchange.sendResponseHeaders(200, body.length)
            exchange.responseBody.write(body)
            exchange.close()
        }
        server.start()
        server
    }

    private static int deadPort() {
        ServerSocket socket = new ServerSocket(0)
        int port = socket.localPort
        socket.close()
        port
    }

    private double jwksRefreshCount(final String outcome) {
        Counter counter = registry.find(OidcMetrics.JWKS_REFRESH_METRIC)
                .tags('outcome', outcome)
                .counter()
        counter == null ? 0.0d : counter.count()
    }
}
