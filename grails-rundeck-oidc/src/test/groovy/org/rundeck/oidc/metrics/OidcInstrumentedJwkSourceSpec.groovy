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

package org.rundeck.oidc.metrics

import com.nimbusds.jose.KeySourceException
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.JWKMatcher
import com.nimbusds.jose.jwk.JWKSelector
import com.nimbusds.jose.jwk.OctetSequenceKey
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import io.micrometer.core.instrument.Counter
import io.micrometer.core.instrument.simple.SimpleMeterRegistry
import spock.lang.Specification
import spock.lang.Subject

@Subject(OidcInstrumentedJwkSource)
class OidcInstrumentedJwkSourceSpec extends Specification {

    private SimpleMeterRegistry registry = new SimpleMeterRegistry()
    private OidcMetrics metrics = new OidcMetrics(registry, null)
    private JWKSelector selector = new JWKSelector(new JWKMatcher.Builder().keyID('k1').build())

    private List<JWK> sampleKeys() {
        [new OctetSequenceKey.Builder('k1'.bytes).keyID('k1').build()]
    }

    def "delegates successful resolutions unchanged and counts them"() {
        given:
        List<JWK> keys = sampleKeys()
        JWKSource<SecurityContext> source = { JWKSelector requested, SecurityContext context ->
            assert requested.is(selector)
            keys
        } as JWKSource<SecurityContext>
        OidcInstrumentedJwkSource<SecurityContext> instrumented =
                new OidcInstrumentedJwkSource<SecurityContext>(source, metrics)

        when:
        List<JWK> resolved = instrumented.get(selector, null)

        then:
        resolved.is(keys)
        refreshCount('success') == 1.0d
        refreshCount('error') == 0.0d
    }

    def "counts key-source failures and rethrows them"() {
        given:
        JWKSource<SecurityContext> source = { JWKSelector requested, SecurityContext context ->
            throw new KeySourceException('JWKS endpoint unreachable')
        } as JWKSource<SecurityContext>
        OidcInstrumentedJwkSource<SecurityContext> instrumented =
                new OidcInstrumentedJwkSource<SecurityContext>(source, metrics)

        when:
        instrumented.get(selector, null)

        then:
        KeySourceException exception = thrown()
        exception.message == 'JWKS endpoint unreachable'
        refreshCount('error') == 1.0d
        refreshCount('success') == 0.0d
    }

    def "counts unexpected runtime failures and rethrows them"() {
        given:
        JWKSource<SecurityContext> source = { JWKSelector requested, SecurityContext context ->
            throw new IllegalStateException('broken source')
        } as JWKSource<SecurityContext>
        OidcInstrumentedJwkSource<SecurityContext> instrumented =
                new OidcInstrumentedJwkSource<SecurityContext>(source, metrics)

        when:
        instrumented.get(selector, null)

        then:
        thrown(IllegalStateException)
        refreshCount('error') == 1.0d
    }

    def "empty key results still count as successful resolutions"() {
        given: 'a source whose cache holds no matching key (RemoteJWKSet throws in that case itself)'
        JWKSource<SecurityContext> source = { JWKSelector requested, SecurityContext context ->
            Collections.<JWK>emptyList()
        } as JWKSource<SecurityContext>
        OidcInstrumentedJwkSource<SecurityContext> instrumented =
                new OidcInstrumentedJwkSource<SecurityContext>(source, metrics)

        when:
        List<JWK> resolved = instrumented.get(selector, null)

        then:
        resolved.isEmpty()
        refreshCount('success') == 1.0d
    }

    def "rejects null collaborators"() {
        when:
        new OidcInstrumentedJwkSource<SecurityContext>(null, metrics)

        then:
        thrown(NullPointerException)

        when:
        JWKSource<SecurityContext> source = { JWKSelector requested, SecurityContext context ->
            sampleKeys()
        } as JWKSource<SecurityContext>
        new OidcInstrumentedJwkSource<SecurityContext>(source, null)

        then:
        thrown(NullPointerException)
    }

    private double refreshCount(final String outcome) {
        Counter counter = registry.find(OidcMetrics.JWKS_REFRESH_METRIC)
                .tags('outcome', outcome)
                .counter()
        counter == null ? 0.0d : counter.count()
    }
}
