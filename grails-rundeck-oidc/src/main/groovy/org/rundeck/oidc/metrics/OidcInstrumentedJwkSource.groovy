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
import com.nimbusds.jose.jwk.JWKSelector
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import groovy.transform.CompileStatic

/**
 * Wraps a JOSE {@link JWKSource} to count provider key-set resolutions into
 * {@code rundeck.oidc.jwks_refresh{outcome}}.
 *
 * <p>Each {@code get} call resolves the requested key against the source; the remote JWK set is
 * fetched inside that resolution when the requested key id is not cached or the cache is stale
 * (rate and freshness are controlled by the wrapped source). A resolution that cannot produce
 * the keys — including any remote retrieval failure — is counted as {@code error}, which is the
 * alertable signal for an unreachable or broken provider JWKS endpoint.</p>
 *
 * <p>The wrapper performs no cryptography and no key selection of its own; it only observes and
 * delegates.</p>
 *
 * @param <C> the JOSE security context type of the wrapped source
 */
@CompileStatic
final class OidcInstrumentedJwkSource<C extends SecurityContext> implements JWKSource<C> {

    private final JWKSource<C> delegate
    private final OidcMetrics metrics

    OidcInstrumentedJwkSource(final JWKSource<C> delegate, final OidcMetrics metrics) {
        this.delegate = Objects.requireNonNull(delegate, 'delegate')
        this.metrics = Objects.requireNonNull(metrics, 'metrics')
    }

    @Override
    List<JWK> get(final JWKSelector jwkSelector, final C context) throws KeySourceException {
        try {
            final List<JWK> keys = delegate.get(jwkSelector, context)
            metrics.recordJwksRefresh('success')
            return keys
        } catch (KeySourceException | RuntimeException exception) {
            metrics.recordJwksRefresh('error')
            throw exception
        }
    }
}
