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

import groovy.transform.CompileStatic
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import jakarta.servlet.http.HttpSession
import org.rundeck.oidc.config.OidcConfiguration
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames

import java.time.Clock

/**
 * Session-scoped authorization request store keyed by state with bounded outstanding transactions.
 *
 * <ul>
 *   <li>Entries expire after the configured TTL and are consumed atomically by state.</li>
 *   <li>Loading an unknown, replayed or expired state fails closed (returns {@code null}).</li>
 *   <li>Expired entries are evicted before enforcing the outstanding limit; when the limit is
 *       still reached, the oldest entry is evicted deterministically.</li>
 * </ul>
 *
 * The same instance must be injected into both the redirect filter and the callback filter.
 */
@CompileStatic
final class BoundedOidcAuthorizationRequestRepository implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {
    static final String SESSION_ATTRIBUTE = 'org.rundeck.oidc.authorizationRequests'

    private final Clock clock
    private final long ttlMillis
    private final int maximumOutstanding

    BoundedOidcAuthorizationRequestRepository(final OidcConfiguration configuration) {
        this(Clock.systemUTC(), configuration)
    }

    BoundedOidcAuthorizationRequestRepository(final Clock clock, final OidcConfiguration configuration) {
        this(clock, configuration.authorizationRequestTtlSeconds, configuration.maximumOutstandingAuthorizationRequests)
    }

    BoundedOidcAuthorizationRequestRepository(final Clock clock, final int ttlSeconds, final int maximumOutstanding) {
        this.clock = Objects.requireNonNull(clock, 'clock')
        if (ttlSeconds <= 0) {
            throw new IllegalArgumentException('ttlSeconds must be positive')
        }
        if (maximumOutstanding <= 0) {
            throw new IllegalArgumentException('maximumOutstanding must be positive')
        }
        this.ttlMillis = ttlSeconds * 1000L
        this.maximumOutstanding = maximumOutstanding
    }

    @Override
    OAuth2AuthorizationRequest loadAuthorizationRequest(final HttpServletRequest request) {
        Objects.requireNonNull(request, 'request must not be null')
        final String state = request.getParameter(OAuth2ParameterNames.STATE)
        if (state == null || state.isEmpty()) {
            return null
        }
        final Map<String, Entry> store = store(request, false)
        if (store == null) {
            return null
        }
        synchronized (store) {
            final Entry entry = store.get(state)
            if (entry == null) {
                return null
            }
            if (expired(entry)) {
                store.remove(state)
                return null
            }
            return entry.authorizationRequest
        }
    }

    @Override
    void saveAuthorizationRequest(
            final OAuth2AuthorizationRequest authorizationRequest,
            final HttpServletRequest request,
            final HttpServletResponse response
    ) {
        Objects.requireNonNull(request, 'request must not be null')
        Objects.requireNonNull(response, 'response must not be null')
        if (authorizationRequest == null) {
            removeAuthorizationRequest(request, response)
            return
        }
        final String state = authorizationRequest.state
        if (state == null || state.isEmpty()) {
            throw new IllegalArgumentException('authorization request must carry state')
        }
        final Map<String, Entry> store = store(request, true)
        synchronized (store) {
            evictExpired(store)
            if (!store.containsKey(state) && store.size() >= maximumOutstanding) {
                final Iterator<String> oldest = store.keySet().iterator()
                if (oldest.hasNext()) {
                    oldest.next()
                    oldest.remove()
                }
            }
            store.put(state, new Entry(authorizationRequest, clock.millis() + ttlMillis))
        }
    }

    @Override
    OAuth2AuthorizationRequest removeAuthorizationRequest(
            final HttpServletRequest request,
            final HttpServletResponse response
    ) {
        Objects.requireNonNull(request, 'request must not be null')
        final String state = request.getParameter(OAuth2ParameterNames.STATE)
        if (state == null || state.isEmpty()) {
            return null
        }
        final Map<String, Entry> store = store(request, false)
        if (store == null) {
            return null
        }
        synchronized (store) {
            final Entry entry = store.remove(state)
            if (entry == null || expired(entry)) {
                return null
            }
            return entry.authorizationRequest
        }
    }

    private boolean expired(final Entry entry) {
        return clock.millis() >= entry.expiresAtMillis
    }

    private void evictExpired(final Map<String, Entry> store) {
        final long now = clock.millis()
        final Iterator<Map.Entry<String, Entry>> iterator = store.entrySet().iterator()
        while (iterator.hasNext()) {
            if (now >= iterator.next().value.expiresAtMillis) {
                iterator.remove()
            }
        }
    }

    private static Map<String, Entry> store(final HttpServletRequest request, final boolean create) {
        final HttpSession session = create ? request.getSession(true) : request.getSession(false)
        if (session == null) {
            return null
        }
        final Object attribute = session.getAttribute(SESSION_ATTRIBUTE)
        if (attribute instanceof Map) {
            return (Map<String, Entry>) attribute
        }
        if (!create) {
            return null
        }
        final Map<String, Entry> store = new LinkedHashMap<>()
        session.setAttribute(SESSION_ATTRIBUTE, store)
        return store
    }

    @CompileStatic
    private static final class Entry implements Serializable {
        private static final long serialVersionUID = 1L

        private final OAuth2AuthorizationRequest authorizationRequest
        private final long expiresAtMillis

        Entry(final OAuth2AuthorizationRequest authorizationRequest, final long expiresAtMillis) {
            this.authorizationRequest = authorizationRequest
            this.expiresAtMillis = expiresAtMillis
        }
    }
}
