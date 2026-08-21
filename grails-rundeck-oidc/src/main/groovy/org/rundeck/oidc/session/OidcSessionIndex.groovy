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

import groovy.transform.CompileStatic
import org.springframework.context.ApplicationListener
import org.springframework.security.web.session.HttpSessionDestroyedEvent

import java.time.Clock
import java.util.concurrent.locks.ReentrantLock

/**
 * In-memory index of the OIDC sessions currently known to this node.
 *
 * <p>The index answers two questions the servlet container cannot: which local sessions belong
 * to a canonical principal (back-channel logout by {@code sub}) and which local sessions were
 * created under a given OpenID Provider session id (back-channel logout by {@code sid}).
 * Session enforcement itself never depends on the index being complete: absolute timeout is
 * carried in a session attribute and concurrent-session control lives in the shared
 * {@code SessionRegistry}.</p>
 *
 * <p><strong>Single-node limitation:</strong> the index is process-local. High availability
 * would require sticky sessions plus a shared, tested session store; this release deliberately
 * does not introduce one.</p>
 *
 * <p>The index is bounded: when the tracking limit is reached the oldest entry is evicted
 * deterministically, so a hostile or broken IdP cannot grow memory without limit.</p>
 */
@CompileStatic
class OidcSessionIndex implements ApplicationListener<HttpSessionDestroyedEvent> {

    /**
     * Hard cap on tracked sessions; the oldest entry is evicted when the cap is reached.
     * Entries are small metadata records, so the cap bounds memory independently of traffic.
     */
    static final int DEFAULT_MAXIMUM_TRACKED_SESSIONS = 50000

    private final Clock clock
    private final int maximumTrackedSessions
    private final ReentrantLock lock = new ReentrantLock()
    private final LinkedHashMap<String, Entry> bySessionId = new LinkedHashMap<>()
    private final Map<String, Set<String>> byPrincipalName = new HashMap<>()
    private final Map<String, Set<String>> byOpSessionId = new HashMap<>()

    OidcSessionIndex() {
        this(Clock.systemUTC(), DEFAULT_MAXIMUM_TRACKED_SESSIONS)
    }

    OidcSessionIndex(final Clock clock, final int maximumTrackedSessions) {
        this.clock = Objects.requireNonNull(clock, 'clock')
        if (maximumTrackedSessions <= 0) {
            throw new IllegalArgumentException('maximumTrackedSessions must be positive')
        }
        this.maximumTrackedSessions = maximumTrackedSessions
    }

    /**
     * Registers a freshly authenticated OIDC session.
     *
     * @param sessionId the local HTTP session identifier
     * @param principalName the canonical principal name ({@code oidc:...})
     * @param opSessionId the OpenID Provider session id ({@code sid} claim) or {@code null}
     * @param registrationId the provider registration used for the login
     */
    void register(
            final String sessionId,
            final String principalName,
            final String opSessionId,
            final String registrationId
    ) {
        Objects.requireNonNull(sessionId, 'sessionId')
        Objects.requireNonNull(principalName, 'principalName')
        lock.lock()
        try {
            evictOldestIfFull()
            final Entry previous = bySessionId.put(
                    sessionId, new Entry(principalName, opSessionId, registrationId, clock.millis()))
            if (previous != null) {
                unindex(sessionId, previous)
            }
            indexReference(byPrincipalName, principalName, sessionId)
            if (opSessionId != null && !opSessionId.isEmpty()) {
                indexReference(byOpSessionId, opSessionId, sessionId)
            }
        } finally {
            lock.unlock()
        }
    }

    /**
     * Finds the local sessions belonging to a canonical principal.
     *
     * @param principalName the canonical principal name
     * @return immutable snapshot of matching session identifiers, possibly empty
     */
    Set<String> sessionIdsForPrincipal(final String principalName) {
        if (principalName == null || principalName.isEmpty()) {
            return Collections.emptySet()
        }
        lock.lock()
        try {
            return snapshot(byPrincipalName.get(principalName))
        } finally {
            lock.unlock()
        }
    }

    /**
     * Finds the local sessions created under an OpenID Provider session id.
     *
     * @param opSessionId the {@code sid} claim value from a logout token
     * @return immutable snapshot of matching session identifiers, possibly empty
     */
    Set<String> sessionIdsForOpSession(final String opSessionId) {
        if (opSessionId == null || opSessionId.isEmpty()) {
            return Collections.emptySet()
        }
        lock.lock()
        try {
            return snapshot(byOpSessionId.get(opSessionId))
        } finally {
            lock.unlock()
        }
    }

    /**
     * Removes a session from every index dimension; safe for unknown identifiers.
     *
     * @param sessionId the local HTTP session identifier
     */
    void remove(final String sessionId) {
        if (sessionId == null) {
            return
        }
        lock.lock()
        try {
            final Entry entry = bySessionId.remove(sessionId)
            if (entry != null) {
                unindex(sessionId, entry)
            }
        } finally {
            lock.unlock()
        }
    }

    /**
     * Keeps the index consistent when the container destroys a session on its own (idle
     * timeout, shutdown), so stale entries cannot accumulate.
     *
     * @param event the session destroyed event published by the servlet container
     */
    @Override
    void onApplicationEvent(final HttpSessionDestroyedEvent event) {
        if (event?.session != null) {
            remove(event.session.id)
        }
    }

    /**
     * The number of currently tracked sessions.
     *
     * @return tracked session count
     */
    int size() {
        lock.lock()
        try {
            return bySessionId.size()
        } finally {
            lock.unlock()
        }
    }

    private void evictOldestIfFull() {
        while (bySessionId.size() >= maximumTrackedSessions) {
            final Iterator<Map.Entry<String, Entry>> oldest = bySessionId.entrySet().iterator()
            if (!oldest.hasNext()) {
                return
            }
            final Map.Entry<String, Entry> victim = oldest.next()
            oldest.remove()
            unindex(victim.key, victim.value)
        }
    }

    private void unindex(final String sessionId, final Entry entry) {
        removeReference(byPrincipalName, entry.principalName, sessionId)
        if (entry.opSessionId != null && !entry.opSessionId.isEmpty()) {
            removeReference(byOpSessionId, entry.opSessionId, sessionId)
        }
    }

    private static void indexReference(
            final Map<String, Set<String>> index,
            final String key,
            final String sessionId
    ) {
        Set<String> sessionIds = index.get(key)
        if (sessionIds == null) {
            sessionIds = new LinkedHashSet<>(2)
            index.put(key, sessionIds)
        }
        sessionIds.add(sessionId)
    }

    private static void removeReference(
            final Map<String, Set<String>> index,
            final String key,
            final String sessionId
    ) {
        final Set<String> sessionIds = index.get(key)
        if (sessionIds == null) {
            return
        }
        sessionIds.remove(sessionId)
        if (sessionIds.isEmpty()) {
            index.remove(key)
        }
    }

    private static Set<String> snapshot(final Set<String> sessionIds) {
        if (sessionIds == null || sessionIds.isEmpty()) {
            return Collections.emptySet()
        }
        Collections.unmodifiableSet(new LinkedHashSet<>(sessionIds))
    }

    @CompileStatic
    private static final class Entry {
        private final String principalName
        private final String opSessionId
        private final String registrationId
        private final long startedAtMillis

        Entry(
                final String principalName,
                final String opSessionId,
                final String registrationId,
                final long startedAtMillis
        ) {
            this.principalName = principalName
            this.opSessionId = opSessionId
            this.registrationId = registrationId
            this.startedAtMillis = startedAtMillis
        }
    }
}
