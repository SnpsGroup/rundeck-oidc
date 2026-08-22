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

package org.rundeck.oidc

import org.rundeck.oidc.audit.OidcAuditPublisher
import org.rundeck.oidc.secrets.OidcClientSecretResolver

import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/**
 * Audit double for component specs: records the raw event arguments exactly as published so the
 * audit contract of each component is directly observable without a log sink.
 */
class CapturingOidcAuditPublisher extends OidcAuditPublisher {

    final List<Map<String, Object>> events = []

    CapturingOidcAuditPublisher() {
        super(OidcTestConfigurations.enabledConfiguration(),
                new OidcClientSecretResolver(),
                Clock.fixed(Instant.EPOCH, ZoneOffset.UTC))
    }

    @Override
    void loginStarted(final String providerAlias, final String correlationId) {
        events << [event: 'login_started', provider: providerAlias, correlation: correlationId]
    }

    @Override
    void loginSucceeded(
            final String providerAlias,
            final String issuer,
            final String subject,
            final Collection<String> mappedRoles,
            final String sessionId
    ) {
        events << [event : 'login_succeeded', provider: providerAlias, issuer: issuer,
                   subject: subject, roles: mappedRoles, session: sessionId]
    }

    @Override
    void loginFailed(final String providerAlias, final String reason, final String correlationId) {
        events << [event: 'login_failed', provider: providerAlias, reason: reason, correlation: correlationId]
    }

    @Override
    void roleMappingDenied(
            final String providerAlias,
            final String issuer,
            final String subject,
            final String reason
    ) {
        events << [event: 'role_mapping_denied', provider: providerAlias, issuer: issuer,
                   subject: subject, reason: reason]
    }

    @Override
    void localLogout(final String principalName) {
        events << [event: 'local_logout', principal: principalName]
    }

    @Override
    void rpLogout(
            final String providerAlias,
            final String issuer,
            final String subject,
            final String sessionId
    ) {
        events << [event: 'rp_logout', provider: providerAlias, issuer: issuer,
                   subject: subject, session: sessionId]
    }

    @Override
    void backChannelLogout(
            final String providerAlias,
            final String issuer,
            final String subject,
            final String outcome,
            final String reason
    ) {
        events << [event: 'backchannel_logout', provider: providerAlias, issuer: issuer,
                   subject: subject, outcome: outcome, reason: reason]
    }

    @Override
    void sessionExpired(final String sessionId) {
        events << [event: 'session_expired', session: sessionId]
    }
}
