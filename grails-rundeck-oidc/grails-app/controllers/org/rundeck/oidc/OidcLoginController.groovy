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

import grails.core.GrailsApplication
import groovy.transform.CompileDynamic
import groovy.transform.CompileStatic
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcProviderConfiguration
import org.rundeck.oidc.security.OidcSecurityConfigurer
import org.springframework.context.ApplicationContext

import java.util.Collections
import java.util.LinkedHashSet
import java.util.Locale
import java.util.UUID
import java.util.regex.Pattern

/**
 * User-facing entry points of the native OIDC module.
 *
 * <p>{@code /oidc/login} starts the authorization-code flow: with exactly one enabled
 * provider the browser is redirected immediately to the standard Spring Security
 * authorization endpoint; with several providers an ordered selection list is
 * rendered. {@code /oidc/error} renders the sanitized failure page: it only ever
 * shows a generic message, one reason code out of a bounded allow-list and a
 * strictly validated (or freshly generated) correlation identifier. No claim,
 * issuer, authorization code, state, token or stack trace is ever displayed.</p>
 *
 * <p>While the extension is disabled (no runtime configuration bean), every action
 * answers 404, keeping the upstream behavior untouched. The controller never acts
 * as an authentication entry point for {@code /api/**}: failures there continue to
 * be answered as JSON 401/403 by the existing API layer.</p>
 */
@CompileStatic
class OidcLoginController {

    /**
     * Request attribute consumed by the upstream {@code user/login.gsp} SSO hook.
     */
    static final String SHOW_SSO_BUTTON_ATTRIBUTE = 'showSSOButton'

    /**
     * Canonical Spring Security prefix that triggers the authorization-request
     * redirect filter for a registration identifier.
     */
    static final String AUTHORIZATION_PATH_PREFIX = '/oauth2/authorization/'

    /**
     * Reason code shown when no known code applies; never derived from user input.
     */
    static final String DEFAULT_REASON_CODE = 'unknown'

    /**
     * The only reason codes the error page may display.
     */
    static final Set<String> ERROR_REASON_CODES = Collections.unmodifiableSet(new LinkedHashSet<>([
            DEFAULT_REASON_CODE,
            'access_denied',
            'invalid_state',
            'invalid_nonce',
            'invalid_authorization_code',
            'id_token_rejected',
            'no_mapped_role',
            'provider_unavailable',
    ]))

    private static final Pattern CORRELATION_ID_PATTERN = Pattern.compile('[A-Za-z0-9-]{8,64}')

    GrailsApplication grailsApplication

    /**
     * Starts (or selects) the OIDC authorization-code flow.
     */
    @CompileDynamic
    def index() {
        final OidcConfiguration configuration = activeConfiguration(grailsApplication)
        if (configuration == null) {
            return notFound()
        }
        final String requestedRegistration = registrationParameter()
        if (requestedRegistration != null) {
            if (!configuration.providers.containsKey(requestedRegistration)) {
                return notFound()
            }
            return redirect(uri: "${AUTHORIZATION_PATH_PREFIX}${requestedRegistration}")
        }
        if (configuration.providers.size() == 1) {
            return redirect(uri: "${AUTHORIZATION_PATH_PREFIX}${configuration.providers.keySet().iterator().next()}")
        }
        [providers: providerChoices(configuration)]
    }

    /**
     * Renders the sanitized authentication failure page.
     */
    @CompileDynamic
    def error() {
        final OidcConfiguration configuration = activeConfiguration(grailsApplication)
        if (configuration == null) {
            return notFound()
        }
        response.setHeader('Cache-Control', 'no-store')
        [reasonCode: sanitizeReasonCode(params.get('reason')), correlationId: resolveCorrelationId(params.get('correlationId'))]
    }

    /**
     * Answers 404 without any module-specific content.
     */
    @CompileDynamic
    private void notFound() {
        render(status: 404)
    }

    /**
     * Extracts the optional registration identifier. The value is used verbatim, so
     * anything that is not exactly a configured registration key (including
     * whitespace-padded variants) falls through to the unknown-registration 404.
     *
     * @return the raw registration identifier, or {@code null} when absent
     */
    @CompileDynamic
    private String registrationParameter() {
        final Object value = params.get('registrationId')
        if (!(value instanceof CharSequence)) {
            return null
        }
        final String registrationId = value.toString()
        registrationId.isEmpty() ? null : registrationId
    }

    /**
     * Resolves the active configuration, which exists only when the module passed
     * the explicit opt-in and startup validation.
     *
     * @param grailsApplication the running application
     * @return the validated configuration, or {@code null} while disabled
     */
    static OidcConfiguration activeConfiguration(final GrailsApplication grailsApplication) {
        if (grailsApplication == null) {
            return null
        }
        final ApplicationContext context = grailsApplication.mainContext
        if (context == null || !context.containsBean(OidcSecurityConfigurer.BEAN_CONFIGURATION)) {
            return null
        }
        final OidcConfiguration configuration =
                context.getBean(OidcSecurityConfigurer.BEAN_CONFIGURATION, OidcConfiguration)
        configuration.enabled ? configuration : null
    }

    /**
     * Maps a request parameter to one of the bounded reason codes; anything else
     * (missing, malformed, hostile) collapses to the default code.
     *
     * @param requestedReason the raw request parameter
     * @return a member of {@link #ERROR_REASON_CODES}
     */
    static String sanitizeReasonCode(final Object requestedReason) {
        if (requestedReason instanceof CharSequence) {
            final String reason = requestedReason.toString()
            if (ERROR_REASON_CODES.contains(reason)) {
                return reason
            }
        }
        DEFAULT_REASON_CODE
    }

    /**
     * Returns the correlation identifier only when it strictly matches the bounded
     * format; otherwise generates a fresh one so every rendered failure page keeps
     * a usable reference for the audit trail.
     *
     * @param requestedCorrelationId the raw request parameter
     * @return a validated or freshly generated correlation identifier
     */
    static String resolveCorrelationId(final Object requestedCorrelationId) {
        if (requestedCorrelationId instanceof CharSequence) {
            final String candidate = requestedCorrelationId.toString()
            if (CORRELATION_ID_PATTERN.matcher(candidate).matches()) {
                return candidate
            }
        }
        UUID.randomUUID().toString()
    }

    /**
     * Builds the display-name ordered provider selection for the chooser page.
     *
     * @param configuration the validated OIDC configuration
     * @return immutable choices ordered by display name then registration id
     */
    static List<Map<String, String>> providerChoices(final OidcConfiguration configuration) {
        final List<OidcProviderConfiguration> providers = new ArrayList<>(configuration.providers.values())
        providers.sort { OidcProviderConfiguration left, OidcProviderConfiguration right ->
            final int byDisplayName = left.displayName.toLowerCase(Locale.ROOT) <=> right.displayName.toLowerCase(Locale.ROOT)
            byDisplayName != 0 ? byDisplayName : (left.registrationId <=> right.registrationId)
        }
        final List<Map<String, String>> choices = new ArrayList<>(providers.size())
        for (OidcProviderConfiguration provider : providers) {
            choices.add([registrationId: provider.registrationId, displayName: provider.displayName])
        }
        Collections.unmodifiableList(choices)
    }
}
