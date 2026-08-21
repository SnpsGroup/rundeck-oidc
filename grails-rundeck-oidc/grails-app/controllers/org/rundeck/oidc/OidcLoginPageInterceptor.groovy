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

/**
 * Feeds the upstream SSO hook on the core login page: while native OIDC is active
 * the request attribute {@code showSSOButton} is set for {@code user/login} only,
 * which combined with the deployment configuration {@code rundeck.sso.loginButton.*}
 * renders the existing login button. While the module is disabled the interceptor is
 * a no-op, leaving the upstream login page byte-identical.
 *
 * <p>Interceptor artefact: the Grails compile-time transform injects the interceptor
 * behaviour; {@code grailsApplication} is autowired by type.</p>
 */
class OidcLoginPageInterceptor {

    GrailsApplication grailsApplication

    OidcLoginPageInterceptor() {
        match(controller: 'user', action: 'login')
    }

    /**
     * Flags the login page for the SSO button whenever the OIDC runtime is active.
     *
     * @return always {@code true}; the request always proceeds
     */
    boolean before() {
        if (OidcLoginController.activeConfiguration(grailsApplication) != null) {
            request.setAttribute(OidcLoginController.SHOW_SSO_BUTTON_ATTRIBUTE, Boolean.TRUE)
        }
        true
    }
}
