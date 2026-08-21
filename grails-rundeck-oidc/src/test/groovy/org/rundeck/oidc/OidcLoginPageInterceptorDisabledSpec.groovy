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

import grails.testing.web.interceptor.InterceptorUnitTest
import spock.lang.Specification

/**
 * Disabled-mode compatibility of {@code OidcLoginPageInterceptor}: without the OIDC
 * runtime configuration bean the core login page request is never flagged, so the
 * upstream SSO hook stays invisible and the login page is byte-identical to upstream.
 */
class OidcLoginPageInterceptorDisabledSpec extends Specification
        implements InterceptorUnitTest<OidcLoginPageInterceptor> {

    void setup() {
        interceptor.grailsApplication = grailsApplication
    }

    void "leaves the login page untouched while the extension is disabled"() {
        when:
        withRequest(controller: 'user', action: 'login')
        boolean proceed = interceptor.before()

        then:
        proceed
        request.getAttribute(OidcLoginController.SHOW_SSO_BUTTON_ATTRIBUTE) == null
    }

    void "leaves the login page untouched without the runtime configuration bean"() {
        when:
        withRequest(controller: 'user', action: 'login')
        boolean proceed = interceptor.before()

        then:
        proceed
        request.getAttribute(OidcLoginController.SHOW_SSO_BUTTON_ATTRIBUTE) == null
    }
}
