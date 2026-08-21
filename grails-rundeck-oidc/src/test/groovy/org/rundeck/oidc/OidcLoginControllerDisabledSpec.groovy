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

import grails.testing.web.controllers.ControllerUnitTest
import spock.lang.Specification

/**
 * Disabled-mode compatibility for the OIDC user-facing routes: without the runtime
 * configuration bean every action answers 404 and no model, view or redirect is
 * produced, so the module never surfaces on the application while turned off.
 */
class OidcLoginControllerDisabledSpec extends Specification implements ControllerUnitTest<OidcLoginController> {

    void "login entry answers 404 while the extension is disabled"() {
        when:
        controller.index()

        then:
        response.status == 404
        response.redirectedUrl == null
        model.isEmpty()
    }

    void "error page answers 404 while the extension is disabled"() {
        when:
        params.reason = 'no_mapped_role'
        controller.error()

        then:
        response.status == 404
        model.isEmpty()
    }
}
