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
import grails.web.mapping.UrlMappingEvaluator
import grails.web.mapping.UrlMappingsHolder
import org.grails.web.mapping.DefaultUrlMappingEvaluator
import org.grails.web.mapping.DefaultUrlMappingsHolder
import spock.lang.Specification

/**
 * Characterizes the complete set of URL mappings contributed by the OIDC module: the
 * mapping set must remain exactly the explicit login entry and the sanitized error
 * page, so no other route (in particular nothing under {@code /api/**}) can ever
 * start an OIDC interaction just by URL shape.
 */
class OidcUrlMappingsSpec extends Specification implements ControllerUnitTest<OidcLoginController> {

    UrlMappingsHolder mappingsHolder

    void setup() {
        final UrlMappingEvaluator evaluator = new DefaultUrlMappingEvaluator(applicationContext)
        mappingsHolder = new DefaultUrlMappingsHolder(evaluator.evaluateMappings(OidcUrlMappings.mappings))
    }

    void "module declares exactly the two explicit OIDC routes"() {
        expect:
        mappingsHolder.urlMappings.size() == 2
    }

    void "login entry maps with an optional registration identifier"() {
        expect:
        withMapping('/oidc/login') { mapping ->
            mapping.controllerName == 'oidcLogin'
            mapping.actionName == 'index'
        }
        withMapping('/oidc/login/keycloak') { mapping ->
            mapping.controllerName == 'oidcLogin'
            mapping.actionName == 'index'
        }
    }

    void "error page maps to the sanitized error action"() {
        expect:
        withMapping('/oidc/error') { mapping ->
            mapping.controllerName == 'oidcLogin'
            mapping.actionName == 'error'
        }
    }

    void "no other route is mapped by the module"() {
        expect:
        !mappingsHolder.match('/api/38/home/summary')
        !mappingsHolder.match('/api/38/system/info')
        !mappingsHolder.match('/user/login')
        !mappingsHolder.match('/menu/index')
        !mappingsHolder.match('/oauth2/authorization/keycloak')
        !mappingsHolder.match('/login/oauth2/code/keycloak')
        !mappingsHolder.match('/oidc/backchannel-logout')
        !mappingsHolder.match('/oidc/login/keycloak/extra/segment')
    }

    private boolean withMapping(final String uri, final Closure<?> assertions) {
        final def mapping = mappingsHolder.match(uri)
        assert mapping != null : "no mapping matches ${uri}"
        assertions.call(mapping)
        true
    }
}
