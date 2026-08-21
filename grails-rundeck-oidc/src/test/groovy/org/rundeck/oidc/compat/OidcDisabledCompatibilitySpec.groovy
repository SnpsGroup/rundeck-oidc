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

package org.rundeck.oidc.compat

import grails.core.GrailsApplication
import grails.spring.BeanBuilder
import org.grails.config.PropertySourcesConfig
import org.rundeck.oidc.RundeckOidcGrailsPlugin
import spock.lang.Specification

class OidcDisabledCompatibilitySpec extends Specification {

    def "does not enable native OIDC without explicit opt-in"() {
        expect:
        !RundeckOidcGrailsPlugin.isEnabled(null)
        !RundeckOidcGrailsPlugin.isEnabled(false)
        RundeckOidcGrailsPlugin.isEnabled(true)
    }

    def "defines no OIDC beans while the extension is disabled"() {
        given:
        RundeckOidcGrailsPlugin plugin = new RundeckOidcGrailsPlugin()
        plugin.grailsApplication = Stub(GrailsApplication) {
            getConfig() >> new PropertySourcesConfig([rundeck: [security: [oidc: [enabled: false]]]])
        }

        when:
        BeanBuilder beanBuilder = new BeanBuilder()
        beanBuilder.beans(plugin.doWithSpring())
        def context = beanBuilder.createApplicationContext()

        then:
        !context.containsBean('rundeckOidcConfiguration')
        !context.containsBean('oidcAuthenticationProvider')
        !context.containsBean('oidcAuthorizationRequestRedirectFilter')
        !context.containsBean('oidcLoginAuthenticationFilter')
        !context.containsBean('oidcLocalAuthenticationBlockFilter')

        cleanup:
        context?.close()
    }
}
