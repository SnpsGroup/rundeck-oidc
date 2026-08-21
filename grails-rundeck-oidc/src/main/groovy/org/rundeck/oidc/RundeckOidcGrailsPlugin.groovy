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

import grails.plugins.Plugin
import grails.util.Environment
import groovy.transform.CompileDynamic
import groovy.transform.CompileStatic
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.config.OidcConfigurationFactoryBean
import org.rundeck.oidc.config.OidcConfigurationValidator

import java.util.Collections

/**
 * Loads the native OIDC extension only after an explicit configuration opt-in.
 */
@CompileStatic
class RundeckOidcGrailsPlugin extends Plugin {
    static final String ENABLED_PROPERTY = 'rundeck.security.oidc.enabled'

    /**
     * Determines whether the OIDC extension may register its runtime components.
     *
     * @param oidcEnabled the configured OIDC feature value
     * @return {@code true} only for an explicit enabled value
     */
    static boolean isEnabled(final Boolean oidcEnabled) {
        Boolean.TRUE == oidcEnabled
    }

    /**
     * Keeps the plugin inert while native OIDC is disabled.
     *
     * Dynamic compilation is limited to Grails' runtime Spring DSL.
     *
     * @return the Grails Spring configuration closure
     */
    @CompileDynamic
    Closure doWithSpring() {
        { ->
            final Boolean oidcEnabled = application.config.getProperty(ENABLED_PROPERTY, Boolean.class, false)
            if (!isEnabled(oidcEnabled)) {
                return
            }

            final Map<String, ?> oidcProperties = application.config.rundeck?.security?.oidc instanceof Map
                    ? (Map<String, ?>) application.config.rundeck.security.oidc
                    : Collections.<String, Object>emptyMap()
            final boolean preauthenticatedEnabled = application.config.getProperty(
                    'rundeck.security.authorization.preauthenticated.enabled',
                    Boolean.class,
                    false
            )
            final boolean jaasEnabled = application.config.getProperty('rundeck.useJaas', Boolean.class, false)
            final OidcConfiguration validatedConfiguration = OidcConfiguration.from(
                    oidcProperties,
                    preauthenticatedEnabled,
                    jaasEnabled,
                    Environment.current != Environment.TEST
            )
            new OidcConfigurationValidator().validate(validatedConfiguration)
            rundeckOidcConfiguration(OidcConfigurationFactoryBean) {
                configuration = validatedConfiguration
            }
        }
    }
}
