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

package org.rundeck.oidc.config

import groovy.transform.CompileStatic
import org.springframework.beans.factory.FactoryBean

/**
 * Exposes the already validated immutable configuration snapshot as a Spring singleton.
 */
@CompileStatic
final class OidcConfigurationFactoryBean implements FactoryBean<OidcConfiguration> {
    OidcConfiguration configuration

    @Override
    OidcConfiguration getObject() {
        configuration
    }

    @Override
    Class<?> getObjectType() {
        OidcConfiguration
    }

    @Override
    boolean isSingleton() {
        true
    }
}
