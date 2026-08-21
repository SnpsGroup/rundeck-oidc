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

package org.rundeck.oidc.security

import groovy.transform.CompileStatic
import org.rundeck.oidc.config.OidcConfiguration
import org.rundeck.oidc.secrets.OidcClientSecretResolver
import org.springframework.beans.factory.FactoryBean
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository

import java.util.function.Function

/**
 * Builds the in-memory registration repository at startup so provider discovery and secret
 * resolution fail fast during context initialization instead of at the first login.
 */
@CompileStatic
final class OidcClientRegistrationRepositoryFactoryBean
        implements FactoryBean<InMemoryClientRegistrationRepository> {

    OidcConfiguration configuration
    OidcClientSecretResolver clientSecretResolver

    /**
     * Optional discovery override; production uses {@link org.springframework.security.oauth2.client.registration.ClientRegistrations}.
     */
    Function<String, ClientRegistration.Builder> discovery

    @Override
    InMemoryClientRegistrationRepository getObject() {
        Objects.requireNonNull(configuration, 'configuration')
        Objects.requireNonNull(clientSecretResolver, 'clientSecretResolver')
        final OidcClientRegistrationFactory factory = discovery != null
                ? new OidcClientRegistrationFactory(clientSecretResolver, discovery)
                : new OidcClientRegistrationFactory(clientSecretResolver)
        final Map<String, ClientRegistration> registrations = factory.createRegistrations(configuration)
        new InMemoryClientRegistrationRepository(new ArrayList<>(registrations.values()))
    }

    @Override
    Class<?> getObjectType() {
        InMemoryClientRegistrationRepository
    }

    @Override
    boolean isSingleton() {
        true
    }
}
