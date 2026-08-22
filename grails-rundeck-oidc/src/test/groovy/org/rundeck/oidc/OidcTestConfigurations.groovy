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

import groovy.transform.CompileStatic
import org.rundeck.oidc.config.OidcConfiguration

import java.nio.file.Files
import java.nio.file.Path

/**
 * Shared fixture builder for valid native OIDC configurations in unit tests.
 */
@CompileStatic
final class OidcTestConfigurations {

    private OidcTestConfigurations() {}

    /**
     * Builds a valid, enabled single-provider configuration; overrides are shallow-merged over
     * the base values (top-level keys only).
     *
     * @param overrides top-level configuration keys replacing the defaults
     * @return validated configuration snapshot
     */
    static OidcConfiguration enabledConfiguration(final Map<String, Object> overrides = [:]) {
        final Path secretFile = Files.createTempFile('oidc-test-secret', '.bin')
        secretFile.toFile().deleteOnExit()
        Files.writeString(secretFile, 'test-secret\n')
        final Map<String, Object> values = [
                enabled: true,
                primaryAuthenticationMode: 'native_oidc',
                canonicalBaseUrl: 'https://ops.snpsgroup.com',
                allowedRoles: ['rundeck-operator'],
                audit: [hmacKeyFile: auditKeyFile().toString()],
                network: [allowedProviderHosts: ['auth.snpsgroup.com']],
                providers: [
                        keycloak: [
                                displayName: 'Keycloak',
                                issuerUri: 'https://auth.snpsgroup.com/realms/platform',
                                clientId: 'rundeck-ops',
                                clientSecretFile: secretFile.toString(),
                                scopes: ['openid', 'profile'],
                                roleMappings: ['/rundeck/operators': 'rundeck-operator'],
                        ]
                ],
        ]
        values.putAll(overrides)
        OidcConfiguration.from(values, false, false, true)
    }

    /**
     * Creates a disposable audit HMAC key file distinct from any client secret fixture.
     *
     * @return the path of the freshly created key file
     */
    static Path auditKeyFile() {
        final Path keyFile = Files.createTempFile('oidc-test-audit-key', '.bin')
        keyFile.toFile().deleteOnExit()
        Files.writeString(keyFile, 'test-audit-hmac-key\n')
        return keyFile
    }
}
