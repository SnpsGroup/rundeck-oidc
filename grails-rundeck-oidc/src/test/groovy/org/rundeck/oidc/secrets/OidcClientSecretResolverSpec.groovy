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

package org.rundeck.oidc.secrets

import org.rundeck.oidc.config.OidcConfigurationException
import spock.lang.Specification
import spock.lang.TempDir

import java.nio.file.Files
import java.nio.file.Path

class OidcClientSecretResolverSpec extends Specification {
    @TempDir
    Path temporaryDirectory

    def "removes only one trailing newline from a secret"() {
        given:
        Path secretFile = writeSecret('client-secret', '  secret value  \r\n')
        OidcClientSecretResolver resolver = new OidcClientSecretResolver(1024)

        expect:
        resolver.resolve(secretFile) == '  secret value  '
    }

    def "rejects an empty secret without exposing its contents"() {
        given:
        Path secretFile = writeSecret('empty-secret', '')
        OidcClientSecretResolver resolver = new OidcClientSecretResolver(1024)

        when:
        resolver.resolve(secretFile)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('must not be empty')
        !exception.message.contains('empty-secret')
    }

    def "rejects oversized secrets without exposing their contents"() {
        given:
        String secret = 'very-sensitive-client-secret'
        Path secretFile = writeSecret('large-secret', secret)
        OidcClientSecretResolver resolver = new OidcClientSecretResolver(8)

        when:
        resolver.resolve(secretFile)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('maximum size')
        !exception.message.contains(secret)
    }

    def "rejects a directory"() {
        given:
        OidcClientSecretResolver resolver = new OidcClientSecretResolver(1024)

        when:
        resolver.resolve(temporaryDirectory)

        then:
        OidcConfigurationException exception = thrown()
        exception.message.contains('regular file')
    }

    private Path writeSecret(final String name, final String content) {
        Path path = temporaryDirectory.resolve(name)
        Files.writeString(path, content)
        path
    }
}
