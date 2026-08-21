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

import groovy.transform.CompileStatic
import org.rundeck.oidc.config.OidcClientSecretFileValidator
import org.rundeck.oidc.config.OidcConfigurationException

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

/**
 * Reads a bounded client secret from an approved file without logging or retaining the file contents.
 */
@CompileStatic
final class OidcClientSecretResolver {
    static final int DEFAULT_MAXIMUM_SECRET_BYTES = 4096
    private static final String SECRET_FILE_PROPERTY = 'OIDC client secret file'

    private final int maximumSecretBytes
    private final OidcClientSecretFileValidator secretFileValidator

    OidcClientSecretResolver(final int maximumSecretBytes = DEFAULT_MAXIMUM_SECRET_BYTES) {
        this(maximumSecretBytes, new OidcClientSecretFileValidator())
    }

    OidcClientSecretResolver(
            final int maximumSecretBytes,
            final OidcClientSecretFileValidator secretFileValidator
    ) {
        if (maximumSecretBytes < 1) {
            throw new IllegalArgumentException('maximumSecretBytes must be positive')
        }
        this.maximumSecretBytes = maximumSecretBytes
        this.secretFileValidator = secretFileValidator
    }

    /**
     * Reads the secret and removes one terminal LF or CRLF only; leading, trailing, and internal whitespace is retained.
     *
     * @param secretFile approved path to the client secret file
     * @return the client secret
     * @throws OidcConfigurationException when the file is unsafe, empty, unreadable, or too large
     */
    String resolve(final Path secretFile) {
        if (secretFile == null) {
            throw new OidcConfigurationException("${SECRET_FILE_PROPERTY} is required")
        }
        secretFileValidator.validate(secretFile.toString(), SECRET_FILE_PROPERTY)
        try {
            if (Files.size(secretFile) > maximumSecretBytes) {
                throw new OidcConfigurationException("${SECRET_FILE_PROPERTY} exceeds the maximum size")
            }
            final byte[] bytes = Files.readAllBytes(secretFile)
            final String secret = removeTerminalLineEnding(new String(bytes, StandardCharsets.UTF_8))
            if (secret.isEmpty()) {
                throw new OidcConfigurationException("${SECRET_FILE_PROPERTY} must not be empty")
            }
            return secret
        } catch (OidcConfigurationException exception) {
            throw exception
        } catch (IOException | SecurityException exception) {
            throw new OidcConfigurationException("${SECRET_FILE_PROPERTY} could not be read")
        }
    }

    private static String removeTerminalLineEnding(final String value) {
        if (value.endsWith('\r\n')) {
            return value.substring(0, value.length() - 2)
        }
        if (value.endsWith('\n')) {
            return value.substring(0, value.length() - 1)
        }
        value
    }
}
