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

import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermission

/**
 * Validates a client-secret file reference without reading or retaining the secret value.
 */
@CompileStatic
final class OidcClientSecretFileValidator {
    /**
     * Requires a regular, non-symlink secret file and permits only owner read/write plus optional group read on POSIX filesystems.
     *
     * @param rawPath configured secret file path
     * @param propertyName configuration property used in the diagnostic
     */
    void validate(final String rawPath, final String propertyName) {
        try {
            final Path path = Path.of(rawPath)
            if (Files.isSymbolicLink(path)) {
                throw new OidcConfigurationException("${propertyName} must not be a symbolic link")
            }
            final BasicFileAttributes attributes = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
            if (!attributes.isRegularFile()) {
                throw new OidcConfigurationException("${propertyName} must reference a regular file")
            }
            if (!Files.isReadable(path)) {
                throw new OidcConfigurationException("${propertyName} must reference a readable regular file")
            }
            if (Files.getFileStore(path).supportsFileAttributeView(PosixFileAttributeView.class)) {
                final Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS)
                if (permissions.any { PosixFilePermission permission ->
                    permission == PosixFilePermission.GROUP_WRITE
                            || permission == PosixFilePermission.GROUP_EXECUTE
                            || permission.name().startsWith('OTHERS_')
                }) {
                    throw new OidcConfigurationException("${propertyName} must not grant group write/execute or world permissions")
                }
            }
        } catch (OidcConfigurationException exception) {
            throw exception
        } catch (IOException | SecurityException exception) {
            throw new OidcConfigurationException("${propertyName} must reference a readable regular file")
        }
    }
}
