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

import spock.lang.Specification

class OidcLocalPathSanitizerSpec extends Specification {
    def "accepts plain local paths and query strings"() {
        expect:
        OidcLocalPathSanitizer.sanitizeLocalPath(path, '') == path

        where:
        path << ['/project/list', '/project/list?view=tree', '/menu/home']
    }

    def "accepts context-scoped paths and the context root itself"() {
        expect:
        OidcLocalPathSanitizer.sanitizeLocalPath(path, '/rundeck') == path

        where:
        path << ['/rundeck', '/rundeck/project/list?x=1']
    }

    def "rejects unsafe redirect targets"() {
        expect:
        OidcLocalPathSanitizer.sanitizeLocalPath(path, context) == null

        where:
        path                          | context
        null                          | ''
        ''                            | ''
        'relative/path'               | ''
        'https://evil.example/x'      | ''
        'http://evil.example/x'       | ''
        '//evil.example/x'            | ''
        '/\\evil'                     | ''
        '/a\\b'                       | ''
        '/a%5Cb'                      | ''
        "/a\r\nb"                     | ''
        '/a%0d%0ab'                   | ''
        '/a%0A'                       | ''
        '/a%zz'                       | ''
        '/a/../b'                     | ''
        '/a/./b'                      | ''
        '/..'                         | ''
        '/other/x'                    | '/rundeck'
        'https://evil.example//x'     | '/rundeck'
    }
}
