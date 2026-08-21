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

/**
 * The complete and only URL surface contributed by the OIDC module: the login entry
 * with its optional registration identifier and the sanitized error page. Every
 * other path (including anything under {@code /api/**}) keeps resolving through the
 * host application mappings, so no route can start an OIDC interaction implicitly.
 */
class OidcUrlMappings {

    static mappings = {
        name oidcLoginEntry: "/oidc/login/$registrationId?"(controller: 'oidcLogin', action: 'index')
        name oidcErrorPage: "/oidc/error"(controller: 'oidcLogin', action: 'error')
    }
}
