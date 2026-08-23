// OIDC configuration for the root-context Rundeck instance of the E2E suite.
// Loaded by rundeckapp as rundeck-config.groovy (first property source).
// All values are synthetic test fixtures; nothing here is production material.
rundeck {
    security {
        oidc {
            enabled = true
            primaryAuthenticationMode = 'native_oidc'
            strictProduction = true
            canonicalBaseUrl = 'https://localhost:4443'
            requireMappedRole = true
            allowedClockSkewSeconds = 60
            authorizationRequestTtlSeconds = 300
            maximumOutstandingAuthorizationRequests = 8
            maximumAuthenticationAgeSeconds = 28800
            maxGroups = 64
            maxGroupLength = 128
            allowedRoles = ['rundeck-operator', 'rundeck-admin']
            breakGlass {
                enabled = false
            }
            audit {
                hmacKeyFile = '/home/rundeck/secrets/oidc-audit-hmac-key'
            }
            session {
                idleTimeoutMinutes = 30
                absoluteTimeoutHours = 8
                maximumSessions = 1
            }
            logout {
                rpInitiatedEnabled = true
                backChannelEnabled = true
                postLogoutRedirectUri = 'https://localhost:4443/user/loggedout'
                replayCacheTtlSeconds = 600
                replayCacheMaximumEntries = 10000
                maximumLogoutTokenAgeSeconds = 300
            }
            network {
                allowedProviderHosts = ['host.docker.internal']
            }
            providers {
                keycloak {
                    displayName = 'Keycloak'
                    issuerUri = 'https://host.docker.internal:8543/realms/rundeck-test'
                    clientId = 'rundeck-test'
                    clientAuthenticationMethod = 'client_secret_basic'
                    clientSecretFile = '/home/rundeck/secrets/oidc-client-secret-keycloak'
                    scopes = ['openid', 'profile', 'email']
                    displayNameClaim = 'preferred_username'
                    emailClaim = 'email'
                    groupsClaim = 'groups'
                    idTokenJwsAlgorithm = 'RS256'
                    logoutTokenJwsAlgorithm = 'RS256'
                    roleMappings.'/rundeck/operators' = 'rundeck-operator'
                    roleMappings.'/rundeck/admins' = 'rundeck-admin'
                }
                'keycloak-alt' {
                    displayName = 'Keycloak Alt'
                    issuerUri = 'https://host.docker.internal:8543/realms/rundeck-test'
                    clientId = 'rundeck-test-alt'
                    clientAuthenticationMethod = 'client_secret_basic'
                    clientSecretFile = '/home/rundeck/secrets/oidc-client-secret-keycloak-alt'
                    scopes = ['openid', 'profile', 'email']
                    displayNameClaim = 'preferred_username'
                    emailClaim = 'email'
                    groupsClaim = 'groups'
                    idTokenJwsAlgorithm = 'RS256'
                    logoutTokenJwsAlgorithm = 'RS256'
                    roleMappings.'/rundeck/operators' = 'rundeck-operator'
                    roleMappings.'/rundeck/admins' = 'rundeck-admin'
                }
            }
        }
    }
    sso {
        loginButton {
            enabled = true
            url = '/oidc/login'
            title = 'Entrar com SSO'
        }
    }
}
