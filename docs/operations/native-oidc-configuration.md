# Native OIDC configuration reference

The extension is disabled by default. Every value below is bound once at startup into an
immutable configuration object; invalid configuration prevents the application from starting.
No secret value is ever read from configuration properties — only from files.

## Global keys

All keys live under `rundeck.security.oidc`.

| Key | Type | Default | Notes |
|---|---|---|---|
| `enabled` | boolean | `false` | Master switch. When false the module registers no bean, filter or route. |
| `primaryAuthenticationMode` | enum | `local_realm` | One of `native_oidc`, `proxy_preauth`, `jaas`, `local_realm`. Must be `native_oidc` when `enabled=true`. |
| `strictProduction` | boolean | `true` | Turns high-severity production warnings into startup failures. |
| `canonicalBaseUrl` | URI | `https://ops.snpsgroup.com` | The only origin used to build callback and post-logout URIs. Received `Host`/`X-Forwarded-*` headers are never trusted. |
| `requireMappedRole` | boolean | `true` | Denies login before session creation when no configured role maps. |
| `allowedClockSkewSeconds` | int | `60` | Applied to `exp`, `nbf`, `iat` and `auth_time`. |
| `authorizationRequestTtlSeconds` | int | `300` | Lifetime of a pending authorization request. |
| `maximumOutstandingAuthorizationRequests` | int | `4` | Pending requests per session; saturation fails closed. |
| `maximumAuthenticationAgeSeconds` | int | `28800` | Drives `max_age` and the `auth_time` ceiling. |
| `maxGroups` | int | `64` | Group claim entries above this count are denied. |
| `maxGroupLength` | int | `128` | Group name length above this is denied. |
| `allowedRoles` | list | `[rundeck-operator, rundeck-admin]` | Roles a mapping may produce. Must not be empty when `requireMappedRole=true`. |
| `breakGlass.enabled` | boolean | `false` | When false the local realm provider is omitted and `/j_security_check` is blocked. |
| `audit.hmacKeyFile` | path | `/run/rundeck-secrets/oidc-audit-hmac-key` | Required when enabled. Must be a distinct secret from every client secret. |
| `audit.previousHmacKeyFile` | path | unset | Optional dual-read during key rotation; must differ from the current key. |
| `session.idleTimeoutMinutes` | int | `30` | Container idle timeout applied after login. |
| `session.absoluteTimeoutHours` | int | `8` | Hard session lifetime, enforced by a dedicated filter. |
| `session.maximumSessions` | int | `1` | Concurrent sessions per principal; the oldest is evicted. |
| `logout.rpInitiatedEnabled` | boolean | `true` | Redirects to the discovered `end_session_endpoint` after local logout. |
| `logout.backChannelEnabled` | boolean | `false` | Exposes `/oidc/backchannel-logout/{registrationId}`. |
| `logout.postLogoutRedirectUri` | URI | `https://ops.snpsgroup.com/user/loggedout` | Must stay on the `canonicalBaseUrl` origin. |
| `logout.replayCacheTtlSeconds` | int | `600` | Logout-token `jti` retention. |
| `logout.replayCacheMaximumEntries` | int | `10000` | Bounded; saturation fails closed. |
| `logout.maximumLogoutTokenAgeSeconds` | int | `300` | Maximum accepted `iat` age. |
| `network.allowedProviderHosts` | list | `[auth.snpsgroup.com]` | Every discovered endpoint must resolve to one of these hosts. Must not be empty in production. |
| `providers` | map | `{}` | Keyed by registration ID. |

## Per-provider keys

Under `rundeck.security.oidc.providers.<registrationId>`. The registration ID must match
`^[a-z0-9][a-z0-9-]{0,31}$`.

| Key | Type | Notes |
|---|---|---|
| `displayName` | string | Shown on the chooser when more than one provider is enabled; ordering is by display name then registration ID. |
| `issuerUri` | URI | HTTPS outside test; its host must be in `network.allowedProviderHosts`. Discovery is performed from it. |
| `clientId` | string | Must appear in `aud`; `azp`, when present, must equal it. |
| `clientAuthenticationMethod` | string | Must be `client_secret_basic`. |
| `clientSecretFile` | path | Regular file, not a symlink, owner-permitted, no world permissions. |
| `scopes` | list | Must include `openid`. |
| `displayNameClaim` | string | Display attribute only; never an identity key. |
| `emailClaim` | string | Display attribute only; never an identity key. |
| `groupsClaim` | string | Must yield an array of strings; any other shape is denied. |
| `idTokenJwsAlgorithm` | string | Must be `RS256`. |
| `logoutTokenJwsAlgorithm` | string | Must be `RS256`. |
| `requiredAcr` | list | When non-empty, the token `acr` must match one entry exactly. |
| `requiredAmr` | list | All configured values must be present in `amr`. |
| `roleMappings` | map | Exact `group -> role` mapping. No regex, glob, substring or case folding. Must not be empty when `requireMappedRole=true`. |

## Example external configuration

Secrets are file paths only; nothing below contains credential material.

```yaml
rundeck:
  security:
    oidc:
      enabled: true
      primaryAuthenticationMode: native_oidc
      canonicalBaseUrl: https://ops.snpsgroup.com
      network:
        allowedProviderHosts: [auth.snpsgroup.com]
      audit:
        hmacKeyFile: /run/rundeck-secrets/oidc-audit-hmac-key
      providers:
        keycloak:
          displayName: Keycloak
          issuerUri: https://auth.snpsgroup.com/realms/platform
          clientId: rundeck-ops
          clientAuthenticationMethod: client_secret_basic
          clientSecretFile: /run/rundeck-secrets/oidc-client-secret
          scopes: [openid, profile, email, groups]
          displayNameClaim: preferred_username
          emailClaim: email
          groupsClaim: groups
          idTokenJwsAlgorithm: RS256
          logoutTokenJwsAlgorithm: RS256
          roleMappings:
            /rundeck/operators: rundeck-operator
            /rundeck/admins: rundeck-admin

  sso:
    loginButton:
      enabled: true
      url: /oidc/login
      title: Entrar com SSO
  login:
    localLogin:
      enabled: false

server:
  servlet:
    session:
      cookie:
        secure: true
        http-only: true
        same-site: Lax
```

`server.servlet.session.cookie.secure` must be set at deploy time: `SessionCookieConfig` is
immutable after startup, so the module cannot enforce it at runtime.

## Secret files

Both the client secret and the audit HMAC key are read once at startup from files supplied by
IaC from OpenBao, written to `/run/rundeck-secrets/` (tmpfs) as `root:rundeck` with mode `0640`.
The reader rejects a symlink, a directory, an empty file, an oversized file and any file with
world permissions, and only strips a trailing newline. Error messages never include content.

## Startup validation errors

The application fails to start with `OidcConfigurationException` when any of the following
holds. The message text is stable and safe to alert on.

**Mode conflicts**

- `enabled OIDC requires primaryAuthenticationMode=native_oidc`
- `native OIDC cannot be combined with pre-authentication`
- `native OIDC cannot be combined with JAAS`

**Provider identity and policy**

- `enabled OIDC requires at least one enabled provider`
- `provider registration ID '<id>' is invalid`
- `providers.<id>.clientAuthenticationMethod must be client_secret_basic`
- `providers.<id> token algorithms must be RS256`
- `providers.<id>.scopes must include openid`
- `providers.<id>.issuerUri host is not allowed`

**Role mapping**

- `allowedRoles must not be empty when requireMappedRole is enabled`
- `providers.<id>.roleMappings must not be empty when requireMappedRole is enabled`
- `providers.<id>.roleMappings must not contain control characters`
- `providers.<id>.roleMappings role '<role>' is not allowed`

**Network, URIs and limits**

- `network.allowedProviderHosts must not be empty in production`
- `<name> must be an absolute URI`
- `<name> must use HTTPS`
- `<name> must be between <min> and <max>`
- `<name> must not be blank`
- `logout.postLogoutRedirectUri must stay on the canonicalBaseUrl origin`

**Audit key**

- `audit.hmacKeyFile must be a distinct secret from the provider client secret`
- `audit.previousHmacKeyFile must differ from audit.hmacKeyFile`

Secret file policy violations are reported against the offending key name
(`providers.<id>.clientSecretFile`, `audit.hmacKeyFile`, `audit.previousHmacKeyFile`) and never
include file content.

## HTTP surface

| Path | Condition |
|---|---|
| `/oidc/login[/{registrationId}]` | Always when enabled. One provider redirects immediately; several render the chooser. Unknown ID returns 404. |
| `/oidc/error` | Always when enabled. Renders only a bounded reason code and a correlation ID. |
| `/oauth2/authorization/{registrationId}` | Enabled registrations only. |
| `/login/oauth2/code/{registrationId}` | Matched by exact paths of enabled registrations; anything else is 404 before the login filter. |
| `/oidc/backchannel-logout/{registrationId}` | Only when `logout.backChannelEnabled=true`. POST only; other methods return 405. |

Nothing under `/api/**` is mapped, so no API request can start an OIDC interaction. API
failures keep returning JSON 401/403.

## Error page reason codes

The error page renders only these values, plus `unknown` as fallback:

`invalid_state`, `invalid_nonce`, `id_token_rejected`, `provider_unavailable`, `access_denied`,
`no_mapped_role`.

They derive from Spring Security's bounded OAuth2 error codes
(`invalid_state_parameter`, `invalid_nonce`, `invalid_id_token`, `invalid_token_response`,
`authorization_request_not_found`, `invalid_request`, `client_registration_not_found`,
`access_denied`) and from the module's user-service denial reasons (`unknown_registration`,
`missing_subject`, `missing_issuer`, `invalid_groups`, `too_many_groups`, `invalid_group_name`,
`no_mapped_role`). Claims, issuer, code, state, token and stack traces are never rendered.

## Observability

**Audit** — single-line records on the dedicated logger `org.rundeck.oidc.audit`, with events
`login_started`, `login_succeeded`, `login_failed`, `role_mapping_denied`, `local_logout`,
`rp_logout`, `backchannel_logout`, `session_expired`. Fields are limited to timestamp,
correlation ID, outcome, reason code, provider alias, HMAC-protected subject, mapped roles and
HMAC-protected session ID. Subject and session identifiers are HMAC-SHA256 keyed by
`audit.hmacKeyFile`; during rotation `audit.previousHmacKeyFile` allows constant-time dual-read
verification.

**Metrics** — `rundeck.oidc.login{outcome,reason}`, `rundeck.oidc.mapping.denied{reason}`,
`rundeck.oidc.logout{mode,outcome}`, `rundeck.oidc.jwks_refresh{outcome}`,
`rundeck.oidc.token.exchange.latency`, `rundeck.oidc.active.sessions`. Every tag value passes an
allow-list and falls back to `unknown`. User, subject and group are never labels.

**Health** — the indicator probes each provider's JWKS endpoint with a 2 s connect/read timeout,
caches the result for 30 s and reads at most 1 KB. It reports `UP` or the custom `DEGRADED`
status, never `DOWN` or `OUT_OF_SERVICE`. Do not include it in liveness or readiness groups: an
IdP outage must not restart or withdraw Rundeck.
