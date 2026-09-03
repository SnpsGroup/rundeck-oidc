# Native OIDC threat model

Scope: the `grails-rundeck-oidc` module and its five composition points in the Rundeck core.
Out of scope: Rundeck authorization (ACL), API tokens, job execution and the Ziti overlay,
none of which the extension changes.

## Trust boundaries

1. **Browser to Rundeck** — untrusted input. Every request parameter, header and cookie is
   attacker-controlled.
2. **Rundeck to IdP** — authenticated TLS to a pinned set of hosts. Discovery output is
   validated before use, so a compromised discovery document cannot redirect the client.
3. **IdP to Rundeck (back-channel)** — unauthenticated inbound POST. Trust is established only
   by JWS verification against the discovered JWKS.
4. **IaC to Rundeck** — secrets arrive as root-owned files on tmpfs, never as configuration
   values, process arguments or environment variables.

## Assets

Session cookies, the OIDC client secret, the audit HMAC key, mapped Rundeck roles, and the
identity binding `(issuer, sub)` that determines what a user can do.

## Threats and controls

| # | Threat | Control | Verified by |
|---|---|---|---|
| T-01 | Authorization code interception or injection | Authorization Code Flow with PKCE S256; the verifier never leaves the server | Protocol suite: corrupted PKCE, code replay |
| T-02 | CSRF on the login callback | Random 256-bit `state`, bound to the session, consumed atomically once | `invalid_state` on tampered/replayed state |
| T-03 | ID token replay across sessions | Random 256-bit `nonce`, stored hashed and compared by the standard validator | Nonce-swap test |
| T-04 | Forged or re-signed ID token | Fixed `RS256`; `alg` compared to configuration; `none` and HS\* rejected; token-supplied `jku`/`x5u` rejected | Forged signature, unknown key, HS256 tests |
| T-05 | Token from another issuer or audience | `iss` compared as a string; `aud` must contain the client ID; `azp`, when present, must equal it | Wrong iss/aud/azp tests |
| T-06 | Expired or not-yet-valid token | `exp`, `nbf`, `iat` with configured skew; `auth_time` bounded when a maximum age is set | Hostile time-claim tests |
| T-07 | Poisoned discovery document | Every discovered endpoint must be HTTPS and resolve to `network.allowedProviderHosts`; validated at both the registration and the request layers | Poisoned-discovery tests |
| T-08 | Host header or `X-Forwarded-*` poisoning | Callback and post-logout URIs are built from `canonicalBaseUrl` only | E2E forged-header journey |
| T-09 | Open redirect through the saved request | The saved target is rebuilt as canonical base plus a sanitized local path; scheme, `//host`, backslash, CR/LF, dot-segments and URL-encoded variants are rejected | Sanitizer specs, `//evil` E2E journey |
| T-10 | Privilege escalation through the group claim | Exact `group -> role` map, double allow-list, deny by default; scalar/object/mixed/oversized claims denied | Hostile-claim specs |
| T-11 | Leaked provider authorities | `SCOPE_*`, `OIDC_USER`, `OAUTH2_USER` and unmapped groups are stripped before the principal is built | User-service specs |
| T-12 | Identity collision between providers | Principal is `oidc:<base64url(SHA-256(issuer‖0x00‖sub))>`; email and username are display-only | Two-issuer same-`sub` test |
| T-13 | Session fixation | Session ID rotates through the composed authentication strategy before the principal is stored | Session strategy specs |
| T-14 | Stolen session outliving revocation | Idle timeout, absolute lifetime, one concurrent session by default, back-channel invalidation by `sid`/`sub` | Revocation E2E journey |
| T-15 | Forged or replayed logout token | Full JWS validation, `events` claim required, `iat` bounded, `nonce` forbidden, `jti` inserted atomically into a bounded replay cache before invalidation | Back-channel negative specs |
| T-16 | Logout CSRF | **Accepted risk.** `GET /user/logout` is preserved to avoid changing core GSP/Vue. An external site can end a session but cannot obtain access or act authenticated. Moving to POST is a separate core change. | Documented in `OidcLogoutSuccessHandler` |
| T-17 | Credential leakage into logs or artifacts | Audit fields are allow-listed and HMAC-protected; a build gate scans test logs for JWT, bearer and credential shapes; Gitleaks scans history | `scanTestLogs`, CI gitleaks job |
| T-18 | Token persistence widening the blast radius | No access or refresh token is stored; the authorized-client repository discards on save; no migration or DB write | Session-inspection integration test |
| T-19 | Local password bypass while OIDC is primary | With break-glass disabled the realm provider is omitted and `/j_security_check` is blocked — hiding the form is not the control | Block-filter specs |
| T-20 | Secret file tampering | Regular-file, symlink, ownership and world-permission checks at startup; audit key must differ from every client secret | Secret resolver specs |
| T-21 | IdP outage cascading into an outage of Rundeck | Health reports `DEGRADED`, never `DOWN`; excluded from liveness/readiness; existing sessions untouched, new logins fail closed | Health indicator specs |
| T-22 | Supply-chain substitution | Actions pinned by commit SHA, images by digest, `gradle/verification-metadata.xml` checksums, single build promoted by digest, Sigstore signatures and provenance | `release-fork.yml` |

## Accepted limitations

- **Single node.** The session index and the logout replay cache are in-memory. HA requires
  sticky sessions and, before support, tested shared storage. Redis is not introduced for this
  release.
- **Logout CSRF (T-16)** as described above.
- **No bearer resource server.** Keycloak access tokens are rejected on `/api/**`; Rundeck API
  tokens are unchanged.
- **No reproducible builds.** Upstream embeds timestamps and does not normalise every archive.
- **`jwks_refresh` asymmetry.** Back-channel refreshes are counted exactly; on the ID-token path
  Spring's decoder factory is opaque, so only retrieval failures increment `outcome=error`.

## Residual risk owners

A compromised IdP can mint valid tokens for any subject, and therefore any mapped role. The
controls above bound blast radius (exact role mapping, deny by default, bounded session
lifetime, revocation) but do not eliminate it. IdP compromise is handled by the runbook, not by
the extension.
