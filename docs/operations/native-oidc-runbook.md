# Native OIDC runbook

Reference for on-call. Configuration keys are documented in
[native-oidc-configuration.md](native-oidc-configuration.md); risks and accepted limitations in
[../security/native-oidc-threat-model.md](../security/native-oidc-threat-model.md).

First diagnostic step for every incident below: the audit logger `org.rundeck.oidc.audit` and
the `rundeck.oidc.*` metrics. A user-facing error page always carries a correlation ID that
matches the `correlation` field of a `login_failed` record.

## IdP unavailable

**Symptoms** — health reports `DEGRADED`; `rundeck.oidc.login{outcome=failure}` rises with
reason `provider_unavailable` or `invalid_token_response`; existing sessions keep working.

**Action** — the system is already failing closed and no restart is warranted; health is
deliberately excluded from liveness/readiness so Rundeck is not withdrawn. Confirm the IdP with
`curl -sS https://<issuer>/.well-known/openid-configuration`. If the outage will be long and
administrative access is required, follow *Break-glass* below.

**Do not** disable OIDC as a first response: that is a configuration change requiring a restart
and re-enables local authentication.

## JWKS rotation

**Symptoms** — `rundeck.oidc.jwks_refresh{outcome=error}` rises; logins fail with
`id_token_rejected`.

**Action** — a normal rotation is handled transparently: an unknown `kid` triggers a bounded
refresh. Persistent failure means the published JWKS no longer contains the signing key or the
JWKS host is not in `network.allowedProviderHosts`. Verify both; fix at the IdP, or update
`network.allowedProviderHosts` and restart.

## Wrong or missing role

**Symptoms** — user reaches the error page with `no_mapped_role`, or has fewer permissions than
expected. `rundeck.oidc.mapping.denied{reason}` identifies the cause.

**Action** — the reason distinguishes a hostile/oversized claim (`invalid_groups`,
`too_many_groups`, `invalid_group_name`) from a simple absence (`no_mapped_role`). Compare the
group emitted by the IdP with `providers.<id>.roleMappings`: matching is exact, with no case
folding, prefix or substring. For a Keycloak group mapper, confirm full-path output
(`/rundeck/operators`, not `operators`). Group membership changes take effect at the next login;
to apply immediately, revoke the session (see *Revoking access*).

**Never** widen `allowedRoles` to resolve an individual case.

## Invalid callback / login loop

**Symptoms** — `invalid_state` or `authorization_request_not_found` on the error page.

**Causes, in order of likelihood** — (1) the user took longer than
`authorizationRequestTtlSeconds`; (2) more than
`maximumOutstandingAuthorizationRequests` parallel login attempts; (3) the redirect URI
registered at the IdP differs from `{canonicalBaseUrl}/login/oauth2/code/{registrationId}`;
(4) a reverse proxy rewriting the callback path.

**Action** — for (1) and (2) instruct a single fresh login. For (3) and (4) compare the
registered URI with `canonicalBaseUrl` — the module never derives the callback from request
headers, so a proxy mismatch always shows up here.

## Revoking access

Ordered by immediacy:

1. **Back-channel logout** (when `logout.backChannelEnabled=true`) — ending the session at the
   IdP invalidates the Rundeck session; the next request is denied. With group removal this
   revokes access within five minutes.
2. **Session expiry** — remove the user's group and wait for `session.absoluteTimeoutHours`
   or `session.idleTimeoutMinutes`.
3. **Restart** — the session index is in-memory, so restarting `rundeckd` invalidates every OIDC
   session. This is disruptive and single-node only.

Removing the mapping in `roleMappings` requires a restart and affects every user of that group.

## Secret rotation

**Client secret** — create the new secret at the IdP, write it to OpenBao, let IaC replace
`/run/rundeck-secrets/oidc-client-secret` (root:rundeck, 0640), restart `rundeckd`, then revoke
the old secret at the IdP. The file is read only at startup, so no restart means no rotation.

**Audit HMAC key** — write the new key, move the current file to `audit.previousHmacKeyFile`,
restart. Dual-read keeps correlation with historical records verifiable. Remove the previous key
once retention no longer needs it. The audit key must never equal a client secret — startup
rejects that.

A validation failure after rotation names the offending key (`providers.<id>.clientSecretFile`,
`audit.hmacKeyFile`) and never prints content. The usual cause is file mode or ownership.

## Break-glass

Break-glass is not a primary mode. Enabling it restores the local realm provider and unblocks
`/j_security_check`.

Requirements while enabled: a fixed expiry, a restricted Ziti/bastion policy (never all Ziti
users), rate limiting, auditing, and credential rotation after use. Disable it and restart as
soon as the incident closes.

## Lockout

No one can log in and break-glass is disabled: the fastest safe path is to enable break-glass
through IaC and restart, then diagnose. If the failure is a startup validation error, the
application will not start at all — the message on stdout names the offending key; fix it in
configuration and restart.

## Rollback

Immediate triggers: an incorrect role grant, any authentication bypass, callback replay, OIDC
failure rate above 1% for 10 minutes, an API token regression, anomalous scheduler/job activity,
audit loss, or readiness above 10 minutes.

1. Disable OIDC (`rundeck.security.oidc.enabled=false`) and set the previous primary mode.
2. Restore the hardened proxy/pre-auth configuration.
3. Restart `rundeckd`.
4. Reinstall the previous package or OCI digest if the fork itself is suspect.
5. **Do not restore the database** — the fork makes no schema change.
6. Invalidate OIDC sessions (the restart in step 3 already does this).
7. Validate login, ACL, API token, scheduler, one controlled job, and the public/Ziti block.

## What never appears in logs

Secrets, authorization codes, tokens, cookies, `state`, `nonce`, verifiers, full claim sets and
raw group lists. Subject and session identifiers appear only as HMACs. If any of these appear in
plaintext, treat it as an incident: the material is compromised and the build gate that should
have caught it has failed.
