# Rundeck OIDC Fork Custody

This repository is the SnpsGroup-maintained fork of Rundeck OSS for the native OIDC extension. It is not an official Rundeck distribution.

## Upstream and ownership

- Fork: `https://github.com/SnpsGroup/rundeck-oidc`
- Upstream: `https://github.com/rundeck/rundeck`
- Maintained branch: `adaptive/oidc/6.1.x`
- Upstream baseline: `v6.1.0` (`660dce23aca2697e16e4590c5d84e3f70c5a2632`)
- Code owners: `@SnpsGroup/adaptive-external-developres`

The `upstream` Git remote is fetch-only. All changes are pushed to `origin` only. Updates must start from a tagged upstream release and apply the OIDC commit series with `git cherry-pick -x`; do not merge `upstream/main` continuously.

## Security boundary

- Never commit OpenID Connect client secrets, audit HMAC keys, tokens, browser cookies, authorization codes, or test credentials.
- Production secrets belong in OpenBao and are injected through root-owned files by IaC.
- The extension is disabled by default. Enabling it requires validated external configuration and an explicit primary authentication mode.
- The fork retains the upstream Apache-2.0 license and attribution. It must not present itself as an official Rundeck release.

## Review and release

Security-sensitive changes require review by the code owners. Releases use `adaptive-<upstream-version>-oidc.<revision>` tags and must retain the exact upstream base and the full OIDC test evidence.
