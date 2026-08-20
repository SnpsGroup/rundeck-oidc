# Upstream Baseline

- **Upstream repository:** `https://github.com/rundeck/rundeck`
- **Pinned release:** `v6.1.0`
- **Pinned commit:** `660dce23aca2697e16e4590c5d84e3f70c5a2632`
- **Fork branch:** `adaptive/oidc/6.1.x`
- **OIDC implementation boundary:** `grails-rundeck-oidc/` plus the five composition files enumerated in `docs/plans/2026-08-20-rundeck-native-oidc-extension.md`.

## Baseline verification

The upstream authentication characterization command is:

```powershell
.\gradlew.bat --no-daemon :rundeckapp:test `
  --tests 'org.rundeck.security.RundeckPreauthenticationRequestHeaderFilterTest' `
  --tests 'rundeck.interceptors.SetUserInterceptorSpec' `
  --tests 'rundeck.UtilityTagLibSpec'
```

On 2026-08-20 the workspace was provisioned with Java 17 and Node 24.18.0 through NVM. The Node version gates passed, but the UI dependency install failed with npm `E401`. No baseline result is claimed until valid local registry authentication is available and the command passes.

## Update procedure

For a new upstream tag, create a new branch at the tag and replay the OIDC series with `git cherry-pick -x`. Manually review the five composition hotspots, rerun the OIDC and upstream authentication suites, and compare the series with `git range-diff` before release.
