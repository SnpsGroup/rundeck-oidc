# Upgrading the fork to a new upstream release

The fork never merges `upstream/main`. Each upstream release is adopted by branching from the
new tag and replaying the OIDC commit series with `git cherry-pick -x`. The `upstream-watch.yml`
workflow opens a tracking issue when a newer `vX.Y.Z` tag appears.

## 1. Inspect what changed in the composition hotspots

```bash
git fetch upstream --tags --prune
git diff --name-status v6.1.0..<new-tag> -- \
  settings.gradle \
  rundeckapp/build.gradle \
  rundeckapp/grails-app/conf/application.groovy \
  rundeckapp/grails-app/conf/application.yml \
  rundeckapp/grails-app/init/rundeckapp/BootStrap.groovy \
  build.gradle gradle.properties
```

Also compare the Spring Security, Spring Boot and Grails versions in `gradle.properties`. A
Spring Security minor bump requires re-running the API spikes recorded in `tasks/todo.md`
(nonce handling, `registration_id` attribute, back-channel `typ` verifier, `JwtClaimAccessor`).

## 2. Replay the series

```bash
git switch --detach <new-tag>
git switch -c update/<new-tag>-oidc.1
git cherry-pick -x <first-oidc-commit>^..<last-oidc-commit>
```

The series is the ordered list of commits between `v6.1.0` and the previous `adaptive-*` tag,
excluding the fork custody commit (`docs: establish fork custody and upstream baseline`), which
is permanent in the fork and is not replayed.

Conflicts in `BootStrap.groovy` or `application.groovy` must be resolved by hand. Do not accept
an automatic resolution: re-check the filter order (`OidcSecurityConfigurer`), the
`JOINED_FILTERS` routes and the `SetUserInterceptor` allowed path, then re-run every negative
test.

## 3. Refresh the pinned inputs

- `docs/fork/UPSTREAM_BASE.md`: new tag and commit SHA.
- `.github/scripts/check-core-allowlist.sh` and `ci.yml`: the `UPSTREAM_BASE_TAG` value.
- `gradle/verification-metadata.xml`: regenerate when `gradle.properties` or any build file
  changed.

  ```bash
  ./gradlew --no-daemon -I gradle/resolve-all-dependencies.init.gradle \
    --write-verification-metadata sha256 resolveAllDependencies build -x check testClasses \
    :grails-rundeck-oidc:integrationTestClasses :grails-rundeck-oidc:check
  ```

  Review the diff of the metadata file: every new entry must correspond to a dependency change
  you expected from the upstream diff.
- Upstream workflows reappear after the replay only if upstream changed them; the retired list
  in `.github/workflows/RETIRED.md` says which ones to delete again.

## 4. Gates before tagging

```bash
./gradlew --no-daemon :grails-rundeck-oidc:check
./gradlew --no-daemon :rundeckapp:test
./gradlew --no-daemon :functional-test:oidcTest --info
./gradlew --no-daemon check
./gradlew --no-daemon build -x check
.github/scripts/check-core-allowlist.sh <new-tag>
git range-diff v6.1.0..adaptive-6.1.0-oidc.<n> <new-tag>..HEAD
```

Compare the dependency tree and the SBOM of the new build with the previous release, and run a
package upgrade plus downgrade on the canary before promotion.

## 5. Tag and release

Tags are `adaptive-<upstream-version>-oidc.<revision>` and are never rewritten. Push the tag
only after security review; `release-fork.yml` builds, signs and publishes from it.

Estimated effort: one to two days for a patch or minor release without conflicts, three to five
days plus a canary when Grails, Spring Security or the filter chain changed.
