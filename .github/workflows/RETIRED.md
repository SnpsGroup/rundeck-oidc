# Retired upstream workflows

The fork removed the following upstream workflows. They are recreated on every rebase from a
new upstream tag by the `git cherry-pick -x` replay, so this file records why each one is
dropped rather than kept and disabled.

| Workflow | Reason |
|---|---|
| `backport.yml` | Uses `pull_request_target` and backports to `release/*` branches that do not exist in the fork. |
| `check-pr.yml` | Uses `pull_request_target` and enforces upstream `[RUN-####]` titles and milestones. |
| `prepare-community-pr.yml` | Uses `pull_request_target` to run privileged automation for community PRs; the fork accepts no community PRs. |
| `release.yml` | Triggers on `v*` tags, uses `actions/checkout@master` and `actions/create-release@latest` (mutable refs), and would publish an unofficial build as an upstream release. Replaced by `release-fork.yml`, which triggers on `adaptive-*`. |
| `renovate-milestone.yml` | Assigns upstream milestones; the fork has none. |
| `update_packaging_submodule_to_main.yml` | Moves the packaging submodule to a branch tip; the fork pins the submodule by gitlink. |
| `check_packaging_submodule.yml` | Enforces that the packaging submodule branch matches an upstream `main`/`release/*` target branch. |

Kept and hardened: `dependencyCheck.yml` (Java 17, pinned Actions, daily schedule).

Added by the fork: `ci.yml`, `oidc-integration.yml`, `release-fork.yml`, `upstream-watch.yml`.
