# Lessons Learned

- On Windows, use NVM for the Node version pinned by `.nvmrc`; supervise `nvm install` and `nvm use`, then verify the active `node.exe` version before running Gradle.
- A passing Node version gate does not validate frontend dependency access. If npm returns `E401`, treat it as a local registry-authentication blocker and never inspect, log, or replace credential files automatically.
- Do not switch an active NVM symlink while Node processes owned by interactive tooling are running; preserving those processes takes priority over forcing the version change.
