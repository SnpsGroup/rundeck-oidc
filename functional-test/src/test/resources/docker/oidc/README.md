# OIDC E2E compose stack (functional-test `oidcTest` task)

Ephemeral environment proving the native OIDC extension end-to-end against a real
Keycloak realm, per `docs/plans/2026-08-20-rundeck-native-oidc-extension.md` Task 13.

## Topology

- `keycloak`: Keycloak 26.7 pinned by digest, HTTPS with the ephemeral test certificate,
  realm `rundeck-test` imported from `keycloak/realm-rundeck-test.json`. Reachable from the
  host browser and from the Rundeck containers as `https://host.docker.internal:8543`
  (host port 8543 → container 8443).
- `rundeck`: the Rundeck image built from this tree (`TEST_IMAGE`, produced by
  `:rundeckapp:bootWar` + `:docker:officialBuild`), OIDC enabled, canonical base
  `https://localhost:4443`, providers `keycloak` / `keycloak-alt`.
- `rundeck-ctx`: same image with `server.servlet.context-path=/rundeck`, canonical base
  `https://localhost:4444/rundeck`, single provider `keycloak`.
- `nginx`: digest-pinned TLS edge terminating the ephemeral CA certificate for both
  Rundeck instances (host ports 4443/4444), mirroring the production layout where nginx
  terminates TLS in front of Rundeck.

## Secrets and certificates

All credentials are synthetic fixtures scoped to the ephemeral docker network:

- `secrets/*`: OIDC client secrets and audit HMAC key installed by
  `scripts/oidc-test-entry.sh` with the strict permissions the module validator requires.
- `certs/` (generated, never committed): throwaway CA plus Keycloak and nginx certificates,
  created fresh by the `generateOidcTestCerts` gradle task on every build.
- Keycloak bootstrap admin and realm users/passwords live in `docker-compose.yml` and the
  realm JSON; none of them exist outside this test stack.

## Running

```
./gradlew :functional-test:oidcTest
```

The task builds the exact Rundeck image under test, generates the certificates, starts the
stack through Testcontainers and runs the journeys in
`org.rundeck.tests.functional.selenium.login.OidcLoginSpec` (annotation `@OidcTest`,
spock config `IncludeOidcTestsConfig`).
