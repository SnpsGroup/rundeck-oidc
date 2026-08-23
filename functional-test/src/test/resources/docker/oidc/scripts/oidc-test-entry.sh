#!/bin/bash
# Entry command for the OIDC E2E Rundeck containers (RUNDECK_EXEC_CMD).
# Waits for the ephemeral Keycloak to become ready, installs the synthetic
# secret files with the strict permissions the OIDC module enforces, then
# starts the application exactly like the official image entrypoint would.
set -euo pipefail

echo "oidc-test-entry: waiting for Keycloak at ${OIDC_TEST_KEYCLOAK_HEALTH_URL}"
attempt=0
until curl -ksf -o /dev/null "${OIDC_TEST_KEYCLOAK_HEALTH_URL}"; do
    attempt=$((attempt + 1))
    if [ "${attempt}" -ge 180 ]; then
        echo "oidc-test-entry: Keycloak never became ready" >&2
        exit 1
    fi
    sleep 2
done
echo "oidc-test-entry: Keycloak is ready"

# The mounted staging files carry host-filesystem permissions; the OIDC secret
# validator requires regular files without group write/execute or world access.
mkdir -p /home/rundeck/secrets
install -m 0640 /home/rundeck/oidc-secrets-staging/client-keycloak.secret \
    /home/rundeck/secrets/oidc-client-secret-keycloak
install -m 0640 /home/rundeck/oidc-secrets-staging/client-keycloak-alt.secret \
    /home/rundeck/secrets/oidc-client-secret-keycloak-alt
install -m 0640 /home/rundeck/oidc-secrets-staging/audit-hmac-key.secret \
    /home/rundeck/secrets/oidc-audit-hmac-key

# Note: the official entrypoint passes -Drundeck.jaaslogin=true, which the application
# translates into rundeck.useJaas=true. Native OIDC is mutually exclusive with JAAS
# (startup fails fast), so this OIDC deployment deliberately omits the flag.
exec java \
    -XX:MaxRAMPercentage="${JVM_MAX_RAM_PERCENTAGE:-75}" \
    -Dlog4j.configurationFile=/home/rundeck/server/config/log4j2.properties \
    -Dlogging.config=file:/home/rundeck/server/config/log4j2.properties \
    -jar rundeck.war
