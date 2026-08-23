# Wraps the Rundeck image under test, trusting the ephemeral test CA so the
# module can speak TLS to the compose Keycloak. The CA is generated per build
# by scripts/generate-oidc-test-certs.sh and is never committed.
#
# Shell scripts are normalized to LF because checkouts on Windows hosts
# (core.autocrlf) may materialize them with CRLF, which breaks shebangs and
# bash parsing inside the Linux containers.
ARG IMAGE
FROM ${IMAGE}

USER root

COPY certs/ca.crt /usr/local/share/ca-certificates/rundeck-oidc-test-ca.crt
COPY scripts/oidc-test-entry.sh /home/rundeck/oidc-test/oidc-test-entry.sh

RUN JAVA_BIN="$(readlink -f "$(command -v java)")" && \
    JAVA_HOME="$(dirname "$(dirname "${JAVA_BIN}")")" && \
    keytool -importcert -noprompt -trustcacerts \
        -alias rundeck-oidc-test-ca \
        -file /usr/local/share/ca-certificates/rundeck-oidc-test-ca.crt \
        -keystore "${JAVA_HOME}/lib/security/cacerts" \
        -storepass changeit && \
    find /home/rundeck/docker-lib -name '*.sh' -exec sed -i 's/\r$//' {} + && \
    sed -i 's/\r$//' /home/rundeck/oidc-test/oidc-test-entry.sh && \
    chmod +x /home/rundeck/oidc-test/oidc-test-entry.sh && \
    chown rundeck:root /home/rundeck/oidc-test/oidc-test-entry.sh

USER rundeck
