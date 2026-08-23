#!/bin/sh
# Generates the throwaway CA and certificates for the OIDC E2E compose stack.
# Runs inside the pinned nginx alpine image purely for its openssl tooling.
# The key material protects ONLY the ephemeral docker network of this test
# suite; it is generated fresh on every build and must never be committed.
set -eu

cd /certs

KEYSTORE_PASS='rd-oidc-test-keystore'

# Throwaway root CA for the ephemeral test network.
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 3650 \
    -subj "/CN=Rundeck OIDC Ephemeral Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

# Keycloak server certificate; reachable as host.docker.internal from the host
# browser and from the Rundeck container alike.
openssl req -newkey rsa:2048 -nodes -keyout keycloak.key -out keycloak.csr \
    -subj "/CN=host.docker.internal" \
    -addext "subjectAltName=DNS:host.docker.internal,DNS:localhost,DNS:keycloak,IP:127.0.0.1"
openssl x509 -req -in keycloak.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out keycloak.crt -days 3650 -copy_extensions copyall
openssl pkcs12 -export -name keycloak -inkey keycloak.key -in keycloak.crt \
    -certfile ca.crt -out keycloak.p12 -passout "pass:${KEYSTORE_PASS}"

# TLS edge certificate for the nginx fronting Rundeck.
openssl req -newkey rsa:2048 -nodes -keyout nginx.key -out nginx.csr \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,DNS:nginx,DNS:host.docker.internal,IP:127.0.0.1"
openssl x509 -req -in nginx.csr -CA ca.crt -CAkey ca.key \
    -out nginx.crt -days 3650 -copy_extensions copyall

chmod 0644 ca.crt keycloak.crt keycloak.p12 nginx.crt nginx.key keycloak.key ca.key
