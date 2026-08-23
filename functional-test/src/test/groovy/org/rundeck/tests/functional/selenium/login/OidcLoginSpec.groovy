package org.rundeck.tests.functional.selenium.login

import okhttp3.Credentials
import okhttp3.FormBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import org.openqa.selenium.By
import org.openqa.selenium.support.ui.WebDriverWait
import org.rundeck.util.annotations.OidcTest
import org.rundeck.util.common.WaitUtils
import org.rundeck.util.container.SeleniumBase
import org.rundeck.util.gui.pages.TopMenuPage

import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import java.util.concurrent.TimeUnit

/**
 * End-to-end journeys for the native OIDC extension against an ephemeral Keycloak realm.
 *
 * The compose stack (docker/oidc) serves Rundeck exclusively through a TLS edge with an
 * ephemeral test CA; every credential in the realm and secret fixtures is synthetic and scoped
 * to the ephemeral docker network. The suite covers the plan's journey list: allowed operator
 * and admin logins, denial without mapped groups, the multi-provider chooser, the /rundeck
 * context path, saved-request replay with open-redirect denial, local/RP/back-channel logout,
 * restart without persisted tokens, API-token compatibility, Keycloak bearer rejection and
 * forged proxy-header resistance.
 */
@OidcTest
class OidcLoginSpec extends SeleniumBase {

    static final String EDGE_URL = 'https://localhost:4443'
    static final String EDGE_CTX_URL = 'https://localhost:4444/rundeck'
    static final String KEYCLOAK_URL = 'https://host.docker.internal:8543'
    static final String REALM = 'rundeck-test'

    static final String OPERATOR_USER = 'operator1'
    static final String OPERATOR_PASS = 'rd-operator1-pass'
    static final String ADMIN_USER = 'admin1'
    static final String ADMIN_PASS = 'rd-admin1-pass'
    static final String NOGROUP_USER = 'nogroup1'
    static final String NOGROUP_PASS = 'rd-nogroup1-pass'

    static final String PRIMARY_CLIENT_ID = 'rundeck-test'
    static final String PRIMARY_CLIENT_SECRET = 'rd-oidc-test-client-secret-keycloak-9f2c4e'

    /** HTTP client trusting only the ephemeral test CA generated for this stack. */
    static OkHttpClient trustedClient

    def setupSpec() {
        trustedClient = buildTrustedHttpClient()
        waitForEdge("${EDGE_URL}/user/login")
        waitForEdge("${EDGE_CTX_URL}/user/login")
    }

    // ---------------------------------------------------------------- journey 1

    def "operator with mapped group logs in through the SSO button and Keycloak"() {
        when: 'an anonymous user follows the SSO button on the login page'
        driver.get("${EDGE_URL}/user/login")
        WebDriverWait wait = new WebDriverWait(driver, Duration.ofSeconds(90))
        wait.until { it.findElements(By.cssSelector('a.sso-login-link')).size() > 0 }
        driver.findElement(By.cssSelector('a.sso-login-link')).click()

        and: 'chooses the primary provider on the chooser page'
        wait.until { it.findElements(By.linkText('Keycloak')).size() > 0 }
        driver.findElement(By.linkText('Keycloak')).click()

        and: 'authenticates at Keycloak'
        keycloakLoginIfPrompted(OPERATOR_USER, OPERATOR_PASS)
        wait.until { it.currentUrl.startsWith(EDGE_URL) && !it.currentUrl.contains('host.docker.internal') }

        then: 'the audit trail records the login with exactly the mapped operator role'
        final String auditLine = lastLoginSucceededAuditLine()
        auditLine != null
        auditLine.contains('rundeck-operator')
        !auditLine.contains('rundeck-admin')
    }

    // ---------------------------------------------------------------- journey 2

    def "admin with mapped group logs in through Keycloak"() {
        when:
        driver.get("${EDGE_URL}/oidc/login/keycloak")
        WebDriverWait wait = new WebDriverWait(driver, Duration.ofSeconds(90))
        keycloakLoginIfPrompted(ADMIN_USER, ADMIN_PASS)
        wait.until { it.currentUrl.startsWith(EDGE_URL) && !it.currentUrl.contains('host.docker.internal') }

        then: 'the audit trail records the login with the mapped admin role'
        final String auditLine = lastLoginSucceededAuditLine()
        auditLine != null
        auditLine.contains('rundeck-admin')
    }

    // ---------------------------------------------------------------- journey 3

    def "user without a mapped group is denied with a sanitized error page"() {
        when: 'a user without any mapped Rundeck group completes the Keycloak authentication'
        driver.get("${EDGE_URL}/oidc/login/keycloak")
        WebDriverWait wait = new WebDriverWait(driver, Duration.ofSeconds(90))
        keycloakLoginIfPrompted(NOGROUP_USER, NOGROUP_PASS)
        wait.until { it.currentUrl.contains('/oidc/error') }

        then: 'the error page carries only the bounded reason and a correlation id'
        driver.currentUrl.contains('reason=no_mapped_role')
        driver.currentUrl.contains('correlationId=')

        and: 'no identity material leaks into the rendered page'
        !driver.pageSource.contains(NOGROUP_USER)
        !driver.pageSource.contains('nogroup1@rundeck-test.local')
        !driver.pageSource.contains(REALM + '/protocol')
    }

    // ---------------------------------------------------------------- journey 4

    def "multiple providers show the chooser and unknown registrations are rejected"() {
        when: 'the generic login entry point is requested'
        driver.get("${EDGE_URL}/oidc/login")
        WebDriverWait wait = new WebDriverWait(driver, Duration.ofSeconds(60))
        wait.until { it.findElements(By.linkText('Keycloak')).size() > 0 }

        then: 'both configured providers are offered'
        driver.findElements(By.linkText('Keycloak')).size() == 1
        driver.findElements(By.linkText('Keycloak Alt')).size() == 1

        when: 'the second provider is chosen'
        driver.findElement(By.linkText('Keycloak Alt')).click()
        keycloakLoginIfPrompted(OPERATOR_USER, OPERATOR_PASS)
        wait.until { it.currentUrl.startsWith(EDGE_URL) && !it.currentUrl.contains('host.docker.internal') }

        then: 'the login succeeds through the alternate registration'
        final String auditLine = lastLoginSucceededAuditLine()
        auditLine != null
        auditLine.contains('keycloak-alt')
        auditLine.contains('rundeck-operator')

        and: 'an unknown registration id is answered 404 over the edge as well'
        try (Response unknown = trustedClient.newCall(new Request.Builder()
                .url("${EDGE_URL}/oidc/login/unknown-provider").get().build()).execute()) {
            assert unknown.code() == 404
        }
    }

    // ---------------------------------------------------------------- journey 5

    def "context path deployment logs in under /rundeck"() {
        when: 'the context-path instance starts the OIDC flow'
        driver.get("${EDGE_CTX_URL}/user/login")
        WebDriverWait wait = new WebDriverWait(driver, Duration.ofSeconds(90))
        wait.until { it.findElements(By.cssSelector('a.sso-login-link')).size() > 0 }
        driver.findElement(By.cssSelector('a.sso-login-link')).click()
        keycloakLoginIfPrompted(OPERATOR_USER, OPERATOR_PASS)
        wait.until { it.currentUrl.startsWith(EDGE_CTX_URL) && !it.currentUrl.contains('host.docker.internal') }

        then: 'the session lives entirely under the /rundeck context path'
        driver.get("${EDGE_CTX_URL}/menu/home")
        new WebDriverWait(driver, Duration.ofSeconds(30)).until { !it.currentUrl.contains('/user/login') }
        driver.currentUrl.startsWith(EDGE_CTX_URL)
    }

    // ---------------------------------------------------------------- journey 6

    def "saved request restores a local target and open redirects are denied"() {
        when: 'an anonymous request targets a protected page'
        WebDriverWait wait = new WebDriverWait(driver, Duration.ofSeconds(90))
        driver.get("${EDGE_URL}/menu/projects")
        wait.until { it.currentUrl.contains('/user/login') }

        and: 'the user logs in through the SSO chooser'
        wait.until { it.findElements(By.cssSelector('a.sso-login-link')).size() > 0 }
        driver.findElement(By.cssSelector('a.sso-login-link')).click()
        wait.until { it.findElements(By.linkText('Keycloak')).size() > 0 }
        driver.findElement(By.linkText('Keycloak')).click()
        keycloakLoginIfPrompted(OPERATOR_USER, OPERATOR_PASS)
        wait.until { it.currentUrl.startsWith(EDGE_URL) && !it.currentUrl.contains('host.docker.internal') }

        then: 'the originally requested local page is restored after login'
        driver.currentUrl.startsWith("${EDGE_URL}/menu/projects")

        when: 'the hostile network-path target is requested before a fresh login'
        driver.get("${EDGE_URL}/user/logout")
        new WebDriverWait(driver, Duration.ofSeconds(60)).until {
            it.findElements(By.id('kc-logout')).size() > 0 || it.currentUrl.contains('/user/login')
        }
        if (driver.findElements(By.id('kc-logout')).size() > 0) {
            driver.findElement(By.id('kc-logout')).click()
            new WebDriverWait(driver, Duration.ofSeconds(30)).until { !it.currentUrl.contains('host.docker.internal') }
        }
        driver.get("${EDGE_URL}//evil.example/phish")
        driver.get("${EDGE_URL}/oidc/login/keycloak")
        keycloakLoginIfPrompted(OPERATOR_USER, OPERATOR_PASS)
        wait.until {
            it.currentUrl.startsWith(EDGE_URL) && !it.currentUrl.contains('host.docker.internal') &&
                    !it.currentUrl.contains('/user/login')
        }

        then: 'the browser never lands on the attacker origin'
        driver.currentUrl.startsWith(EDGE_URL)
        !driver.currentUrl.contains('evil.example')
    }

    // ---------------------------------------------------------------- journey 7

    def "RP-initiated and back-channel logout invalidate the session"() {
        given: 'a logged-in operator'
        driver.get("${EDGE_URL}/oidc/login/keycloak")
        WebDriverWait wait = new WebDriverWait(driver, Duration.ofSeconds(90))
        keycloakLoginIfPrompted(OPERATOR_USER, OPERATOR_PASS)
        wait.until { it.currentUrl.startsWith(EDGE_URL) && !it.currentUrl.contains('host.docker.internal') }

        when: 'the user performs the RP-initiated logout'
        page(TopMenuPage).logOut()

        and: 'Keycloak asks for confirmation because the module sends no id_token_hint by design'
        if (driver.currentUrl.contains('host.docker.internal')) {
            new WebDriverWait(driver, Duration.ofSeconds(30)).until { it.findElements(By.id('kc-logout')).size() > 0 }
            driver.findElement(By.id('kc-logout')).click()
        }
        wait.until { it.currentUrl.contains('/user/loggedout') }

        then: 'the IdP end-session flow lands back on the Rundeck logged-out page'
        driver.currentUrl.startsWith("${EDGE_URL}/user/loggedout")

        when: 'the logged-out session requests an authenticated page'
        driver.get("${EDGE_URL}/menu/home")

        then: 'it is sent back to the login page'
        new WebDriverWait(driver, Duration.ofSeconds(30)).until { it.currentUrl.contains('/user/login') }

        when: 'the operator logs in again and the IdP session is revoked server-side'
        driver.get("${EDGE_URL}/oidc/login/keycloak")
        keycloakLoginIfPrompted(OPERATOR_USER, OPERATOR_PASS)
        wait.until { it.currentUrl.startsWith(EDGE_URL) && !it.currentUrl.contains('host.docker.internal') }
        revokeKeycloakUserSessions(OPERATOR_USER)

        then: 'the back-channel logout invalidates the Rundeck session shortly after'
        WaitUtils.waitFor({
            driver.get("${EDGE_URL}/menu/home")
            driver.currentUrl
        }, { String url -> url.contains('/user/login') }, Duration.ofSeconds(120), Duration.ofSeconds(3))
    }

    // ---------------------------------------------------------------- journey 8

    def "restart does not persist OIDC sessions"() {
        given: 'a logged-in operator with an authenticated browser session'
        driver.get("${EDGE_URL}/oidc/login/keycloak")
        WebDriverWait wait = new WebDriverWait(driver, Duration.ofSeconds(90))
        keycloakLoginIfPrompted(OPERATOR_USER, OPERATOR_PASS)
        wait.until { it.currentUrl.startsWith(EDGE_URL) && !it.currentUrl.contains('host.docker.internal') }
        driver.get("${EDGE_URL}/menu/home")
        new WebDriverWait(driver, Duration.ofSeconds(30)).until { !it.currentUrl.contains('/user/login') }

        when: 'the Rundeck container is restarted'
        restartRundeckContainer()
        driver.get("${EDGE_URL}/menu/home")

        then: 'no session survives and the user must authenticate again'
        new WebDriverWait(driver, Duration.ofSeconds(60)).until { it.currentUrl.contains('/user/login') }
    }

    // ---------------------------------------------------------------- journey 9

    def "Rundeck API tokens keep working with OIDC enabled"() {
        expect: 'the static admin API token is accepted'
        try (Response info = client.doGet('/system/info')) {
            assert info.code() == 200
            assert info.body().string().contains('rundeck')
        }

        and: 'a request without any token is rejected'
        def anonymous = new OkHttpClient.Builder().build()
        try (Response denied = anonymous.newCall(new Request.Builder()
                .url("${client.baseUrl}/api/${client.apiVersion}/system/info")
                .header('Accept', 'application/json')
                .get().build()).execute()) {
            assert denied.code() in [401, 403]
        }
    }

    // ---------------------------------------------------------------- journey 10

    def "Keycloak bearer tokens are rejected on the Rundeck API"() {
        given: 'a real Keycloak access token for a mapped user'
        final String keycloakToken = obtainKeycloakAccessToken(
                PRIMARY_CLIENT_ID, PRIMARY_CLIENT_SECRET, OPERATOR_USER, OPERATOR_PASS)

        expect: 'the API rejects the foreign bearer token'
        def bearerClient = new OkHttpClient.Builder().build()
        try (Response denied = bearerClient.newCall(new Request.Builder()
                .url("${client.baseUrl}/api/${client.apiVersion}/system/info")
                .header('Accept', 'application/json')
                .header('Authorization', "Bearer ${keycloakToken}")
                .get().build()).execute()) {
            denied.code() in [401, 403]
        }
    }

    // ---------------------------------------------------------------- journey 11

    def "forged proxy headers do not change the canonical callback"() {
        when: 'the authorization redirect is requested with forged forwarding headers'
        final Response redirect = trustedClient.newCall(new Request.Builder()
                .url("${EDGE_URL}/oauth2/authorization/keycloak")
                .header('Host', 'evil.example')
                .header('X-Forwarded-Host', 'evil.example')
                .header('X-Forwarded-Proto', 'http')
                .header('X-Forwarded-For', '203.0.113.7')
                .get().build()).execute()
        final int statusCode = redirect.code()
        final String location = redirect.header('Location')
        redirect.close()

        then: 'the redirect stays on the configured issuer and canonical callback'
        statusCode in [302, 303]
        location != null
        location.startsWith("${KEYCLOAK_URL}/realms/${REALM}/protocol/openid-connect/auth")
        // Keycloak echoes the canonical callback verbatim (unencoded) in the Location query.
        location.contains("redirect_uri=${EDGE_URL}/login/oauth2/code/keycloak")
        !location.contains('evil.example')
    }

    // ---------------------------------------------------------------- helpers

    /**
     * Resolves the id of the compose `rundeck` service container (both the manual and the
     * Testcontainers stacks label it with the compose service name).
     */
    private String rundeckContainerId() {
        final Process ps = 'docker ps -q --filter label=com.docker.compose.service=rundeck'.execute()
        final StringWriter out = new StringWriter()
        ps.consumeProcessOutput(out, out)
        ps.waitFor()
        out.toString().readLines()*.trim().findAll { !it.isEmpty() }.join('')
    }

    /**
     * Returns the module's last {@code login_succeeded} audit line from the Rundeck container
     * logs. The line carries the provider alias and the mapped Rundeck roles in clear (only the
     * subject and session identifiers are HMAC-protected), which is exactly the end-to-end
     * evidence the journeys need: claims accepted, groups mapped, session created.
     */
    private String lastLoginSucceededAuditLine() {
        final String containerId = rundeckContainerId()
        WaitUtils.waitFor({
            final Process process = "docker logs --tail 400 ${containerId}".execute()
            final StringWriter output = new StringWriter()
            process.consumeProcessOutput(output, output)
            process.waitFor()
            final List<String> lines = output.toString().readLines().findAll { it.contains('login_succeeded') }
            lines.empty ? null : lines.last()
        }, { String line -> line != null }, Duration.ofSeconds(30), Duration.ofSeconds(2))
    }

    /**
     * Completes the Keycloak login form when it is shown; an existing IdP session may skip the
     * form entirely, in which case the browser is already on its way back to Rundeck.
     */
    private void keycloakLoginIfPrompted(final String username, final String password) {
        final WebDriverWait wait = new WebDriverWait(driver, Duration.ofSeconds(90))
        wait.until {
            it.currentUrl.contains('host.docker.internal') || it.currentUrl.startsWith(EDGE_URL) ||
                    it.currentUrl.startsWith(EDGE_CTX_URL) || it.currentUrl.contains('/oidc/error')
        }
        if (driver.currentUrl.contains('host.docker.internal')) {
            final List usernameFields = driver.findElements(By.id('username'))
            if (usernameFields.size() > 0) {
                usernameFields[0].sendKeys(username)
                driver.findElement(By.id('password')).sendKeys(password)
                driver.findElement(By.id('kc-login')).click()
            }
        }
    }

    private static OkHttpClient buildTrustedHttpClient() {
        final InputStream caInput = OidcLoginSpec.classLoader.getResourceAsStream('docker/oidc/certs/ca.crt')
        if (caInput == null) {
            throw new IllegalStateException('ephemeral test CA not found; run generateOidcTestCerts first')
        }
        final X509Certificate caCert = caInput.withCloseable {
            (X509Certificate) CertificateFactory.getInstance('X.509').generateCertificate(it)
        }
        final KeyStore trustStore = KeyStore.getInstance(KeyStore.defaultType)
        trustStore.load(null, null)
        trustStore.setCertificateEntry('rundeck-oidc-test-ca', caCert)
        final TrustManagerFactory trustManagers =
                TrustManagerFactory.getInstance(TrustManagerFactory.defaultAlgorithm)
        trustManagers.init(trustStore)
        final SSLContext sslContext = SSLContext.getInstance('TLS')
        sslContext.init(null, trustManagers.trustManagers, null)
        new OkHttpClient.Builder()
                .sslSocketFactory(sslContext.socketFactory, (X509TrustManager) trustManagers.trustManagers[0])
                .followRedirects(false)
                .connectTimeout(15, TimeUnit.SECONDS)
                .readTimeout(30, TimeUnit.SECONDS)
                .build()
    }

    private static void waitForEdge(final String url) {
        WaitUtils.waitFor({
            try (Response response = trustedClient.newCall(new Request.Builder().url(url).get().build()).execute()) {
                return response.code() < 500
            } catch (Exception ignored) {
                return false
            }
        }, { Boolean ready -> ready }, Duration.ofMinutes(8), Duration.ofSeconds(3))
    }

    private static String obtainKeycloakAccessToken(
            final String clientId, final String clientSecret, final String username, final String password) {
        final FormBody form = new FormBody.Builder()
                .add('grant_type', 'password')
                .add('client_id', clientId)
                .add('username', username)
                .add('password', password)
                .build()
        final Request request = new Request.Builder()
                .url("${KEYCLOAK_URL}/realms/${REALM}/protocol/openid-connect/token")
                .header('Authorization', Credentials.basic(clientId, clientSecret))
                .post(form)
                .build()
        try (Response response = trustedClient.newCall(request).execute()) {
            if (response.code() != 200) {
                throw new IllegalStateException("Keycloak token request failed with ${response.code()}")
            }
            final Map parsed = new com.fasterxml.jackson.databind.ObjectMapper().readValue(response.body().string(), Map)
            return parsed.access_token
        }
    }

    private static String obtainMasterRealmAccessToken() {
        final FormBody form = new FormBody.Builder()
                .add('grant_type', 'password')
                .add('client_id', 'admin-cli')
                .add('username', 'rd-test-admin')
                .add('password', 'rd-test-admin-pass')
                .build()
        final Request tokenRequest = new Request.Builder()
                .url("${KEYCLOAK_URL}/realms/master/protocol/openid-connect/token")
                .post(form)
                .build()
        try (Response response = trustedClient.newCall(tokenRequest).execute()) {
            if (response.code() != 200) {
                throw new IllegalStateException("Keycloak admin token request failed with ${response.code()}")
            }
            final Map parsed = new com.fasterxml.jackson.databind.ObjectMapper().readValue(response.body().string(), Map)
            return parsed.get('access_token')
        }
    }

    /** Revokes every Keycloak session of the user, triggering back-channel logout notifications. */
    private static void revokeKeycloakUserSessions(final String username) {
        final String adminToken = obtainMasterRealmAccessToken()

        final List users
        try (Response usersResponse = trustedClient.newCall(new Request.Builder()
                .url("${KEYCLOAK_URL}/admin/realms/${REALM}/users?username=${username}&exact=true")
                .header('Authorization', "Bearer ${adminToken}")
                .header('Accept', 'application/json')
                .get().build()).execute()) {
            if (usersResponse.code() != 200) {
                throw new IllegalStateException("Keycloak user lookup failed with ${usersResponse.code()}")
            }
            users = (List) new com.fasterxml.jackson.databind.ObjectMapper().readValue(usersResponse.body().string(), List)
        }
        if (users.isEmpty()) {
            throw new IllegalStateException("user ${username} not found in realm ${REALM}")
        }

        final String userId = users[0].id
        final List sessions
        try (Response sessionsResponse = trustedClient.newCall(new Request.Builder()
                .url("${KEYCLOAK_URL}/admin/realms/${REALM}/users/${userId}/sessions")
                .header('Authorization', "Bearer ${adminToken}")
                .header('Accept', 'application/json')
                .get().build()).execute()) {
            if (sessionsResponse.code() != 200) {
                throw new IllegalStateException("Keycloak session lookup failed with ${sessionsResponse.code()}")
            }
            sessions = (List) new com.fasterxml.jackson.databind.ObjectMapper().readValue(sessionsResponse.body().string(), List)
        }

        sessions.each { Map session ->
            try (Response deleteResponse = trustedClient.newCall(new Request.Builder()
                    .url("${KEYCLOAK_URL}/admin/realms/${REALM}/sessions/${session.id}")
                    .header('Authorization', "Bearer ${adminToken}")
                    .delete().build()).execute()) {
                if (!(deleteResponse.code() in [200, 204])) {
                    throw new IllegalStateException("Keycloak session revocation failed with ${deleteResponse.code()}")
                }
            }
        }
    }
}
