/*
 * Copyright 2026 SnpsGroup
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.rundeck.oidc

import grails.core.GrailsApplication
import grails.spring.BeanBuilder
import org.grails.config.PropertySourcesConfig
import org.springframework.beans.factory.config.RuntimeBeanReference
import org.rundeck.oidc.security.OidcAuthenticationSuccessHandler
import org.rundeck.oidc.security.OidcBackChannelLogoutFilter
import org.rundeck.oidc.security.OidcLogoutSuccessHandler
import org.rundeck.oidc.session.OidcAbsoluteSessionTimeoutFilter
import org.rundeck.oidc.session.OidcLogoutReplayCache
import org.rundeck.oidc.session.OidcSessionIndex
import spock.lang.Specification
import spock.lang.TempDir

import java.nio.file.Files
import java.nio.file.Path

/**
 * Verifies the enabled-mode bean wiring at the definition level; instantiating the context is
 * avoided because the registration repository factory would perform live OIDC discovery.
 */
class RundeckOidcGrailsPluginEnabledSpec extends Specification {

    @TempDir
    Path temporaryDirectory

    def "loads after spring-security-core so bean overrides win"() {
        expect:
        new RundeckOidcGrailsPlugin().loadAfter.contains('springSecurityCore')
    }

    def "defines the session and logout runtime and overrides the logout success handler when enabled"() {
        given:
        RundeckOidcGrailsPlugin plugin = enabledPlugin()

        when:
        BeanBuilder beanBuilder = new BeanBuilder()
        beanBuilder.beans(plugin.doWithSpring())

        then: 'session and logout runtime beans are defined'
        beanBuilder.getBeanDefinition('oidcSessionIndex').beanClassName == OidcSessionIndex.name
        beanBuilder.getBeanDefinition('oidcLogoutReplayCache').beanClassName == OidcLogoutReplayCache.name
        beanBuilder.getBeanDefinition('oidcAbsoluteSessionTimeoutFilter').beanClassName ==
                OidcAbsoluteSessionTimeoutFilter.name
        beanBuilder.getBeanDefinition('oidcBackChannelLogoutFilter').beanClassName ==
                OidcBackChannelLogoutFilter.name

        and: 'the login success handler hardens OIDC sessions'
        beanBuilder.getBeanDefinition('oidcAuthenticationSuccessHandler').beanClassName ==
                OidcAuthenticationSuccessHandler.name

        and: 'the core logout success handler is replaced by the OIDC one'
        beanBuilder.getBeanDefinition('logoutSuccessHandler').beanClassName == OidcLogoutSuccessHandler.name

        and: 'every chain filter carries a disabled servlet registration'
        beanBuilder.getBeanDefinition('oidcAbsoluteSessionTimeoutFilterDeregistrationBean') != null
        beanBuilder.getBeanDefinition('oidcBackChannelLogoutFilterDeregistrationBean') != null

        and: 'the redirect and login filters share the bounded authorization-request repository'
        final Object redirectRepo = beanBuilder.getBeanDefinition('oidcAuthorizationRequestRedirectFilter')
                .propertyValues.get('authorizationRequestRepository')
        final Object loginRepo = beanBuilder.getBeanDefinition('oidcLoginAuthenticationFilter')
                .propertyValues.get('authorizationRequestRepository')
        redirectRepo instanceof RuntimeBeanReference
        ((RuntimeBeanReference) redirectRepo).beanName == 'oidcAuthorizationRequestRepository'
        loginRepo instanceof RuntimeBeanReference
        ((RuntimeBeanReference) loginRepo).beanName == 'oidcAuthorizationRequestRepository'
    }

    def "a later definition of logoutSuccessHandler overrides an earlier core definition"() {
        given: 'the core plugin registers its default handler first'
        RundeckOidcGrailsPlugin plugin = enabledPlugin()
        BeanBuilder beanBuilder = new BeanBuilder()
        beanBuilder.beans {
            logoutSuccessHandler(org.springframework.security.web.authentication.logout.SimpleUrlLogoutSuccessHandler)
        }

        when: 'the OIDC plugin definitions are registered afterwards (load order)'
        beanBuilder.beans(plugin.doWithSpring())

        then:
        beanBuilder.getBeanDefinition('logoutSuccessHandler').beanClassName == OidcLogoutSuccessHandler.name
    }

    def "does not touch the core logout wiring while disabled"() {
        given:
        RundeckOidcGrailsPlugin plugin = new RundeckOidcGrailsPlugin()
        plugin.grailsApplication = Stub(GrailsApplication) {
            getConfig() >> new PropertySourcesConfig([rundeck: [security: [oidc: [enabled: false]]]])
        }
        BeanBuilder beanBuilder = new BeanBuilder()

        when:
        beanBuilder.beans(plugin.doWithSpring())

        then:
        beanBuilder.getBeanDefinition('logoutSuccessHandler') == null
        beanBuilder.getBeanDefinition('oidcSessionIndex') == null
        beanBuilder.getBeanDefinition('oidcLogoutReplayCache') == null
    }

    private RundeckOidcGrailsPlugin enabledPlugin() {
        Path secretFile = temporaryDirectory.resolve('client-secret')
        Files.writeString(secretFile, 'test-secret\n')
        Path auditKeyFile = temporaryDirectory.resolve('audit-hmac-key')
        Files.writeString(auditKeyFile, 'test-audit-hmac-key\n')
        Map<String, Object> oidcConfiguration = [
                enabled: true,
                primaryAuthenticationMode: 'native_oidc',
                canonicalBaseUrl: 'https://ops.snpsgroup.com',
                allowedRoles: ['rundeck-operator'],
                audit: [hmacKeyFile: auditKeyFile.toString()],
                network: [allowedProviderHosts: ['auth.snpsgroup.com']],
                providers: [
                        keycloak: [
                                displayName: 'Keycloak',
                                issuerUri: 'https://auth.snpsgroup.com/realms/platform',
                                clientId: 'rundeck-ops',
                                clientSecretFile: secretFile.toString(),
                                scopes: ['openid', 'profile'],
                                roleMappings: ['/rundeck/operators': 'rundeck-operator'],
                        ]
                ],
        ]
        RundeckOidcGrailsPlugin plugin = new RundeckOidcGrailsPlugin()
        plugin.grailsApplication = Stub(GrailsApplication) {
            getConfig() >> new PropertySourcesConfig([rundeck: [security: [oidc: oidcConfiguration]]])
        }
        plugin
    }
}
