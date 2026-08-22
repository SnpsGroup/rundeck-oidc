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

package org.rundeck.oidc.metrics

import io.micrometer.core.instrument.MeterRegistry
import io.micrometer.core.instrument.simple.SimpleMeterRegistry
import org.rundeck.oidc.session.OidcSessionIndex
import org.springframework.beans.factory.BeanFactory
import org.springframework.beans.factory.NoSuchBeanDefinitionException
import spock.lang.Specification
import spock.lang.Subject

@Subject(OidcMetricsFactoryBean)
class OidcMetricsFactoryBeanSpec extends Specification {

    private OidcSessionIndex sessionIndex = new OidcSessionIndex()

    def "builds metrics bound to the application meter registry and session index"() {
        given:
        MeterRegistry registry = new SimpleMeterRegistry()
        OidcMetricsFactoryBean factoryBean = new OidcMetricsFactoryBean(
                sessionIndex: sessionIndex,
                beanFactory: beanFactoryWith(registry))

        when:
        OidcMetrics metrics = factoryBean.object

        then: 'real metrics are produced and the active-session gauge is live'
        !metrics.noop
        sessionIndex.register('session-1', 'oidc:one', null, 'keycloak')
        registry.get(OidcMetrics.ACTIVE_SESSIONS_METRIC).gauge().value() == 1.0d
    }

    def "degrades to the no-op metrics when no meter registry bean exists"() {
        given:
        BeanFactory beanFactory = Stub(BeanFactory) {
            getBean(MeterRegistry) >> { throw new NoSuchBeanDefinitionException(MeterRegistry) }
        }
        OidcMetricsFactoryBean factoryBean = new OidcMetricsFactoryBean(
                sessionIndex: sessionIndex,
                beanFactory: beanFactory)

        when:
        OidcMetrics metrics = factoryBean.object

        then:
        metrics.noop
    }

    def "tolerates a missing session index when binding the gauge"() {
        given:
        OidcMetricsFactoryBean factoryBean = new OidcMetricsFactoryBean(
                sessionIndex: null,
                beanFactory: beanFactoryWith(new SimpleMeterRegistry()))

        when:
        OidcMetrics metrics = factoryBean.object

        then:
        noExceptionThrown()
        !metrics.noop
    }

    def "exposes the factory contract"() {
        given:
        OidcMetricsFactoryBean factoryBean = new OidcMetricsFactoryBean()

        expect:
        factoryBean.objectType == OidcMetrics
        factoryBean.singleton
    }

    private BeanFactory beanFactoryWith(final MeterRegistry registry) {
        Stub(BeanFactory) {
            getBean(MeterRegistry) >> registry
        }
    }
}
