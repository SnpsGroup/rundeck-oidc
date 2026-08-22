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

import groovy.transform.CompileStatic
import groovy.util.logging.Slf4j
import io.micrometer.core.instrument.MeterRegistry
import org.rundeck.oidc.session.OidcSessionIndex
import org.springframework.beans.BeansException
import org.springframework.beans.factory.BeanFactory
import org.springframework.beans.factory.BeanFactoryAware
import org.springframework.beans.factory.FactoryBean

/**
 * Builds the module metrics against the application {@link MeterRegistry} when one exists.
 *
 * <p>The Rundeck application ships Micrometer through the actuator starter, but the module does
 * not hard-require it: when no meter registry bean is resolvable the factory degrades to the
 * no-op metrics instance and logs a warning once, so enabling OIDC never fails on observability
 * wiring.</p>
 */
@Slf4j
@CompileStatic
final class OidcMetricsFactoryBean implements FactoryBean<OidcMetrics>, BeanFactoryAware {

    OidcSessionIndex sessionIndex
    private BeanFactory beanFactory

    @Override
    void setBeanFactory(final BeanFactory beanFactory) throws BeansException {
        this.beanFactory = beanFactory
    }

    @Override
    OidcMetrics getObject() {
        try {
            final MeterRegistry registry = beanFactory.getBean(MeterRegistry)
            return new OidcMetrics(registry, sessionIndex)
        } catch (BeansException ignored) {
            log.warn('No MeterRegistry bean available; OIDC metrics are disabled')
            return OidcMetrics.noop()
        }
    }

    @Override
    Class<?> getObjectType() {
        OidcMetrics
    }

    @Override
    boolean isSingleton() {
        true
    }
}
