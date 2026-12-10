package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The controller and the switch read {@code witnyx.signup.enabled} the same way (plan M7): through Spring's binder,
 * which accepts {@code yes}, {@code on}, {@code 1} and surrounding spaces, not as raw text.
 */
class SignUpEnabledConditionTest {

    @Configuration(proxyBeanMethods = false)
    static class Guarded {

        @Bean
        @Conditional(SignUpEnabledCondition.class)
        String guarded() {
            return "present";
        }
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner().withUserConfiguration(Guarded.class);

    @Test
    void everyValueTheRecordReadsAsTrueMakesTheControllersConditionTrue() {
        for (String value : new String[] {"true", "TRUE", "yes", "on", "1", " true", "true\n", " yes "}) {
            runner.withPropertyValues("witnyx.signup.enabled=" + value).run(context -> {
                assertThat(boundAsTheRecordBinds(context.getEnvironment())).as(value).isTrue();
                assertThat(context).as(value).hasBean("guarded");
            });
        }
    }

    @Test
    void falseAndAbsentMakeItFalseForBoth() {
        for (String value : new String[] {"false", "no", "off", "0"}) {
            runner.withPropertyValues("witnyx.signup.enabled=" + value).run(context -> {
                assertThat(boundAsTheRecordBinds(context.getEnvironment())).as(value).isFalse();
                assertThat(context).as(value).doesNotHaveBean("guarded");
            });
        }
        runner.run(context -> assertThat(context).doesNotHaveBean("guarded"));
    }

    @Test
    void theControllerUsesThatConditionAndNotTheRawTextOne() {
        assertThat(SignUpController.class.getAnnotation(Conditional.class)).isNotNull()
                .extracting(Conditional::value).isEqualTo(new Class<?>[] {SignUpEnabledCondition.class});
        assertThat(SignUpController.class.getAnnotation(ConditionalOnProperty.class)).isNull();
    }

    private static boolean boundAsTheRecordBinds(Environment environment) {
        return Binder.get(environment).bind("witnyx.signup", SignUpProperties.class)
                .map(SignUpProperties::enabled).orElse(false);
    }
}
