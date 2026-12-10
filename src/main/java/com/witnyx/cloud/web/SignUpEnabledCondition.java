package com.witnyx.cloud.web;

import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

/**
 * Whether {@code witnyx.signup.enabled} is true, read as {@link SignUpProperties} reads it (plan M7): through the
 * same binder and its conversions, so {@code yes}, {@code on}, {@code 1} and a value with spaces mean what they mean
 * there. {@code @ConditionalOnProperty} compares the raw text instead, and the controller and the switch would then
 * disagree.
 */
final class SignUpEnabledCondition implements Condition {

    static final String PROPERTY = "witnyx.signup.enabled";

    @Override
    public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
        return Binder.get(context.getEnvironment()).bind(PROPERTY, Boolean.class).orElse(false);
    }
}
