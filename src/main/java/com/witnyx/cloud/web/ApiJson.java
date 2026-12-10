package com.witnyx.cloud.web;

import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.jackson.autoconfigure.JsonMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.module.SimpleModule;
import tools.jackson.databind.ser.std.StdSerializer;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

/**
 * The API's times (plan C5A, ruling 12 and amendment A20): every {@link Instant} that Spring MVC writes as JSON is
 * {@code uuuu-MM-dd'T'HH:mm:ss.SSS'Z'}, in UTC with milliseconds, as the upload contract writes its
 * {@code receivedAt}. It is set on Spring Boot's JSON mapper, so it applies to every controller. The upload's answer
 * is unaffected: it writes its one time as text already ({@code DeployController}). The actuator writes with a mapper
 * of its own, and Spring Boot's error answer holds a {@code Date}.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class ApiJson {

    /** The one format of a time in an API answer. */
    public static final DateTimeFormatter INSTANT =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    @Bean
    JsonMapperBuilderCustomizer apiInstants() {
        return builder -> builder.addModule(new SimpleModule("witnyx-api-instants")
                .addSerializer(Instant.class, new InstantText()));
    }

    /** Writes an {@link Instant} as {@link #INSTANT} text. */
    static final class InstantText extends StdSerializer<Instant> {

        InstantText() {
            super(Instant.class);
        }

        @Override
        public void serialize(Instant value, JsonGenerator generator, SerializationContext context) {
            generator.writeString(INSTANT.format(value));
        }
    }
}
