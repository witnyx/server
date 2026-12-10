package com.witnyx.cloud.alert;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

import java.net.URI;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;

/**
 * Acknowledge tokens with a key, for tests that open the acknowledge page over HTTP. The test profile keeps alerts
 * off, so the application's own {@link AckTokens} answers {@code INVALID} to everything; this primary bean signs
 * and verifies with a random key of this run instead. Only {@link AckTokens} changes: the application's
 * {@link AlertProperties} stay disabled, so nothing else starts sending alerts. A top-level class imported by the
 * test, like {@code DatabaseTestBeans}, for the same reason.
 */
@TestConfiguration(proxyBeanMethods = false)
public class EnabledAckTokens {

    static final AlertProperties PROPERTIES = new AlertProperties(true, "alerts@example.com",
            URI.create("http://127.0.0.1"), randomKey(), Duration.ofDays(30), 24, 50);

    @Bean
    @Primary
    AckTokens enabledAckTokens(Clock clock) {
        return new AckTokens(PROPERTIES, clock);
    }

    private static String randomKey() {
        byte[] key = new byte[AlertProperties.MIN_KEY_BYTES];
        new SecureRandom().nextBytes(key);
        return Base64.getEncoder().encodeToString(key);
    }
}
