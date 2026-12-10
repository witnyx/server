package com.witnyx.cloud;

import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

/**
 * Replaces the real clock and sleeper for every {@link DatabaseTest}. The context is shared, so each test sets
 * the clock it needs. It is a top-level class, imported by {@link DatabaseTest}, rather than a nested one: Spring
 * Framework 7.1 starts treating a test class's nested configuration classes as its default configuration.
 */
@TestConfiguration(proxyBeanMethods = false)
public class DatabaseTestBeans {

    @Bean
    @Primary
    MutableClock testClock() {
        return new MutableClock(DatabaseTest.TEST_START);
    }

    @Bean
    @Primary
    RecordingSleeper testSleeper() {
        return new RecordingSleeper();
    }
}
