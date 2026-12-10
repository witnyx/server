package com.witnyx.cloud;

import com.witnyx.cloud.admin.AdminCommands;
import com.witnyx.cloud.time.Sleeper;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import org.springframework.scheduling.annotation.EnableScheduling;

import java.time.Clock;
import java.util.List;

/**
 * The Witnyx hosted service: one Spring Boot application with scheduled jobs (spec section 5). Spring Boot's
 * in-memory user is left out: nothing signs in with a password, and Boot would log the password it generates for it.
 */
@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
@EnableScheduling
@ConfigurationPropertiesScan
public class CloudApplication {

    public static void main(String[] args) {
        ConfigurableApplicationContext context = SpringApplication.run(CloudApplication.class, args);
        if (migrateOnly(context.getEnvironment())) {
            LoggerFactory.getLogger(CloudApplication.class).info("migrate: database migrations applied; exiting");
            System.exit(SpringApplication.exit(context));
        }
        if (adminOnly(context.getEnvironment())) {
            List<String> arguments = context.getBean(ApplicationArguments.class).getNonOptionArgs();
            int code = context.getBean(AdminCommands.class).run(arguments, System.out, System.err);
            System.exit(SpringApplication.exit(context, () -> code));
        }
    }

    /** True under the {@code migrate} profile: the one-shot service that applies migrations with owner credentials. */
    static boolean migrateOnly(Environment environment) {
        return environment.matchesProfiles("migrate");
    }

    /** True under the {@code admin} profile: the one-shot service that runs one administration command. */
    static boolean adminOnly(Environment environment) {
        return environment.matchesProfiles("admin");
    }

    /** Every recorded time comes from this clock, so tests can replace it. */
    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    /** Every wait between retries goes through this sleeper, so tests can replace it. */
    @Bean
    Sleeper sleeper() {
        return Sleeper.real();
    }
}
