package com.witnyx.cloud.demo;

import com.witnyx.cloud.CloudApplication;
import com.witnyx.cloud.DatabaseTest;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.server.context.WebServerInitializedEvent;
import org.springframework.context.ApplicationEvent;
import org.springframework.context.ApplicationListener;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * A refused start stops while the context is refreshed (plan M9c, ruling M9c-7, review focus 4): the {@code demo}
 * profile on a database whose name is not the demo's fails while its beans are made, before Tomcat listens, before
 * any job is scheduled and before the application's own code writes anything. The guard's bean is never lazy, so this
 * holds with Spring Boot's lazy initialization on too, where the guard would otherwise be made only for the seeder,
 * once the application is ready and listening. Each start runs as {@code compose.demo.yaml} runs the app: Flyway off,
 * the migrations applied before it as the owner, and the application role's connection. It never binds 8080: the
 * port is {@code 0}, any free one, should a start get that far.
 */
class DemoRefusalTest {

    /** The tables a refused start leaves empty. */
    private static final List<String> TABLES = List.of("tenants", "evidence_entries", "anchors", "api_keys");

    @Test
    void aRefusedStartNeverOpensItsPort(@TempDir Path artefacts) {
        assertRefusedBeforeListening(artefacts);
    }

    @Test
    void withLazyInitializationARefusedStartStillNeverOpensItsPort(@TempDir Path artefacts) {
        assertRefusedBeforeListening(artefacts, "--spring.main.lazy-initialization=true");
    }

    private static void assertRefusedBeforeListening(Path artefacts, String... moreArguments) {
        // A real install's database is witnyx; this one is witnyx_ and 32 hex digits, so never witnyx_demo.
        Map<String, Supplier<Object>> database = new HashMap<>();
        DatabaseTest.ownDatabase(database::put, "witnyx_" + UUID.randomUUID().toString().replace("-", ""));
        String url = value(database, "spring.datasource.url");
        Flyway.configure()
                .dataSource(url, value(database, "spring.flyway.user"), value(database, "spring.flyway.password"))
                .locations("classpath:db/migration")
                .placeholders(Map.of("app_role", DatabaseTest.APP_ROLE))
                .load()
                .migrate();
        List<String> arguments = new ArrayList<>(List.of(
                "--spring.datasource.url=" + url,
                "--spring.datasource.username=" + value(database, "spring.datasource.username"),
                "--spring.datasource.password=" + value(database, "spring.datasource.password"),
                "--spring.flyway.enabled=false",
                "--server.port=0",
                "--witnyx.artefacts.dir=" + artefacts));
        arguments.addAll(List.of(moreArguments));
        List<ApplicationEvent> listening = new CopyOnWriteArrayList<>();
        SpringApplicationBuilder demo = new SpringApplicationBuilder(CloudApplication.class)
                .profiles("demo")
                .registerShutdownHook(false)
                .listeners((ApplicationListener<ApplicationEvent>) event -> {
                    if (event instanceof WebServerInitializedEvent) {
                        listening.add(event);
                    }
                });

        assertThatThrownBy(() -> demo.run(arguments.toArray(String[]::new)).close())
                .rootCause()
                .isInstanceOf(IllegalStateException.class)
                .hasMessage(DemoGuard.MESSAGE);
        assertThat(listening).as("a web server initialized").isEmpty();
        JdbcClient owner = DatabaseTest.ownerJdbcAt(url);
        for (String table : TABLES) {
            assertThat(owner.sql("SELECT count(*) FROM " + table).query(Long.class).single()).as(table).isZero();
        }
    }

    private static String value(Map<String, Supplier<Object>> properties, String name) {
        return String.valueOf(properties.get(name).get());
    }
}
