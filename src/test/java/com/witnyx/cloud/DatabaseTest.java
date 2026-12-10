package com.witnyx.cloud;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.time.Instant;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Base class for tests that need PostgreSQL. One container is shared by every test class in the run, and its
 * data survives between tests (evidence cannot be deleted), so tests never assume an empty table.
 * Flyway connects as the container's superuser (the owner); the application connects as the
 * {@code witnyx_app} role, exactly as in production, so a missing grant fails the tests.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
@Import(DatabaseTestBeans.class)
public abstract class DatabaseTest {

    public static final String APP_ROLE = "witnyx_app";
    public static final String APP_PASSWORD = "app-test-password";
    public static final Instant TEST_START = Instant.parse("2026-11-16T07:15:00Z");

    /**
     * The one server. Every Spring context the run keeps cached holds a pool of 10 connections, so it allows 300
     * connections instead of PostgreSQL's default of 100, past which a new context, or the admin command's own
     * process, is refused. {@code fsync=off} is Testcontainers' own setting, kept.
     */
    protected static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:18-alpine")
            .withInitScript("db/test-init.sql")
            .withCommand("postgres", "-c", "fsync=off", "-c", "max_connections=300");

    static {
        POSTGRES.start();
    }

    private static final Set<String> OWN_DATABASES = ConcurrentHashMap.newKeySet();

    /**
     * A connection as the owner (the container's superuser), for checks the application role must not be able
     * to make, such as reading Flyway's history or disabling a trigger to simulate tampering.
     */
    protected static JdbcClient ownerJdbc() {
        return JdbcClient.create(new DriverManagerDataSource(
                POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword()));
    }

    /**
     * Makes a database of its own named {@code name} in the shared server, where, as in {@code db/test-init.sql}, no
     * role but the owner may create temporary tables, and points the context at it: the application role for the
     * application, the owner for Flyway. The demo's tests use it (plan M9c): the demo runs only on an empty database
     * of its own name.
     *
     * @throws IllegalArgumentException for a name that is not 1 to 63 lower-case letters, digits or {@code _},
     *                                  starting with a letter
     */
    public static void ownDatabase(DynamicPropertyRegistry registry, String name) {
        if (!name.matches("[a-z][a-z0-9_]{0,62}")) {
            throw new IllegalArgumentException("a database name of 1 to 63 of [a-z0-9_], starting with a letter");
        }
        JdbcClient owner = ownerJdbc();
        owner.sql("CREATE DATABASE " + name).update();
        OWN_DATABASES.add(name);
        owner.sql("REVOKE TEMPORARY ON DATABASE " + name + " FROM PUBLIC").update();
        String url = "jdbc:postgresql://" + POSTGRES.getHost() + ":"
                + POSTGRES.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT) + "/" + name;
        registry.add("spring.datasource.url", () -> url);
        registry.add("spring.datasource.username", () -> APP_ROLE);
        registry.add("spring.datasource.password", () -> APP_PASSWORD);
        registry.add("spring.flyway.url", () -> url);
        registry.add("spring.flyway.user", POSTGRES::getUsername);
        registry.add("spring.flyway.password", POSTGRES::getPassword);
    }

    /**
     * The databases {@link #ownDatabase} has made in the shared server in this run. The same migrations run there, so
     * a check of the whole server, such as who owns what, leaves them out.
     */
    protected static Set<String> ownDatabases() {
        return Set.copyOf(OWN_DATABASES);
    }

    /** A connection as the owner to a database of the shared server, such as one {@link #ownDatabase} made. */
    public static JdbcClient ownerJdbcAt(String jdbcUrl) {
        return JdbcClient.create(new DriverManagerDataSource(jdbcUrl, POSTGRES.getUsername(), POSTGRES.getPassword()));
    }

    @DynamicPropertySource
    static void databaseProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", () -> APP_ROLE);
        registry.add("spring.datasource.password", () -> APP_PASSWORD);
        registry.add("spring.flyway.url", POSTGRES::getJdbcUrl);
        registry.add("spring.flyway.user", POSTGRES::getUsername);
        registry.add("spring.flyway.password", POSTGRES::getPassword);
    }
}
