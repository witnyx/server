package com.witnyx.cloud.demo;

import com.witnyx.cloud.DatabaseTest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.util.UUID;

/**
 * Base class for tests of the demo as it runs (plan M9c): the {@code demo} profile alone, so the settings are
 * {@code application-demo.yml}'s and the clock is the system's, as in {@code compose.demo.yaml}. Each Spring context
 * gets a database of its own in the shared server, named with the guard's prefix ({@link DemoGuard#DATABASE_PREFIX}),
 * so the demo starts on an empty database and seeds it; a free port, set as {@code server.port} and as
 * {@code WITNYX_DEMO_PORT}, from which the demo's addresses are built before the server starts (as in
 * {@code WebTest}); and a temporary folder for the artefacts. A class that needs to see the start itself takes a
 * context of its own with a {@code @TestPropertySource}: every other subclass shares one, which may have started
 * before it.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("demo")
public abstract class DemoTest {

    @Autowired
    private Environment environment;

    @Autowired
    private DemoSignInCode signInCode;

    @DynamicPropertySource
    static void demoProperties(DynamicPropertyRegistry registry) throws IOException {
        String database = DemoGuard.DATABASE_PREFIX + "_" + UUID.randomUUID().toString().replace("-", "");
        DatabaseTest.ownDatabase(registry, database);
        int port = freePort();
        registry.add("server.port", () -> port);
        registry.add("WITNYX_DEMO_PORT", () -> port);
        String artefacts = Files.createTempDirectory("witnyx-demo-artefacts").toString();
        registry.add("witnyx.artefacts.dir", () -> artefacts);
    }

    /** The port the demo serves on. */
    protected int port() {
        return environment.getRequiredProperty("server.port", Integer.class);
    }

    /** The demo's address, {@code witnyx.web.base-url}. */
    protected String baseUrl() {
        return "http://127.0.0.1:" + port();
    }

    /** A connection as the owner to this context's database. */
    protected JdbcClient ownerJdbc() {
        return DatabaseTest.ownerJdbcAt(environment.getRequiredProperty("spring.datasource.url"));
    }

    /** This start's sign-in code. */
    protected String code() {
        return signInCode.value();
    }

    private static int freePort() {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
