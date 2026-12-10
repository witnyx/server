package com.witnyx.cloud.web;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.TestOidcProvider;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Base class for tests of the web app's API (plan C5A, interface 3 and amendment A8): the web on, signed in through
 * {@link TestOidcProvider}. Each Spring context gets a free port of its own, set as {@code server.port} and in
 * {@code witnyx.web.base-url}, since the provider's redirect address is built from the base URL before the
 * server starts. The web app is a small temporary folder, unless a subclass sets {@link #APP_LOCATION}: the
 * end-to-end tests serve the real build. The injected clock starts each test at {@link #TEST_START}.
 */
public abstract class WebTest extends DatabaseTest {

    /** The provider every web test signs in with. */
    protected static final TestOidcProvider PROVIDER = TestOidcProvider.shared();

    /** The web app's page in the temporary folder. */
    protected static final String INDEX = "<!doctype html><title>Witnyx</title><div id=\"root\"></div>";

    /**
     * The setting a subclass's own {@code @DynamicPropertySource} sets to serve another web app than the folder of
     * {@link #INDEX}. Spring calls a subclass's {@code @DynamicPropertySource} before this class's, so a value the
     * subclass gave {@code witnyx.web.app-location} itself would be replaced here; this class reads it through
     * this one.
     */
    protected static final String APP_LOCATION = "witnyx.test.app-location";

    /** The display name {@link #newPerson} gives. */
    protected static final String PERSON_NAME = "Web Test Person";

    private static final Path APP = webApp();

    @LocalServerPort
    protected int port;

    @Autowired
    protected TenantDirectory directory;

    @Autowired
    protected IdentityDirectory identities;

    @Autowired
    protected MutableClock clock;

    /** Real evidence for the test's tenants: deploys, upload gaps and findings; a new one for each test. */
    protected EvidenceFixtures fixtures;

    @Autowired
    private DeployRecorder recorder;

    @Autowired
    private ApiKeys keys;

    @Autowired
    private EvidenceLog evidence;

    @Autowired
    private FindingStore findings;

    /** A test reads its tenant's chain in that tenant's scope: row-level security shows it only there (plan M9b). */
    @Autowired
    protected TenantScope scope;

    @DynamicPropertySource
    static void webProperties(DynamicPropertyRegistry registry) {
        int port = freePort();
        registry.add("server.port", () -> port);
        PROVIDER.springProperties(URI.create("http://localhost:" + port))
                .forEach((name, value) -> registry.add(name, () -> value));
        registry.add("witnyx.web.app-location", () -> "${" + APP_LOCATION + ":" + APP.toUri() + "}");
    }

    @BeforeEach
    protected void startTheWebTest() {
        clock.set(TEST_START);
        fixtures = new EvidenceFixtures(recorder, keys, evidence, findings, directory, scope);
    }

    /** A new tenant with a unique name. */
    protected TenantInfo newTenant() {
        return directory.createTenant("Web test " + UUID.randomUUID());
    }

    /** A new person of {@code tenant} named {@link #PERSON_NAME}, invited with {@code email}; their identity id. */
    protected UUID newPerson(UUID tenant, String email) {
        return UUID.fromString(identities.create(tenant, PERSON_NAME, email).substring("user:".length()));
    }

    /** An email address no other test uses. */
    protected static String newEmail() {
        return "person-" + UUID.randomUUID() + "@example.com";
    }

    /** A provider subject no other test uses. */
    protected static String newSubject() {
        return "subject-" + UUID.randomUUID();
    }

    /** Signs in through the provider as {@code subject} with the verified {@code email}; asserts nothing. */
    protected WebSession signIn(String subject, String email) {
        PROVIDER.signInAs(subject, email, true, "Provider Name");
        return WebSession.signIn(port, PROVIDER);
    }

    /** A new tenant, a new person in it, and their signed-in session. */
    protected SignedIn signedIn() {
        return signedIn(newTenant().id());
    }

    /** A new person of {@code tenant} and their signed-in session; fails unless the sign-in lands on {@code /}. */
    protected SignedIn signedIn(UUID tenant) {
        String email = newEmail();
        UUID identity = newPerson(tenant, email);
        String subject = newSubject();
        WebSession session = signIn(subject, email);
        assertThat(session.landing()).as("where the sign-in ended").isEqualTo(URI.create("/"));
        return new SignedIn(tenant, identity, subject, email, session);
    }

    /**
     * A signed-in person.
     *
     * @param tenant   their tenant
     * @param identity their identity id
     * @param subject  their account's subject at the provider
     * @param email    their verified email address
     * @param session  their signed-in session
     */
    protected record SignedIn(UUID tenant, UUID identity, String subject, String email, WebSession session) {

        /** The person as evidence names them. */
        public String actor() {
            return "user:" + identity;
        }
    }

    private static int freePort() {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static Path webApp() {
        try {
            Path app = Files.createTempDirectory("witnyx-web-test");
            Files.writeString(app.resolve("index.html"), INDEX);
            return app;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
