package com.witnyx.cloud.admin;

import com.witnyx.cloud.CloudApplication;
import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.web.LoginLinks;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The real administration start (plan C5A, amendment A9): {@code CloudApplication.main} under the {@code admin}
 * profile, in a JVM of its own, as the runbooks' one-shot container runs it. The web settings are present and
 * turned on, as the owner's configuration file sets them for the app and the one-shot container reads them too;
 * the client secret is blank, as every administration line blanks it. The start needs no secret, no web server
 * exists, and standard output carries only the command's lines.
 */
class AdminStartTest extends DatabaseTest {

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    LoginLinks links;

    @Autowired
    MutableClock clock;

    @TempDir
    Path temp;

    @Test
    void identityListRunsUnderTheAdminProfileWithTheWebOnAndNoClientSecret() throws Exception {
        clock.set(TEST_START);
        UUID tenant = directory.createTenant("Admin start " + UUID.randomUUID()).id();
        String invited = identities.create(tenant, "Jane Doe", "admin-start-" + UUID.randomUUID() + "@example.com");
        clock.set(TEST_START.plusSeconds(1));
        String email = "admin-start-" + UUID.randomUUID() + "@example.com";
        String linked = identities.create(tenant, "John Roe", email);
        links.link("https://idp.example.com/realms/rl", "admin-start-" + UUID.randomUUID(), email, TEST_START);
        Path artefacts = Files.createDirectories(temp.resolve("artefacts"));
        Path errors = temp.resolve("stderr.txt");

        ProcessBuilder command = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("surefire.test.class.path", System.getProperty("java.class.path")),
                CloudApplication.class.getName(), "identity-list", tenant.toString())
                .redirectError(errors.toFile());
        Map<String, String> environment = command.environment();
        environment.keySet().removeIf(name -> name.startsWith("SPRING_") || name.startsWith("WITNYX_"));
        environment.putAll(Map.of(
                "SPRING_PROFILES_ACTIVE", "admin",
                "SPRING_DATASOURCE_URL", POSTGRES.getJdbcUrl(),
                "SPRING_DATASOURCE_USERNAME", APP_ROLE,
                "SPRING_DATASOURCE_PASSWORD", APP_PASSWORD,
                "WITNYX_ARTEFACTS_DIR", artefacts.toString(),
                "WITNYX_WEB_ENABLED", "true",
                "WITNYX_WEB_BASE_URL", "https://witnyx.example.com",
                "WITNYX_WEB_OIDC_ISSUER", "https://idp.example.com/realms/rl",
                "WITNYX_WEB_OIDC_CLIENTID", "witnyx",
                "WITNYX_OIDC_CLIENT_SECRET", ""));
        environment.putAll(Map.of(
                "WITNYX_WEB_OIDC_AUTHORIZATIONURI", "https://idp.example.com/realms/rl/auth",
                "WITNYX_WEB_OIDC_TOKENURI", "https://idp.example.com/realms/rl/token",
                "WITNYX_WEB_OIDC_JWKSETURI", "https://idp.example.com/realms/rl/certs"));

        Process process = command.start();
        process.getOutputStream().close();
        String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        boolean exited = process.waitFor(120, TimeUnit.SECONDS);

        assertThat(exited).as("the admin start ended").isTrue();
        assertThat(process.exitValue()).as("exit code; standard error: %s", Files.readString(errors)).isZero();
        assertThat(out.lines().toList()).containsExactly(
                "identity " + invited + " invited 2026-11-16T07:15:00.000Z",
                "identity " + linked + " linked 2026-11-16T07:15:01.000Z");
        assertThat(Files.readString(errors)).doesNotContain("witnyx.web").doesNotContain("Exception")
                .doesNotContain("Tomcat");
    }
}
