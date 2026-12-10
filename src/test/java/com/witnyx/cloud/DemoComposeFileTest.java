package com.witnyx.cloud;

import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Guards compose.demo.yaml (plan M9c, ruling M9c-9): the demo's three services, its image pair, its one loopback port,
 * the data that is kept nowhere, and the lines it takes from compose.yaml unchanged.
 */
class DemoComposeFileTest {

    private static String read(String path) throws IOException {
        return Files.readString(Path.of(path), StandardCharsets.UTF_8);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> demo() throws IOException {
        return new Yaml().load(read("compose.demo.yaml"));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Map<String, Object>> services(Map<String, Object> compose) {
        return (Map<String, Map<String, Object>>) compose.get("services");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Map<String, Object>> productionServices() throws IOException {
        return services(new Yaml().load(read("compose.yaml")));
    }

    @Test
    void theProjectIsWitnyxDemoWithThreeServices() throws IOException {
        Map<String, Object> compose = demo();
        assertThat(compose.get("name")).isEqualTo("witnyx-demo");
        assertThat(services(compose).keySet()).containsExactlyInAnyOrder("db", "migrate", "app");
    }

    /**
     * The demo starts the released image of the version its commit names (plan M9d, Decision 2): the anchor's default
     * is deploy/env.example's APP_VERSION, Compose pulls it when it is not on the machine, and WITNYX_IMAGE and
     * APP_VERSION run a local build instead. migrate and the app both take the anchor.
     */
    @Test
    @SuppressWarnings("unchecked")
    void theDemoPullsTheReleasedImageOfItsVersion() throws IOException {
        List<String> versions = read("deploy/env.example").lines().filter(line -> line.startsWith("APP_VERSION="))
                .map(line -> line.substring("APP_VERSION=".length())).toList();
        assertThat(versions).singleElement().asString().matches("[0-9]+\\.[0-9]+\\.[0-9]+");
        String image = "${WITNYX_IMAGE:-ghcr.io/witnyx/server}:${APP_VERSION:-" + versions.getFirst() + "}";

        Map<String, Object> compose = demo();
        assertThat((Map<String, Object>) compose.get("x-demo-image")).isEqualTo(Map.of("image", image));
        for (String name : List.of("migrate", "app")) {
            assertThat(services(compose).get(name)).as(name).containsEntry("image", image)
                    .doesNotContainKey("pull_policy");
        }
        String text = read("compose.demo.yaml");
        assertThat(text.lines().filter(line -> line.equals("    <<: *demo-image"))).hasSize(2);
        assertThat(text).containsOnlyOnce("image: ${WITNYX_IMAGE").doesNotContain("pull_policy");
    }

    @Test
    void thePortIsOnLoopbackOnly() throws IOException {
        Map<String, Map<String, Object>> services = services(demo());
        assertThat(services.get("app").get("ports")).isEqualTo(List.of("127.0.0.1:${WITNYX_DEMO_PORT:-8080}:8080"));
        assertThat(services.get("db")).doesNotContainKey("ports");
        assertThat(services.get("migrate")).doesNotContainKey("ports");
    }

    @Test
    @SuppressWarnings("unchecked")
    void nothingIsKept() throws IOException {
        Map<String, Object> compose = demo();
        assertThat(compose).doesNotContainKey("volumes");
        Map<String, Map<String, Object>> services = services(compose);
        assertThat(services.get("db").get("tmpfs")).isEqualTo(List.of("/var/lib/postgresql:size=512m"));
        List<Object> volumes = new java.util.ArrayList<>();
        for (Map<String, Object> service : services.values()) {
            if (service.get("volumes") != null) {
                volumes.addAll((List<Object>) service.get("volumes"));
            }
            assertThat(service).doesNotContainKey("env_file");
        }
        assertThat(volumes).containsExactly("./deploy/db-init:/docker-entrypoint-initdb.d:ro");
    }

    @Test
    @SuppressWarnings("unchecked")
    void theAppRunsTheDemoProfile() throws IOException {
        Map<String, Object> environment = (Map<String, Object>) services(demo()).get("app").get("environment");
        assertThat(environment.get("SPRING_PROFILES_ACTIVE")).isEqualTo("demo");
        assertThat(environment.get("SPRING_FLYWAY_ENABLED")).isEqualTo("false");
    }

    @Test
    void theDbIsComposeYamlsDb() throws IOException {
        Map<String, Object> demoDb = services(demo()).get("db");
        Map<String, Object> production = productionServices().get("db");
        for (String key : List.of("image", "cap_drop", "cap_add", "security_opt")) {
            assertThat(demoDb.get(key)).as(key).isNotNull().isEqualTo(production.get(key));
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void theHealthChecksAreComposeYamls() throws IOException {
        Map<String, Map<String, Object>> demo = services(demo());
        Map<String, Map<String, Object>> production = productionServices();
        assertThat(demo.get("app").get("healthcheck")).isNotNull().isEqualTo(production.get("app").get("healthcheck"));

        Map<String, Object> demoDb = (Map<String, Object>) demo.get("db").get("healthcheck");
        Map<String, Object> productionDb = (Map<String, Object>) production.get("db").get("healthcheck");
        assertThat(demoDb).isNotNull();
        List<String> test = (List<String>) productionDb.get("test");
        assertThat(demoDb.get("test")).isEqualTo(List.of(test.get(0), test.get(1).replaceAll("-d witnyx$", "-d witnyx_demo")));
        assertThat(test.get(1)).endsWith("-d witnyx");
        for (String key : List.of("interval", "timeout", "retries")) {
            assertThat(demoDb.get(key)).as(key).isEqualTo(productionDb.get(key));
        }
    }

    @Test
    void migrateAndTheAppKeepComposeYamlsLimits() throws IOException {
        Map<String, Map<String, Object>> demo = services(demo());
        Map<String, Map<String, Object>> production = productionServices();
        for (String name : List.of("migrate", "app")) {
            for (String key : List.of("read_only", "cap_drop", "security_opt", "depends_on")) {
                assertThat(demo.get(name).get(key)).as(name + "." + key).isNotNull()
                        .isEqualTo(production.get(name).get(key));
            }
        }
        assertThat(demo.get("migrate").get("tmpfs")).as("migrate.tmpfs").isNotNull()
                .isEqualTo(production.get("migrate").get("tmpfs"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theDatabaseIsTheGuardsOwn() throws IOException {
        Map<String, Map<String, Object>> services = services(demo());
        Map<String, Object> db = (Map<String, Object>) services.get("db").get("environment");
        assertThat(db.get("POSTGRES_DB")).isEqualTo("witnyx_demo");
        for (String name : List.of("migrate", "app")) {
            Map<String, Object> environment = (Map<String, Object>) services.get(name).get("environment");
            assertThat((String) environment.get("SPRING_DATASOURCE_URL")).endsWith("/witnyx_demo");
        }
    }

    @Test
    void theReadmeHasTheCommandAndTheAddress() throws IOException {
        String readme = read("README.md");
        assertThat(readme).contains("\n## Try it\n")
                .contains("docker compose -f compose.demo.yaml up")
                .contains("http://127.0.0.1:8080")
                .contains("demo: sign in with code");
    }
}
