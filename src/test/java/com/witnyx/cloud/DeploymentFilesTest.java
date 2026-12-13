package com.witnyx.cloud;

import com.witnyx.cloud.summary.SummaryProperties;
import com.witnyx.cloud.web.WebProperties;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySource;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import org.springframework.boot.convert.DurationStyle;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.ClassPathResource;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static com.witnyx.cloud.DocumentChecks.assertTheCodeWritesEach;
import static com.witnyx.cloud.DocumentChecks.quotedLines;
import static com.witnyx.cloud.DocumentChecks.read;
import static com.witnyx.cloud.DocumentChecks.section;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Guards the deployment files and the runbook's commands against drifting from the plan's rules: pinned images, no
 * root, no public port but the proxy's, the image built with the core from the pom, admin runs without any
 * of the five secrets and with alerts off, the dossier export bound to the export folder of the image's user, the
 * check key off the process list, backup counts for every table the migrations create, the row-level security check
 * of the restore drill for every table that has it, the web app's settings in the configuration example and the C5A
 * runbook, and the proxy and the containers' least rights (plan C5B1), with the C5B1 runbook's going-public step and
 * log lines, the C5B2 runbook's upgrade and log lines (plan C5B2), and no folder of the owner's
 * machine in any runbook.
 */
class DeploymentFilesTest {

    private static final Pattern IMAGE_LINE = Pattern.compile("(?m)^\\s*(?:FROM|image:)\\s+(\\S+)");
    private static final Pattern USES_LINE = Pattern.compile("(?m)^\\s*-?\\s*uses:\\s+(\\S+)");
    private static final List<String> LEDGER_SECRETS = List.of("WITNYX_GITHUB_TOKEN", "WITNYX_NVD_API_KEY");
    private static final List<String> ALERT_SECRETS = List.of("WITNYX_SMTP_PASSWORD", "WITNYX_ACK_KEY");
    private static final List<String> WEB_SECRETS = List.of("WITNYX_OIDC_CLIENT_SECRET");
    private static final List<String> APP_SECRETS = Stream.of(LEDGER_SECRETS, ALERT_SECRETS, WEB_SECRETS)
            .flatMap(List::stream).toList();
    private static final String ADMIN_RUN = "run --rm -T -e SPRING_PROFILES_ACTIVE=admin"
            + " -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY="
            + " -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app ";
    /** The one option a command that writes a file adds (plan C4): the owner's export folder, bound at /exports. */
    private static final String EXPORT_MOUNT = " -v /opt/witnyx/exports:/exports";
    /**
     * A setting's key that would hold a secret: a token, an API key, the acknowledge key, a password or a secret. An
     * address ending {@code -uri}, such as the OIDC provider's {@code token-uri}, is not one.
     */
    private static final Pattern SECRET_KEY =
            Pattern.compile("(?i)(?!.*-uri$).*(token|api-key|ack-key|password|secret).*");

    /** .dockerignore: the image's build sees only the jar, the notice scripts/notice.sh builds, and the licence. */
    private static final String DOCKER_CONTEXT = "*\n!target/witnyx-cloud.jar\n!target/NOTICE\n!LICENSE\n";
    private static final String REPOSITORIES = """

            <repositories>
                <repository>
                    <id>central</id>
                    <url>https://repo.maven.apache.org/maven2</url>
                    <snapshots>
                        <enabled>false</enabled>
                    </snapshots>
                </repository>
                <repository>
                    <id>witnyx</id>
                    <url>https://maven.witnyx.dev</url>
                    <releases>
                        <checksumPolicy>fail</checksumPolicy>
                    </releases>
                    <snapshots>
                        <enabled>false</enabled>
                    </snapshots>
                </repository>
            </repositories>
        """;

    /** The proxy's image (plan C5B1, Global Constraints), pinned by its index digest. */
    private static final String CADDY_IMAGE =
            "caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7";

    /** The example's {@code witnyx} section as committed: empty when every block in it is comment. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> committedWitnyx(Map<String, Object> committed) {
        Object witnyx = committed == null ? null : committed.get("witnyx");
        return witnyx == null ? Map.of() : (Map<String, Object>) witnyx;
    }

    /** Whether the IPv4 {@code address} is in {@code cidr}. */
    private static boolean inSubnet(String address, String cidr) {
        int prefix = Integer.parseInt(cidr.substring(cidr.indexOf('/') + 1));
        long mask = prefix == 0 ? 0 : 0xFFFFFFFFL << (32 - prefix) & 0xFFFFFFFFL;
        return (ipv4(address) & mask) == (ipv4(cidr.substring(0, cidr.indexOf('/'))) & mask);
    }

    private static long ipv4(String address) {
        long value = 0;
        for (String part : address.split("\\.")) {
            value = value << 8 | Integer.parseInt(part);
        }
        return value;
    }

    @Test
    void dockerfileBaseImageIsPinnedByDigestAndRunsAsNonRoot() throws IOException {
        String dockerfile = read("Dockerfile");
        assertThat(images(dockerfile)).isNotEmpty().allMatch(image -> image.contains("@sha256:"));
        assertThat(dockerfile).contains("USER 10001:10001");
    }

    /**
     * Compose pulls the released image of APP_VERSION when it is not on the machine (plan M9d, Decision 2): migrate
     * and the app name it with no pull_policy, so Compose's default applies, and WITNYX_IMAGE=witnyx-server runs a
     * local build instead. Every other image is pinned by digest.
     */
    @Test
    @SuppressWarnings("unchecked")
    void composePullsTheReleasedImageUnlessToldOtherwise() throws IOException {
        String compose = read("compose.yaml");
        Map<String, Map<String, Object>> services =
                (Map<String, Map<String, Object>>) new Yaml().<Map<String, Object>>load(compose).get("services");
        String server = "${WITNYX_IMAGE:-ghcr.io/witnyx/server}:${APP_VERSION:?set APP_VERSION in deploy/.env}";
        for (String name : List.of("migrate", "app")) {
            assertThat(services.get(name)).as(name).containsEntry("image", server).doesNotContainKey("pull_policy");
        }
        assertThat(services.values().stream().map(service -> (String) service.get("image")))
                .filteredOn(image -> !server.equals(image))
                .isNotEmpty()
                .allMatch(image -> image != null && image.contains("@sha256:"));
        assertThat(compose).doesNotContain("pull_policy");
    }

    @Test
    @SuppressWarnings("unchecked")
    void composeKeepsPortsPrivateOwnerCredentialsOutOfTheAppAndEvidenceVolumesExternal() throws IOException {
        Map<String, Object> compose = new Yaml().load(read("compose.yaml"));
        Map<String, Map<String, Object>> services = (Map<String, Map<String, Object>>) compose.get("services");

        assertThat(services.get("db")).doesNotContainKey("ports");
        assertThat(services.get("migrate")).doesNotContainKey("ports");

        Map<String, Object> app = services.get("app");
        for (Object port : (List<Object>) app.getOrDefault("ports", List.of())) {
            if (port instanceof Map<?, ?> longForm) {
                assertThat(longForm.get("host_ip")).isEqualTo("127.0.0.1");
            } else {
                assertThat(port.toString()).startsWith("127.0.0.1:");
            }
        }

        Map<String, Object> environment = (Map<String, Object>) app.get("environment");
        assertThat(environment.toString()).doesNotContain("DB_OWNER_PASSWORD");
        assertThat(environment.get("SPRING_FLYWAY_ENABLED")).isEqualTo("false");
        Map<String, Map<String, Object>> dependsOn = (Map<String, Map<String, Object>>) app.get("depends_on");
        assertThat(dependsOn.get("migrate")).containsEntry("condition", "service_completed_successfully");

        // The evidence and the proxy's certificates are external; Caddy's copy of its configuration is not.
        Map<String, Map<String, Object>> volumes = (Map<String, Map<String, Object>>) compose.get("volumes");
        assertThat(volumes.keySet()).containsExactlyInAnyOrder("db-data", "artefacts", "proxy-data", "proxy-config");
        for (String kept : List.of("db-data", "artefacts", "proxy-data")) {
            assertThat(volumes.get(kept)).as(kept).containsEntry("external", true);
        }
        assertThat(volumes.get("proxy-config")).isNull();
    }

    /**
     * On "docker compose stop" or an upgrade, the scheduler waits up to 90 s for a running job, and compose waits
     * 120 s before it kills the app, so a run in progress can finish its current write.
     */
    @Test
    @SuppressWarnings("unchecked")
    void theAppGetsTimeToFinishARunningJobBeforeItIsKilled() throws IOException {
        Binder main = new Binder(ConfigurationPropertySources.from(
                new YamlPropertySourceLoader().load("main", new ClassPathResource("application.yml"))));
        assertThat(main.bind("spring.task.scheduling.shutdown.await-termination", Boolean.class).get()).isTrue();
        Duration awaitTermination = main.bind("spring.task.scheduling.shutdown.await-termination-period",
                Duration.class).get();
        assertThat(awaitTermination).isEqualTo(Duration.ofSeconds(90));

        Map<String, Object> compose = new Yaml().load(read("compose.yaml"));
        Map<String, Map<String, Object>> services = (Map<String, Map<String, Object>>) compose.get("services");
        Object grace = services.get("app").get("stop_grace_period");
        assertThat(grace).isEqualTo("120s");
        assertThat(DurationStyle.detectAndParse(grace.toString())).isGreaterThan(awaitTermination);
    }

    @Test
    @SuppressWarnings("unchecked")
    void everyServiceRotatesItsDockerLog() throws IOException {
        Map<String, Object> compose = new Yaml().load(read("compose.yaml"));
        Map<String, Map<String, Object>> services = (Map<String, Map<String, Object>>) compose.get("services");

        assertThat(services.keySet()).containsExactlyInAnyOrder("db", "migrate", "app", "proxy");
        services.forEach((name, service) -> {
            Map<String, Object> logging = (Map<String, Object>) service.get("logging");
            assertThat(logging).as("logging of service %s", name).isNotNull()
                    .containsEntry("driver", "json-file");
            assertThat((Map<String, Object>) logging.get("options")).as("log options of service %s", name)
                    .containsEntry("max-size", "10m")
                    .containsEntry("max-file", "5");
        });
    }

    /**
     * The proxy (plan C5B1, rulings 3 and 14, amendments A1 and A4) runs only in the profile "public", and is then the
     * only service with a public port: 80 and 443 on IPv4 only, so Docker opens no IPv6 listener. The app keeps its
     * loopback port for the SSH tunnel, and the proxy reads its Caddyfile without being able to change it.
     */
    @Test
    @SuppressWarnings("unchecked")
    void theProxyAloneIsPublicOnIpv4OnlyAndOnlyInTheProfilePublic() throws IOException {
        Map<String, Object> compose = new Yaml().load(read("compose.yaml"));
        Map<String, Map<String, Object>> services = (Map<String, Map<String, Object>>) compose.get("services");

        Map<String, Object> proxy = services.get("proxy");
        assertThat(proxy.get("image")).isEqualTo(CADDY_IMAGE);
        assertThat(proxy.get("profiles")).isEqualTo(List.of("public"));
        assertThat(proxy.get("ports")).isEqualTo(List.of("0.0.0.0:80:80", "0.0.0.0:443:443"));
        assertThat((List<String>) proxy.get("volumes")).contains("./deploy/proxy/Caddyfile:/etc/caddy/Caddyfile:ro");
        assertThat(services.get("app").get("ports")).isEqualTo(List.of("127.0.0.1:8080:8080"));
        services.forEach((name, service) -> {
            if (!name.equals("proxy")) {
                assertThat(service.get("profiles")).as("profiles of service %s", name).isNull();
            }
        });
    }

    /**
     * Forwarded headers are believed from the proxy's address only (amendments A2 and A3): the app's
     * WITNYX_PROXY_ADDRESS is the proxy's fixed address as a /32. That address is inside edge's subnet and outside
     * the range Docker gives other containers, so the app or an admin run can never take it. edge has no IPv6 and is
     * not internal (the proxy reaches Let's Encrypt through it); the proxy is on edge alone, so it cannot reach the
     * database, and the app is on both networks.
     */
    @Test
    @SuppressWarnings("unchecked")
    void theProxysAddressIsTheOneTheAppTrustsAndNoOtherContainerCanTakeIt() throws IOException {
        Map<String, Object> compose = new Yaml().load(read("compose.yaml"));
        Map<String, Map<String, Object>> services = (Map<String, Map<String, Object>>) compose.get("services");
        Map<String, Map<String, Object>> networks = (Map<String, Map<String, Object>>) compose.get("networks");

        assertThat(networks.keySet()).containsExactly("edge");
        Map<String, Object> edge = networks.get("edge");
        assertThat(edge).doesNotContainKey("enable_ipv6").doesNotContainKey("internal");
        List<Map<String, Object>> pools = (List<Map<String, Object>>) ((Map<String, Object>) edge.get("ipam"))
                .get("config");
        assertThat(pools).containsExactly(Map.of("subnet", "172.31.255.0/28", "ip_range", "172.31.255.8/29"));

        Map<String, Object> proxyNetworks = (Map<String, Object>) services.get("proxy").get("networks");
        assertThat(proxyNetworks.keySet()).containsExactly("edge");
        String address = (String) ((Map<String, Object>) proxyNetworks.get("edge")).get("ipv4_address");
        assertThat(address).isEqualTo("172.31.255.2");
        assertThat(inSubnet(address, "172.31.255.0/28")).isTrue();
        assertThat(inSubnet(address, "172.31.255.8/29")).isFalse();
        assertThat(services.get("app").get("networks")).isEqualTo(List.of("default", "edge"));
        Map<String, Object> environment = (Map<String, Object>) services.get("app").get("environment");
        assertThat(environment.get("WITNYX_PROXY_ADDRESS")).isEqualTo(address + "/32");
    }

    /**
     * The Caddyfile reads two settings from deploy/.env, through compose, four that ProxyTest sets (amendment A14), of
     * which the app pod on Kubernetes sets UPSTREAM too, and the two hooks of the Kubernetes mode (plan K1, ruling R5);
     * compose sets none of those six. The proxy's settings have an empty default and never stop a compose command
     * (amendment A4): until the owner goes public they are empty, and every admin run must still work.
     */
    @Test
    @SuppressWarnings("unchecked")
    void composeGivesTheProxyItsTwoSettingsWithAnEmptyDefaultAndNoneOfTheTestsOwn() throws IOException {
        java.util.Set<String> read = new java.util.TreeSet<>();
        Pattern.compile("\\{\\$([A-Z_]+)").matcher(read("deploy/proxy/Caddyfile")).results()
                .forEach(result -> read.add(result.group(1)));
        List<String> testOnly = List.of("CADDY_TLS", "UPSTREAM", "UPSTREAM_HEADER_TIMEOUT", "UPLOAD_HEADER_TIMEOUT");
        // Kubernetes only: compose sets neither.
        List<String> kubernetesOnly = List.of("CADDY_SERVER_OPTIONS", "CADDY_UPSTREAM_OPTIONS");
        List<String> notFromCompose = Stream.concat(testOnly.stream(), kubernetesOnly.stream()).toList();
        assertThat(read).containsExactlyInAnyOrder(Stream.concat(Stream.of("SITE_ADDRESS", "ACME_EMAIL"),
                notFromCompose.stream()).toArray(String[]::new));

        String text = read("compose.yaml");
        Map<String, Object> compose = new Yaml().load(text);
        Map<String, Map<String, Object>> services = (Map<String, Map<String, Object>>) compose.get("services");
        assertThat((Map<String, Object>) services.get("proxy").get("environment")).isEqualTo(Map.of(
                "SITE_ADDRESS", "${WITNYX_PUBLIC_HOST:-}",
                "ACME_EMAIL", "${WITNYX_ACME_EMAIL:-}"));
        for (String name : notFromCompose) {
            assertThat(text).as(name).doesNotContainPattern("\\b" + name + "\\b");
        }
        Map<String, Map<String, Object>> volumes = (Map<String, Map<String, Object>>) compose.get("volumes");
        assertThat(volumes.get("proxy-data")).containsEntry("name", "${WITNYX_PROXY_VOLUME:-}");
        assertThat(services.get("proxy").toString()).doesNotContain(":?");
    }

    /**
     * Every service runs with the least rights it needs (plan C5B1, ruling 14, amendment A26): no new privileges
     * anywhere and no capability but the four the database's entrypoint needs to prepare its folder and drop to its own
     * user; the app, the migration and the proxy cannot write their file systems, and the proxy is not root. The app
     * writes to /tmp (Tomcat's work folder and spooled uploads) and the migration to an empty folder of the image's
     * user, both in memory. The proxy's network may reuse a port to the app a second after it closed, and has 64,512
     * of them, so a burst cannot use them up (ruling R28).
     */
    @Test
    @SuppressWarnings("unchecked")
    void everyServiceRunsWithTheLeastRightsItNeeds() throws IOException {
        Map<String, Object> compose = new Yaml().load(read("compose.yaml"));
        Map<String, Map<String, Object>> services = (Map<String, Map<String, Object>>) compose.get("services");

        services.forEach((name, service) -> {
            assertThat(service.get("security_opt")).as("security_opt of %s", name)
                    .isEqualTo(List.of("no-new-privileges:true"));
            assertThat(service.get("cap_drop")).as("cap_drop of %s", name).isEqualTo(List.of("ALL"));
            assertThat(service).as("service %s", name).doesNotContainKey("privileged");
        });
        assertThat(services.get("db").get("cap_add"))
                .isEqualTo(List.of("CHOWN", "DAC_READ_SEARCH", "SETGID", "SETUID"));
        for (String name : List.of("migrate", "app", "proxy")) {
            assertThat(services.get(name)).as("service %s", name).containsEntry("read_only", true)
                    .doesNotContainKey("cap_add");
        }
        assertThat(services.get("app").get("tmpfs")).isEqualTo(List.of("/tmp:size=512m,mode=1777"));
        assertThat(services.get("migrate").get("tmpfs")).isEqualTo(List.of("/tmp:size=64m,mode=1777",
                "/var/lib/witnyx/artefacts:size=1m,uid=10001,gid=10001,mode=0700"));
        assertThat(read("Dockerfile")).contains("USER 10001:10001");

        Map<String, Object> proxy = services.get("proxy");
        assertThat(proxy.get("user")).isEqualTo("1000:1000");
        assertThat(proxy.get("sysctls")).isEqualTo(Map.of("net.ipv4.ip_unprivileged_port_start", 0,
                "net.ipv4.tcp_tw_reuse", 1, "net.ipv4.ip_local_port_range", "1024 65535"));
        assertThat((List<String>) proxy.get("volumes")).contains("proxy-data:/data", "proxy-config:/config");
    }

    /**
     * Docker knows when the app and the proxy are healthy (amendment A26): the app's readiness probe over bash's
     * /dev/tcp (the image has no curl), healthy only on HTTP 200, after a start period; the proxy's site port, which
     * answers /actuator itself. The proxy starts after the app is healthy. The app and the database have a memory limit
     * (amendment A11), and the app's heap is a share of it, sized in docs/ops/c5b1-runbook.md.
     */
    @Test
    @SuppressWarnings("unchecked")
    void theAppAndTheProxyHaveHealthchecksAndTheAppAndTheDatabaseAMemoryLimit() throws IOException {
        Map<String, Object> compose = new Yaml().load(read("compose.yaml"));
        Map<String, Map<String, Object>> services = (Map<String, Map<String, Object>>) compose.get("services");

        Map<String, Object> app = (Map<String, Object>) services.get("app").get("healthcheck");
        List<String> appTest = (List<String>) app.get("test");
        assertThat(appTest.subList(0, 3)).containsExactly("CMD", "bash", "-c");
        assertThat(appTest.get(3)).contains("exec 3<>/dev/tcp/127.0.0.1/8080")
                .contains("GET /actuator/health/readiness HTTP/1.0")
                .contains("case \"$$line\" in \"HTTP/1.\"*\" 200 \"*) exit 0 ;; *) exit 1 ;; esac");
        assertThat(app).containsKeys("interval", "timeout", "retries", "start_period");

        Map<String, Object> proxy = (Map<String, Object>) services.get("proxy").get("healthcheck");
        List<String> proxyTest = (List<String>) proxy.get("test");
        assertThat(proxyTest.getFirst()).isEqualTo("CMD-SHELL");
        assertThat(proxyTest.get(1)).contains("\"https://$$SITE_ADDRESS/actuator\"").contains("grep -qx 404");
        assertThat(proxy).containsKeys("interval", "timeout", "retries", "start_period");
        assertThat((Map<String, Object>) services.get("proxy").get("depends_on"))
                .isEqualTo(Map.of("app", Map.of("condition", "service_healthy")));

        assertThat(services.get("app").get("mem_limit")).isEqualTo("2g");
        assertThat(services.get("db").get("mem_limit")).isEqualTo("1g");
        assertThat(read("Dockerfile")).contains("\"-XX:MaxRAMPercentage=60\", \"-XX:+ExitOnOutOfMemoryError\"");
    }

    /**
     * The jar's name holds no version (plan C5B1, ruling 14): Maven names it, the Dockerfile copies it, .dockerignore
     * lets it into the build (with the licence and the built notice, plan M9d), and the build script checks it; none of
     * them names a version.
     */
    @Test
    void theJarIsNamedWithoutAVersionEverywhere() throws IOException {
        assertThat(read("pom.xml")).contains("<finalName>witnyx-cloud</finalName>");
        assertThat(read(".dockerignore")).isEqualTo(DOCKER_CONTEXT);
        assertThat(read("Dockerfile")).contains("COPY target/witnyx-cloud.jar /app/witnyx-cloud.jar");
        assertThat(read("deploy/build-image.sh")).contains("JAR=\"$CLOUD/target/witnyx-cloud.jar\"");
        for (String file : List.of("Dockerfile", ".dockerignore", "deploy/build-image.sh")) {
            assertThat(read(file)).as(file).doesNotContain("SNAPSHOT").doesNotContain("0.1.0");
        }
    }

    /**
     * The image names the commit it was built from (amendment A28, and plan M9d's OCI labels): the build script refuses
     * a checkout with an uncommitted change or a file git does not know, before the build and again before the image,
     * and passes the commit as REVISION and the tag part of IMAGE_TAG as VERSION, next to the core's label. It writes
     * target/NOTICE with scripts/notice.sh before the image, which copies it.
     */
    @Test
    void buildScriptLabelsTheRevisionAndRefusesUncommittedChanges() throws IOException {
        String script = read("deploy/build-image.sh");
        assertThat(script).contains("[ -z \"$(git -C \"$CLOUD\" status --porcelain)\" ] \\\n"
                + "        || { echo \"build-image: FAILED: the checkout has uncommitted changes or untracked files"
                + " (git status); commit them first\" >&2; exit 1; }");
        assertThat(script).contains("COMMIT=$(git -C \"$CLOUD\" rev-parse HEAD)");
        assertThat(script).contains("\nIMAGE_TAG=${IMAGE_TAG:-witnyx-server:local}\n");
        assertThat(script).contains("docker buildx build --platform \"$IMAGE_PLATFORM\" --label "
                + "\"com.witnyx.core-version=$CORE_VERSION\" \\\n"
                + "    --build-arg \"VERSION=$VERSION\" --build-arg \"REVISION=$COMMIT\" -t \"$IMAGE_TAG\" --load .");
        assertThat(script).doesNotContain("cloud-commit");
        List<String> steps = List.of("committed\nCOMMIT=", "mvn -o -q clean verify",
                "grep -qx 'BOOT-INF/classes/static/index.html'",
                "bash scripts/notice.sh build \"$JAR\" web/dist/.vite/license.md target/NOTICE",
                "committed\n[ \"$(git -C \"$CLOUD\" rev-parse HEAD)\" = \"$COMMIT\" ]", "docker buildx build");
        assertThat(steps).allMatch(script::contains);
        assertThat(steps.stream().map(script::indexOf).toList()).isSorted();
    }

    /**
     * The image's version is the tag part of IMAGE_TAG (plan M9d): after the last ":" of its last path segment, or
     * "latest" when it has none, as Docker reads a tag. The script's block runs here in sh for each tag.
     */
    @Test
    void buildScriptTakesTheVersionFromTheTagPartOfTheImageTag() throws IOException, InterruptedException {
        String script = read("deploy/build-image.sh");
        Matcher block = Pattern.compile("(?s)\nNAME=\\$\\{IMAGE_TAG##\\*/}\n.*?\nesac\n").matcher(script);
        assertThat(block.find()).as("the VERSION block of deploy/build-image.sh").isTrue();
        Map<String, String> versions = new LinkedHashMap<>();
        versions.put("witnyx-server:local", "local");
        versions.put("witnyx-cloud:0123456789ab", "0123456789ab");
        versions.put("localhost:5000/witnyx/server:0.1.0-rc.1", "0.1.0-rc.1");
        versions.put("localhost:5000/witnyx-server", "latest");
        versions.put("witnyx-server", "latest");
        for (Map.Entry<String, String> tag : versions.entrySet()) {
            ProcessBuilder builder = new ProcessBuilder("sh", "-c", block.group() + "printf '%s' \"$VERSION\"")
                    .redirectErrorStream(true);
            builder.environment().put("IMAGE_TAG", tag.getKey());
            Process shell = builder.start();
            shell.getOutputStream().close();
            assertThat(shell.waitFor()).isZero();
            assertThat(new String(shell.getInputStream().readAllBytes(), StandardCharsets.UTF_8))
                    .as(tag.getKey()).isEqualTo(tag.getValue());
        }
    }

    /**
     * The image carries the licence and the built notice (target/NOTICE, scripts/notice.sh build) in
     * /usr/share/doc/witnyx-server/, and the OCI labels plan M9d names, with the core's version as pom.xml gives it;
     * .dockerignore lets in exactly the jar, the notice and the licence.
     */
    @Test
    void dockerfileCarriesTheLicenceTheNoticeAndTheLabels() throws IOException {
        String dockerfile = read("Dockerfile");
        assertThat(dockerfile).contains("\nCOPY LICENSE target/NOTICE /usr/share/doc/witnyx-server/\n");
        assertThat(dockerfile).contains("\nARG VERSION=dev\n").contains("\nARG REVISION=unknown\n");

        Matcher label = Pattern.compile("(?ms)^LABEL (.*?[^\\\\])$").matcher(dockerfile);
        assertThat(label.find()).as("one LABEL instruction").isTrue();
        Map<String, String> labels = new LinkedHashMap<>();
        Pattern.compile("([a-z0-9.-]+)=\"([^\"]*)\"").matcher(label.group(1)).results()
                .forEach(pair -> labels.put(pair.group(1), pair.group(2)));
        assertThat(label.find()).as("only one LABEL instruction").isFalse();

        Matcher core = Pattern.compile("<witnyx-core.version>(.*)</witnyx-core.version>").matcher(read("pom.xml"));
        assertThat(core.find()).isTrue();
        assertThat(labels).containsExactly(
                Map.entry("org.opencontainers.image.source", "https://github.com/witnyx/server"),
                Map.entry("org.opencontainers.image.licenses", "Apache-2.0"),
                Map.entry("org.opencontainers.image.title", "Witnyx server"),
                Map.entry("org.opencontainers.image.version", "${VERSION}"),
                Map.entry("org.opencontainers.image.revision", "${REVISION}"),
                Map.entry("com.witnyx.core-version", core.group(1)));

        assertThat(read(".dockerignore")).isEqualTo(DOCKER_CONTEXT);
    }

    /**
     * The image is built for the servers' platform, linux/amd64, unless IMAGE_PLATFORM names another (plan K1, ruling
     * R7): the local run on the owner's Mac passes linux/arm64. The build command is the only place that names one.
     */
    @Test
    void buildScriptBuildsForTheServersPlatformUnlessToldOtherwise() throws IOException {
        String script = read("deploy/build-image.sh");
        assertThat(script).contains("\nIMAGE_PLATFORM=${IMAGE_PLATFORM:-linux/amd64}\n");
        assertThat(script).contains("\n#   IMAGE_PLATFORM          the image's platform (default: linux/amd64,");
        assertThat(Pattern.compile("--platform").matcher(script).results().count()).isEqualTo(1);
        assertThat(script).contains("docker buildx build --platform \"$IMAGE_PLATFORM\" --label ");
    }

    /**
     * deploy/env.example names the proxy's settings (plan C5B1, interface 5), with nothing public: the host and the
     * contact address empty, the profile empty, so the proxy does not run until the owner goes public.
     */
    @Test
    void envExampleListsTheProxySettingsWithTheProxyOff() throws IOException {
        List<String> assignments = read("deploy/env.example").lines()
                .filter(line -> !line.startsWith("#") && line.contains("="))
                .toList();
        assertThat(assignments).contains("WITNYX_PUBLIC_HOST=", "WITNYX_ACME_EMAIL=", "COMPOSE_PROFILES=",
                "WITNYX_PROXY_VOLUME=witnyx-proxy-data");
    }

    /**
     * deploy/env.example names a released version, which Compose pulls (plan M9d, Decision 2), and says how to run a
     * local build instead: build it as witnyx-server:local, then WITNYX_IMAGE=witnyx-server and APP_VERSION=local.
     * The WITNYX_IMAGE line stays comment, so a copy of the example runs the release.
     */
    @Test
    void envExampleNamesAReleasedVersionAndTheLocalBuild() throws IOException {
        String example = read("deploy/env.example");
        List<String> assignments = example.lines()
                .filter(line -> !line.startsWith("#") && line.contains("="))
                .toList();
        assertThat(assignments).contains("APP_VERSION=0.1.0")
                .noneMatch(line -> line.startsWith("WITNYX_IMAGE="));
        assertThat(example.lines()).containsOnlyOnce("# WITNYX_IMAGE=witnyx-server");
        assertThat(example).contains("IMAGE_TAG=witnyx-server:local deploy/build-image.sh")
                .contains("IMAGE_PLATFORM=linux/arm64")
                .contains("APP_VERSION=local");
    }

    /**
     * The ledger's optional GitHub token and NVD API key (plan C2, rulings 22 and 23), the SMTP password and the
     * acknowledge key of the alerts (plan C3, rulings 12 and 17), and the web sign-in's client secret (plan C5A,
     * amendment A9) reach only the app, as compose substitutions of the same name (the runbook passes deploy/.env
     * with --env-file), with an empty default: compose has no value of its own to leak and nothing to warn about when
     * they are unset.
     */
    @Test
    @SuppressWarnings("unchecked")
    void composeGivesTheFiveOptionalSecretsOnlyToTheAppWithAnEmptyDefault() throws IOException {
        Map<String, Object> compose = new Yaml().load(read("compose.yaml"));
        Map<String, Map<String, Object>> services = (Map<String, Map<String, Object>>) compose.get("services");

        Map<String, Object> app = (Map<String, Object>) services.get("app").get("environment");
        for (String name : APP_SECRETS) {
            assertThat(app).containsEntry(name, "${" + name + ":-}");
        }
        for (String other : List.of("db", "migrate")) {
            Map<String, Object> environment = (Map<String, Object>) services.get(other).get("environment");
            for (String name : APP_SECRETS) {
                assertThat(environment.toString()).as("environment of service %s", other).doesNotContain(name);
            }
        }
    }

    /** The committed example holds no secret: every password, token and key in it is empty. */
    @Test
    void envExampleListsTheOptionalKeysAndLeavesEverySecretEmpty() throws IOException {
        List<String> assignments = read("deploy/env.example").lines()
                .filter(line -> !line.startsWith("#") && line.contains("="))
                .toList();
        for (String name : APP_SECRETS) {
            assertThat(assignments).contains(name + "=");
        }
        assertThat(assignments)
                .filteredOn(line -> line.substring(0, line.indexOf('=')).matches(".*(PASSWORD|TOKEN|KEY)"))
                .isNotEmpty()
                .allMatch(line -> line.endsWith("="));
    }

    /**
     * Copying the configuration example unchanged must start the app (plan M9d, Decision 6): no timestamp provider
     * is configured until the operator chooses one, so the provider block stays comment, and the header names no
     * spec section and no contract.
     */
    @Test
    void configExampleConfiguresNoProviderUntilOneIsChosen() throws IOException {
        String example = read("deploy/config/application.yml.example");
        Map<String, Object> asCommitted = new Yaml().load(example);

        assertThat(committedWitnyx(asCommitted)).doesNotContainKey("anchor");
        assertThat(example).contains("#   - name: interim-primary")
                .contains("#     trust-pem: /etc/witnyx/interim-primary.pem")
                .doesNotContain("spec section").doesNotContain("contracted");
    }

    /**
     * The commented ledger block in the configuration example (plan C2) is valid YAML once uncommented, names the
     * production environments, and, like the rest of the file, sets no token, API key or password: those come
     * from deploy/.env. As committed, the block is all comment, so the example sets no ledger key.
     */
    @Test
    @SuppressWarnings("unchecked")
    void configExampleHasAValidLedgerBlockAndNoSecret() throws IOException {
        String example = read("deploy/config/application.yml.example");
        Map<String, Object> asCommitted = new Yaml().load(example);
        assertThat(committedWitnyx(asCommitted)).doesNotContainKey("ledger");

        List<String> lines = example.lines().toList();
        int start = lines.indexOf("  # ledger:");
        assertThat(start).isPositive();
        StringBuilder uncommented = new StringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            uncommented.append(i >= start && line.startsWith("  # ") ? "  " + line.substring(4) : line).append('\n');
        }
        Map<String, Object> withLedger = new Yaml().load(uncommented.toString());
        Map<String, Object> witnyx = (Map<String, Object>) withLedger.get("witnyx");
        Map<String, Object> ledger = (Map<String, Object>) witnyx.get("ledger");
        assertThat(ledger).containsKeys("production-environments", "osv", "euvd", "nvd", "github");
        assertThat((List<String>) ledger.get("production-environments")).contains("production");
        assertThat(keys(witnyx)).noneMatch(key -> SECRET_KEY.matcher(key).matches());
    }

    /**
     * The commented alerts and mail blocks of the configuration example (plan C3) are valid YAML once uncommented,
     * hold the keys the runbook names and the TLS setting of ruling 17, and no secret: the SMTP password and the
     * acknowledge key come from deploy/.env. As committed they are all comment.
     */
    @Test
    @SuppressWarnings("unchecked")
    void configExampleHasValidAlertAndMailBlocksAndNoSecret() throws IOException {
        String example = read("deploy/config/application.yml.example");
        Map<String, Object> asCommitted = new Yaml().load(example);
        assertThat(committedWitnyx(asCommitted)).doesNotContainKey("alerts");
        assertThat(asCommitted).doesNotContainKey("spring");

        List<String> lines = example.lines().toList();
        int alerts = lines.indexOf("  # alerts:");
        int mail = lines.indexOf("# spring:");
        assertThat(alerts).isPositive();
        assertThat(mail).isGreaterThan(alerts);
        StringBuilder uncommented = new StringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (i >= alerts && i < mail && line.startsWith("  # ")) {
                line = "  " + line.substring(4);
            } else if (i >= mail && line.startsWith("# ")) {
                line = line.substring(2);
            }
            uncommented.append(line).append('\n');
        }
        Map<String, Object> parsed = new Yaml().load(uncommented.toString());

        Map<String, Object> witnyx = (Map<String, Object>) parsed.get("witnyx");
        Map<String, Object> alertBlock = (Map<String, Object>) witnyx.get("alerts");
        assertThat(alertBlock).containsEntry("enabled", true).containsKeys("from", "ack-base-url");
        assertThat(alertBlock).doesNotContainKey("ack-key");

        Map<String, Object> mailBlock = (Map<String, Object>) ((Map<String, Object>) parsed.get("spring")).get("mail");
        assertThat(mailBlock).containsKeys("host", "port", "username", "properties");
        assertThat(mailBlock).doesNotContainKey("password");
        Map<String, Object> starttls = (Map<String, Object>) ((Map<String, Object>) ((Map<String, Object>)
                ((Map<String, Object>) mailBlock.get("properties")).get("mail")).get("smtp")).get("starttls");
        assertThat(starttls).containsEntry("required", true);

        assertThat(keys(parsed)).noneMatch(key -> SECRET_KEY.matcher(key).matches());
    }

    /**
     * The commented summary block of the configuration example (plan C5B2) is valid once uncommented: it turns the
     * summary on, and the two settings it shows as comments inside it are application.yml's defaults. As committed it
     * is all comment.
     */
    @Test
    @SuppressWarnings("unchecked")
    void configExampleHasAValidSummaryBlockThatShowsTheDefaults() throws IOException {
        String example = read("deploy/config/application.yml.example");
        Map<String, Object> asCommitted = new Yaml().load(example);
        assertThat(committedWitnyx(asCommitted)).doesNotContainKey("summary");

        List<String> lines = example.lines().toList();
        int start = lines.indexOf("  # summary:");
        assertThat(start).as("the line '  # summary:'").isPositive();
        Pattern setting = Pattern.compile(" {4}# [a-z-]+: .+");
        StringBuilder block = new StringBuilder("witnyx:\n");
        StringBuilder withDefaults = new StringBuilder("witnyx:\n");
        for (int i = start; i < lines.size() && lines.get(i).startsWith("  # "); i++) {
            String line = "  " + lines.get(i).substring(4);
            block.append(line).append('\n');
            withDefaults.append(setting.matcher(line).matches() ? "    " + line.substring(6) : line).append('\n');
        }

        Map<String, Object> parsed = new Yaml().load(block.toString());
        assertThat((Map<String, Object>) ((Map<String, Object>) parsed.get("witnyx")).get("summary"))
                .containsOnly(Map.entry("enabled", true));
        Map<String, Object> shown = new Yaml().load(withDefaults.toString());
        assertThat((Map<String, Object>) ((Map<String, Object>) shown.get("witnyx")).get("summary"))
                .containsOnlyKeys("enabled", "cron", "send-days");
        SummaryProperties defaults = summaryProperties(new YamlPropertySourceLoader().load("main",
                new ClassPathResource("application.yml")));
        assertThat(summaryProperties(new YamlPropertySourceLoader().load("summary settings",
                new ByteArrayResource(withDefaults.toString().getBytes(StandardCharsets.UTF_8)))))
                .isEqualTo(new SummaryProperties(true, defaults.cron(), defaults.sendDays()));
    }

    /**
     * The commented web block of the configuration example (plan C5A) is valid once uncommented: it names every
     * setting of the sign-in but the client secret, which comes from deploy/.env only; it passes the application's own
     * check once that secret is added; it keeps web exports off; and it gives the same settings as the C5A runbook's
     * block. As committed it is all comment.
     */
    @Test
    @SuppressWarnings("unchecked")
    void configExampleHasAValidWebBlockLikeTheRunbooksAndNoSecret() throws IOException {
        String example = read("deploy/config/application.yml.example");
        Map<String, Object> asCommitted = new Yaml().load(example);
        assertThat(committedWitnyx(asCommitted)).doesNotContainKey("web");

        List<String> lines = example.lines().toList();
        int start = lines.indexOf("  # web:");
        assertThat(start).as("the line '  # web:'").isPositive();
        StringBuilder block = new StringBuilder("witnyx:\n");
        for (int i = start; i < lines.size() && lines.get(i).startsWith("  # "); i++) {
            block.append("  ").append(lines.get(i).substring(4)).append('\n');
        }
        assertThat(block.toString()).contains("# user-info-uri: https://")
                .contains("WITNYX_OIDC_CLIENT_SECRET in deploy/.env");

        Map<String, Object> parsed = new Yaml().load(block.toString());
        Map<String, Object> web = (Map<String, Object>) ((Map<String, Object>) parsed.get("witnyx")).get("web");
        assertThat(web).containsOnlyKeys("enabled", "base-url", "oidc", "exports-enabled", "website-url")
                .containsEntry("exports-enabled", false);
        assertThat((Map<String, Object>) web.get("oidc"))
                .containsOnlyKeys("issuer", "authorization-uri", "token-uri", "jwk-set-uri", "client-id");
        assertThat(keys(parsed)).noneMatch(key -> SECRET_KEY.matcher(key).matches());

        WebProperties properties = webProperties(block.toString());
        properties.check();
        assertThat(properties).isEqualTo(webProperties(runbookWebBlock(read("docs/ops/c5a-runbook.md"))));
    }

    /** Every workflow, not only ci.yml: each action pinned by its full commit SHA, and a read-only token at the top. */
    @Test
    void workflowActionsArePinnedByFullCommitShaAndTheTokenIsReadOnly() throws IOException {
        List<Path> workflows;
        try (Stream<Path> files = Files.list(Path.of(".github/workflows"))) {
            workflows = files.sorted().toList();
        }
        assertThat(workflows).contains(Path.of(".github/workflows/ci.yml"));
        for (Path file : workflows) {
            String workflow = Files.readString(file, StandardCharsets.UTF_8);
            Matcher uses = USES_LINE.matcher(workflow);
            int count = 0;
            while (uses.find()) {
                count++;
                assertThat(uses.group(1)).as(file.toString()).matches("[^@]+@[0-9a-f]{40}");
            }
            assertThat(count).as(file.toString()).isPositive();
            assertThat(workflow).as(file.toString()).contains("\npermissions:\n  contents: read\n");
        }
    }

    @Test
    void secretsFileIsIgnoredAndTheExampleFileExists() throws IOException {
        assertThat(read(".gitignore")).contains("deploy/.env");
        assertThat(Path.of("deploy/env.example")).isRegularFile();
    }

    /**
     * The guide has the operator create deploy/config/application.yml and the CA bundles beside it. Without these
     * lines a self-hoster's checkout shows them as untracked, a fork can commit them, and build-image.sh refuses to
     * build. The lines must hide no tracked file, the example settings least of all.
     */
    @Test
    void gitignoreKeepsTheOperatorsSettingsOut() throws IOException, InterruptedException {
        assertThat(read(".gitignore").lines()).contains("deploy/config/application.yml", "deploy/config/*.pem");

        assertThat(ignored(List.of("deploy/config/application.yml", "deploy/config/tsa-ca.pem")))
                .containsExactly("deploy/config/application.yml", "deploy/config/tsa-ca.pem");
        Process git = new ProcessBuilder("git", "ls-files", "-z")
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        byte[] out = git.getInputStream().readAllBytes();
        assertThat(git.waitFor()).as("git ls-files").isZero();
        List<String> tracked = Arrays.stream(new String(out, StandardCharsets.UTF_8).split(Character.toString(0)))
                .filter(path -> !path.isEmpty()).toList();
        assertThat(tracked).contains("deploy/config/application.yml.example");
        assertThat(ignored(tracked)).as("tracked files that .gitignore would hide").isEmpty();
    }

    /**
     * The paths .gitignore's rules match, whether git tracks them or not ({@code git check-ignore --no-index}). A
     * global {@code core.excludesFile} of the machine's user is left out: it is not the repository's.
     */
    private static List<String> ignored(List<String> paths) throws IOException, InterruptedException {
        Process git = new ProcessBuilder("git", "-c", "core.excludesFile=/dev/null", "check-ignore", "--no-index", "-z",
                "--stdin")
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try (var stdin = git.getOutputStream()) {
            stdin.write(String.join(Character.toString(0), paths).concat(Character.toString(0))
                    .getBytes(StandardCharsets.UTF_8));
        }
        byte[] out = git.getInputStream().readAllBytes();
        assertThat(git.waitFor()).as("git check-ignore: 0 when one path is ignored, 1 when none").isIn(0, 1);
        return Arrays.stream(new String(out, StandardCharsets.UTF_8).split(Character.toString(0)))
                .filter(path -> !path.isEmpty()).toList();
    }

    @Test
    void dbInitScriptPassesThePasswordAsAPsqlVariableAndIsExecutable() throws IOException {
        String script = read("deploy/db-init/01-app-role.sh");
        assertThat(script).contains("-v app_password=\"$WITNYX_APP_PASSWORD\"");
        assertThat(script).contains("PASSWORD :'app_password'");
        assertThat(Files.isExecutable(Path.of("deploy/db-init/01-app-role.sh"))).isTrue();
    }

    @Test
    void dbInitScriptRevokesTemporaryTablesFromPublic() throws IOException {
        String script = read("deploy/db-init/01-app-role.sh");
        assertThat(script).contains("-v db_name=\"$POSTGRES_DB\"");
        assertThat(script).contains("REVOKE TEMPORARY ON DATABASE :\"db_name\" FROM PUBLIC;");
    }

    /**
     * The role that owns the nine definer functions (plan C5B1, ruling 13) is made when the database volume is first
     * created, so a new server has it before pg_restore reads a dump that names it; migration V10 makes it on a
     * server upgraded in place. Both give it the same attributes, and the script does nothing else.
     */
    @Test
    void dbInitScriptMakesTheDefinerRoleWithTheAttributesTheMigrationSets() throws IOException {
        String role = "witnyx_definer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS;";
        List<String> statements = read("deploy/db-init/02-definer-role.sql").lines()
                .filter(line -> !line.isBlank() && !line.startsWith("--"))
                .toList();

        assertThat(statements).containsExactly("CREATE ROLE " + role);
        assertThat(read("src/main/resources/db/migration/V10__definer_role.sql").lines())
                .contains("ALTER ROLE " + role);
    }

    /**
     * Production images are built by deploy/build-image.sh with the released core the pom names (plan M9b, ruling
     * M9b-6): the script installs no core, and labels the image with the pom's version. Since plan
     * C5A it builds the web app first, offline from its lockfile, and refuses a jar without it. The script's text is
     * pinned here, not its behaviour; the owner runs it.
     */
    @Test
    void buildScriptBuildsTheImageWithTheCoreFromThePom() throws IOException {
        String script = read("deploy/build-image.sh");
        assertThat(Files.isExecutable(Path.of("deploy/build-image.sh"))).isTrue();
        assertThat(script).contains("set -eu");
        assertThat(script).contains("<witnyx-core.version>");
        assertThat(script).contains("--label \"com.witnyx.core-version=$CORE_VERSION\"");
        assertThat(script).doesNotContain("core-ref").doesNotContain("WITNYX_CORE_REPO")
                .doesNotContain("git clone").doesNotContain("-am install");
        assertThat(script).doesNotContain("git fetch").doesNotContain("git push").doesNotContain("git commit");

        // The web app is checked, tested and built before Maven runs from a clean target/, and a jar without
        // static/index.html stops the script before the image is built (plan C5A, ruling 3 and A21).
        assertThat(script).contains("unzip -Z1 \"$JAR\" | grep -qx 'BOOT-INF/classes/static/index.html' \\\n"
                + "    || { echo \"build-image: FAILED: the jar holds no BOOT-INF/classes/static/index.html"
                + " (no web app)\" >&2; exit 1; }");
        assertThat(script).contains("JAR=\"$CLOUD/target/witnyx-cloud.jar\"");
        assertThat(read("Dockerfile")).contains("COPY target/witnyx-cloud.jar /app/witnyx-cloud.jar");
        List<String> steps = List.of(
                "pnpm --dir web install --frozen-lockfile --offline",
                "pnpm --dir web run check",
                "pnpm --dir web test",
                "pnpm --dir web run build",
                "mvn -o -q clean verify",
                "grep -qx 'BOOT-INF/classes/static/index.html'",
                "docker buildx build");
        assertThat(steps).allMatch(script::contains);
        assertThat(steps.stream().map(script::indexOf).toList()).isSorted();
        assertThat(script).doesNotContain("mvn -o -q verify");
    }

    @Test
    void runbookBuildsTheImageWithTheScript() throws IOException {
        String runbook = read("docs/ops/c2-runbook.md");
        assertThat(runbook).contains("deploy/build-image.sh");
        assertThat(runbook).doesNotContain("docker buildx build");
    }

    /**
     * The core is a release (plan M9b, ruling M9b-6): CI installs none, and no commit is named. The build job's last
     * step is the verify.
     */
    @Test
    @SuppressWarnings("unchecked")
    void ciBuildsWithAReleasedCore() throws IOException {
        String ci = read(".github/workflows/ci.yml");
        assertThat(ci).doesNotContain("core-ref").doesNotContain("core-src");
        Map<String, Map<String, Object>> jobs =
                (Map<String, Map<String, Object>>) new Yaml().<Map<String, Object>>load(ci).get("jobs");
        List<Map<String, Object>> steps = (List<Map<String, Object>>) jobs.get("build").get("steps");
        assertThat(steps.getLast()).containsEntry("run", "mvn -B -ntp verify");
        assertThat(Files.exists(Path.of(".github/core-ref"))).isFalse();
    }

    /**
     * Every release of the core is on the Witnyx Maven repository; Maven Central gets only x.y.0 releases. Central is
     * named first because Maven asks the repositories a pom names before its own Central: without it, every dependency
     * would be asked of maven.witnyx.dev first. That repository gives releases only, a wrong checksum stops the build,
     * and no plugin comes from it.
     */
    @Test
    void thePomAsksMavenCentralFirstThenTheWitnyxRepository() throws IOException {
        String pom = read("pom.xml");
        Matcher repositories = Pattern.compile("(?s)\n    <repositories>\n.*?\n    </repositories>\n").matcher(pom);
        assertThat(repositories.find()).isTrue();
        assertThat(repositories.group()).isEqualTo(REPOSITORIES);
        assertThat(repositories.find()).isFalse();
        assertThat(pom).doesNotContain("<pluginRepositories>").doesNotContain("<pluginRepository>");
    }

    /**
     * Every administration command line in the C2, C3, C4, C5A, C5B1 and C5B2 runbooks (C1's has none) uses --rm and
     * blanks all five secrets: the one-shot container reads deploy/.env like the app and needs none of them. Only the
     * two dossier-export lines of C4 and the one of C5B1 bind the export folder; the line is checked without that
     * option. Turning alerts off also keeps an administration run from sending a summary (plan C5B2, ruling 9, R30).
     * The cluster's runbook (plan K1) has no such line: there every command goes through deploy/k8s/admin.sh, whose
     * pod blanks the five secrets and turns alerts off itself (KubernetesScriptsTest pins it against compose's line).
     * The smoke test (plan M9d) makes its tenant, service and key with the same line.
     */
    @Test
    void everyAdminCommandLineInTheRunbooksRemovesTheContainerBlanksAllFiveSecretsAndTurnsAlertsOff() throws IOException {
        int found = 0;
        List<String> smokeLines = read("deploy/smoke-test.sh").lines()
                .filter(line -> line.contains("SPRING_PROFILES_ACTIVE=admin"))
                .toList();
        assertThat(smokeLines).hasSize(3);
        assertThat(String.join("\n", smokeLines)).contains("app tenant-create ").contains("app service-create ")
                .contains("app key-create ").doesNotContain("-v ");
        for (String line : smokeLines) {
            assertThat(line).as("admin line of deploy/smoke-test.sh").contains(ADMIN_RUN);
            found++;
        }
        for (String runbook : List.of("c1", "c2", "c3", "c4", "c5a", "c5b1", "c5b2", "k8s")) {
            List<String> adminLines = read("docs/ops/" + runbook + "-runbook.md").lines()
                    .filter(line -> line.contains("SPRING_PROFILES_ACTIVE=admin"))
                    .toList();
            if (runbook.equals("k8s")) {
                assertThat(adminLines).as("the cluster runs administration commands with admin.sh only").isEmpty();
            }
            if (runbook.equals("c2")) {
                assertThat(adminLines).hasSizeGreaterThanOrEqualTo(8);
            }
            if (runbook.equals("c3")) {
                assertThat(adminLines).hasSizeGreaterThanOrEqualTo(4);
                assertThat(String.join("\n", adminLines)).contains("app alert-recipient-add ")
                        .contains("app alert-recipient-remove ").contains("app finding-list ");
            }
            if (runbook.equals("c4")) {
                assertThat(adminLines).hasSize(3);
                assertThat(adminLines).filteredOn(line -> line.contains(" app evidence-check")).hasSize(1);
                List<String> exports = adminLines.stream().filter(line -> line.contains(" app dossier-export "))
                        .toList();
                assertThat(exports).hasSize(2);
                assertThat(exports.get(0)).contains(" app dossier-export ").contains(" service ")
                        .contains(" /exports/").contains(".zip'");
                assertThat(exports.get(1)).contains(" vulnerability ").contains(" /exports/").contains(".zip'");
                exports.forEach(line -> assertThat(line).contains("run --rm -T" + EXPORT_MOUNT + " -e "));
                adminLines.stream().filter(line -> !exports.contains(line))
                        .forEach(line -> assertThat(line).doesNotContain("-v "));
            }
            if (runbook.equals("c5a")) {
                assertThat(adminLines).hasSize(4);
                assertThat(String.join("\n", adminLines)).contains("app identity-create ")
                        .contains("app identity-list ").contains("app identity-unlink ")
                        .contains("app identity-erase ");
            }
            if (runbook.equals("c5b1")) {
                assertThat(adminLines).hasSize(4);
                assertThat(String.join("\n", adminLines)).contains("app evidence-check'")
                        .contains("app key-create ").contains("app key-revoke ");
                List<String> exports = adminLines.stream().filter(line -> line.contains(" app dossier-export "))
                        .toList();
                assertThat(exports).hasSize(1);
                assertThat(exports.getFirst()).contains("run --rm -T" + EXPORT_MOUNT + " -e ")
                        .contains(" service ").contains(" /exports/").contains(".zip'");
                adminLines.stream().filter(line -> !exports.contains(line))
                        .forEach(line -> assertThat(line).doesNotContain("-v "));
            }
            if (runbook.equals("c5b2")) {
                assertThat(adminLines).hasSize(8);
                assertThat(String.join("\n", adminLines)).contains("app summary-recipient-add ")
                        .contains("app summary-recipient-list ").contains("app summary-recipient-remove ")
                        .contains("app identity-list ").contains("app identity-erase ").contains("app key-revoke ");
                assertThat(adminLines).filteredOn(line -> line.contains(" app summary-preview ")).hasSize(2);
                adminLines.forEach(line -> assertThat(line).doesNotContain("-v "));
            }
            for (String line : adminLines) {
                assertThat(line.replace(EXPORT_MOUNT, "")).as("admin line of the %s runbook", runbook)
                        .contains(ADMIN_RUN);
                found++;
            }
        }
        assertThat(found).isGreaterThanOrEqualTo(30);
    }

    /**
     * The comment in compose.yaml that documents the administration lines gains the dossier-export form (plan C4),
     * which binds the export folder: both documented lines blank all five secrets and turn alerts off, and no
     * service of the file changes.
     */
    @Test
    void composeDocumentsTheDossierExportLineWithTheExportFolder() throws IOException {
        List<String> documented = read("compose.yaml").lines()
                .filter(line -> line.contains("SPRING_PROFILES_ACTIVE=admin"))
                .toList();
        assertThat(documented).hasSize(2);
        assertThat(documented.get(0).replace(EXPORT_MOUNT, "")).contains(ADMIN_RUN + "<command> <arguments>");
        assertThat(documented.get(0)).doesNotContain("-v ");
        assertThat(documented.get(1)).contains("run --rm -T" + EXPORT_MOUNT + " -e ")
                .contains(" app dossier-export <tenant-id> service <service-id> <from> <to> /exports/<name>.zip");
        assertThat(documented.get(1).replace(EXPORT_MOUNT, "")).contains(ADMIN_RUN);
    }

    /**
     * The export folder of the runbook belongs to the user the image runs as, so the one-shot container can create
     * the zip in it, and nobody else can read a dossier (names and SBOMs of a tenant).
     */
    @Test
    void runbookMakesTheExportFolderOwnedByTheImagesUserAndPrivate() throws IOException {
        Matcher user = Pattern.compile("(?m)^USER (\\d+):(\\d+)$").matcher(read("Dockerfile"));
        assertThat(user.find()).isTrue();
        String owner = user.group(1) + ":" + user.group(2);
        String runbook = read("docs/ops/c4-runbook.md");
        assertThat(runbook).contains("mkdir -p /opt/witnyx/exports && chown " + owner
                + " /opt/witnyx/exports && chmod 700 /opt/witnyx/exports");
    }

    /**
     * The C4 runbook, the format document, the C5A runbook (which covers exports from the web app), the C5B1 runbook
     * and follow-ups (the public host), the C5B2 runbook and follow-ups (the summary and the beta), the cluster's
     * runbook and plan K1's follow-ups, and plans K2's and K3's follow-ups keep to the claim rules: none of the words a
     * dossier must not use, the phrase "legal advice" only inside the fixed statement, and no bare acronym for the
     * regulation (a path of the repository holds it, and is not that). The C5B2 documents and plans K2's and K3's
     * follow-ups, which speak of the legal pages, also keep the website's rule: no word starting with "certif".
     */
    @Test
    void theDossierAndWebAppDocumentsKeepToTheClaimRules() throws IOException {
        String statement = "This record shows events as received and observed by the service. It is not legal advice, "
                + "and it does not show that a product was free of defects.";
        for (String path : List.of("docs/ops/c4-runbook.md", "docs/formats/dossier-v1.md", "docs/ops/c5a-runbook.md",
                "docs/ops/c5b1-runbook.md", "docs/ops/c5b2-runbook.md", "docs/ops/k8s-runbook.md",
                "docs/ops/sign-up-runbook.md")) {
            String text = read(path);
            assertThat(text).as(path).doesNotContainPattern("(?i)compliant|court-proof|guarantee|protects?");
            assertThat(text.replace(statement, "")).as(path).doesNotContain("legal advice")
                    .doesNotContainPattern("(?<!/)\\bCRA\\b(?!/)");
        }
        assertThat(read("docs/formats/dossier-v1.md")).contains(statement);
        for (String path : List.of("docs/ops/c5b2-runbook.md", "docs/ops/sign-up-runbook.md")) {
            assertThat(read(path)).as(path).doesNotContainPattern("(?i)certif");
        }
    }

    /**
     * The settings block of the C5A runbook (step 5.3) holds no secret, passes the application's own check once the
     * secret from deploy/.env is added, and gives the redirect address the runbook tells the owner to register: the
     * one the application builds (plan C5A, ruling 7).
     */
    @Test
    @SuppressWarnings("unchecked")
    void theWebRunbooksSettingsPassTheChecksAndGiveTheRedirectAddressItNames() throws IOException {
        String runbook = read("docs/ops/c5a-runbook.md");
        String yaml = runbookWebBlock(runbook);

        Map<String, Object> parsed = new Yaml().load(yaml);
        Map<String, Object> web = (Map<String, Object>) ((Map<String, Object>) parsed.get("witnyx")).get("web");
        assertThat(web).containsOnlyKeys("enabled", "base-url", "oidc", "website-url");
        assertThat((Map<String, Object>) web.get("oidc"))
                .containsOnlyKeys("issuer", "authorization-uri", "token-uri", "jwk-set-uri", "client-id");

        WebProperties properties = webProperties(yaml);
        assertThat(properties.enabled()).isTrue();
        assertThat(properties.exportsEnabled()).isFalse();
        properties.check();
        assertThat(properties.redirectUri()).isEqualTo("http://localhost:8080" + WebProperties.REDIRECT_PATH);
        assertThat(runbook).contains("`" + properties.redirectUri() + "`");
    }

    @Test
    void runbookFeedsTheCheckKeyToCurlOnStandardInput() throws IOException {
        String runbook = read("docs/ops/c2-runbook.md");
        assertThat(runbook).contains("| curl -sS -w '\\nHTTP %{http_code}\\n' -H @- \\");
        assertThat(runbook).contains("| curl -sS -i -H @- \\");
        assertThat(runbook).doesNotContain("-H \"Authorization");
    }

    /**
     * The tables that the backup script, its Kubernetes port (plan K1, ruling R8) and the restore drill count are the
     * tables the migrations create, so a table added later cannot silently drop out of the counts.
     */
    @Test
    void backupAndRestoreDrillCountExactlyTheTablesTheMigrationsCreate() throws IOException {
        java.util.Set<String> created = new java.util.TreeSet<>();
        try (var migrations = Files.newDirectoryStream(Path.of("src/main/resources/db/migration"), "V*.sql")) {
            for (Path migration : migrations) {
                Matcher table = Pattern.compile("(?mi)^\\s*CREATE TABLE\\s+(?:IF NOT EXISTS\\s+)?(\\w+)")
                        .matcher(Files.readString(migration, StandardCharsets.UTF_8));
                table.results().forEach(result -> created.add(result.group(1)));
            }
        }
        assertThat(created).hasSize(21);

        record Query(String file, String start) {
        }
        for (Query query : List.of(new Query("docs/ops/c2-runbook.md", "COUNTS=\"SELECT"),
                new Query("docs/ops/c2-runbook.md", "COUNTS=$(sql \"SELECT"),
                new Query("deploy/k8s/ops/backup.sh", "COUNTS=\"SELECT"))) {
            List<String> queries = read(query.file()).lines().filter(line -> line.startsWith(query.start())).toList();
            assertThat(queries).as("lines of %s starting with %s", query.file(), query.start()).hasSize(1);
            java.util.Set<String> counted = new java.util.TreeSet<>();
            Pattern.compile("count\\(\\*\\) FROM (\\w+)").matcher(queries.getFirst()).results()
                    .forEach(result -> counted.add(result.group(1)));
            assertThat(counted).as("tables counted by the line of %s starting with %s", query.file(), query.start())
                    .isEqualTo(created);
        }
    }

    /**
     * The restore drill checks row-level security for exactly the tables whose migrations enable it, so a tenant
     * table added later cannot silently drop out of the check (eighteen tables after plan M9b).
     */
    @Test
    void restoreDrillChecksRowLevelSecurityForExactlyTheTablesThatEnableIt() throws IOException {
        java.util.Set<String> enabled = new java.util.TreeSet<>();
        try (var migrations = Files.newDirectoryStream(Path.of("src/main/resources/db/migration"), "V*.sql")) {
            for (Path migration : migrations) {
                Pattern.compile("(?mi)^\\s*ALTER TABLE\\s+(\\w+)\\s+ENABLE ROW LEVEL SECURITY")
                        .matcher(Files.readString(migration, StandardCharsets.UTF_8)).results()
                        .forEach(result -> enabled.add(result.group(1)));
            }
        }
        assertThat(enabled).hasSize(18);

        List<String> checks = read("docs/ops/c2-runbook.md").lines()
                .filter(line -> line.contains("relrowsecurity")).toList();
        assertThat(checks).hasSize(1);
        Matcher listed = Pattern.compile("relname IN \\(([^)]*)\\)").matcher(checks.getFirst());
        assertThat(listed.find()).isTrue();
        java.util.Set<String> checked = new java.util.TreeSet<>();
        Pattern.compile("'(\\w+)'").matcher(listed.group(1)).results().forEach(result -> checked.add(result.group(1)));
        assertThat(checked).isEqualTo(enabled);
        assertThat(checks.getFirst()).contains("= 18 ]");
    }

    /**
     * The restore drill checks the owner of exactly the definer functions the migrations create, in the order the
     * drill's query lists them (plan C5B1, amendment A25), so a definer function added later cannot silently drop
     * out of the check.
     */
    @Test
    void restoreDrillChecksTheOwnerOfExactlyTheDefinerFunctions() throws IOException {
        java.util.Set<String> definers = new java.util.TreeSet<>();
        Pattern function = Pattern.compile("(?m)^CREATE (?:OR REPLACE )?FUNCTION (\\w+)\\(([^$]*)\\$\\$");
        try (var migrations = Files.newDirectoryStream(Path.of("src/main/resources/db/migration"), "V*.sql")) {
            for (Path migration : migrations) {
                function.matcher(Files.readString(migration, StandardCharsets.UTF_8)).results()
                        .filter(result -> result.group(2).contains("SECURITY DEFINER"))
                        .forEach(result -> definers.add(result.group(1)));
            }
        }
        assertThat(definers).hasSize(9);

        List<String> checks = read("docs/ops/c2-runbook.md").lines()
                .filter(line -> line.contains("prosecdef")).toList();
        assertThat(checks).hasSize(1);
        List<String> checked = Pattern.compile("(witnyx_\\w+) witnyx_definer")
                .matcher(checks.getFirst()).results().map(result -> result.group(1)).toList();
        assertThat(checked).containsExactlyElementsOf(definers);
    }

    /**
     * No runbook names a folder of the owner's own machine (plan C5B1, ruling 16): the checkouts are placeholders, and
     * a runbook that uses one says near its top what it stands for. The placeholders hold no angle brackets, which a
     * shell would read as redirections if a command were pasted unchanged. The cluster's runbook (plan K1) also builds
     * from the website's checkout, the third placeholder.
     */
    @Test
    void noRunbookNamesALocalFolderAndEachDefinesItsCheckoutPlaceholdersAtItsTop() throws IOException {
        List<Path> runbooks;
        try (Stream<Path> files = Files.list(Path.of("docs/ops"))) {
            runbooks = files.filter(file -> file.getFileName().toString().endsWith(".md")).sorted().toList();
        }
        assertThat(runbooks).extracting(file -> file.getFileName().toString())
                .contains("c1-runbook.md", "c2-runbook.md", "c3-runbook.md", "c4-runbook.md", "c5a-runbook.md",
                        "c5b1-runbook.md", "c5b2-runbook.md", "k8s-runbook.md");
        for (Path runbook : runbooks) {
            String text = Files.readString(runbook, StandardCharsets.UTF_8);
            assertThat(text).as("%s", runbook).doesNotContain("/Users/").doesNotContain("/home/")
                    .doesNotContain("<cloud checkout>").doesNotContain("<witnyx checkout>")
                    .doesNotContain("<website checkout>");
            String top = String.join("\n", text.lines().limit(8).toList());
            for (String placeholder : List.of("CLOUD-CHECKOUT", "WITNYX-CHECKOUT", "WEBSITE-CHECKOUT")) {
                if (text.contains(placeholder)) {
                    assertThat(top).as("the top of %s", runbook).contains("`" + placeholder + "`");
                }
            }
        }
        assertThat(read("docs/ops/c1-runbook.md")).contains("cd CLOUD-CHECKOUT\n");
        assertThat(read("docs/ops/c5a-runbook.md"))
                .contains("WITNYX_CORE_REPO=WITNYX-CHECKOUT deploy/build-image.sh");
        assertThat(read("docs/ops/k8s-runbook.md")).contains("cd CLOUD-CHECKOUT\n")
                .contains("IMAGES=$(deploy/k8s/build-images.sh)");
    }

    /**
     * The C5B1 runbook's going-public step names every setting it changes (amendment A30): the proxy's settings that
     * compose reads from deploy/.env, the profile, the web app's and the acknowledge links' public address, and the
     * redirect address the application builds from it. It creates the proxy's volume under the example's name before
     * it starts the proxy. Its conditions come first, in step 4.1, all of them (ruling 2, A1, W21): the owner's legal
     * checks, the provider, the CLI's host, DNS with an A record only, and the firewall.
     */
    @Test
    @SuppressWarnings("unchecked")
    void theGoingPublicStepNamesEverySettingItChangesAfterItsConditions() throws IOException {
        String step = section(read("docs/ops/c5b1-runbook.md"), "## 4. Go public", "## 5. ");

        Map<String, Object> compose = new Yaml().load(read("compose.yaml"));
        Map<String, Map<String, Object>> services = (Map<String, Map<String, Object>>) compose.get("services");
        Map<String, Map<String, Object>> volumes = (Map<String, Map<String, Object>>) compose.get("volumes");
        String proxySettings = services.get("proxy").get("environment") + " " + volumes.get("proxy-data").get("name");
        List<String> fromEnv = Pattern.compile("\\$\\{(\\w+):-}").matcher(proxySettings).results()
                .map(result -> result.group(1)).toList();
        assertThat(fromEnv).containsExactlyInAnyOrder("WITNYX_PUBLIC_HOST", "WITNYX_ACME_EMAIL",
                "WITNYX_PROXY_VOLUME");

        List<String> settings = new ArrayList<>(fromEnv);
        settings.addAll(List.of("COMPOSE_PROFILES", "witnyx.web.base-url", "witnyx.alerts.ack-base-url"));
        for (String setting : settings) {
            assertThat(step).as("the going-public step").contains("`" + setting + "`");
        }
        assertThat(step).contains("`https://app.witnyx.dev" + WebProperties.REDIRECT_PATH + "`")
                .contains("    base-url: https://app.witnyx.dev\n")
                .contains("    ack-base-url: https://app.witnyx.dev\n")
                .contains("`COMPOSE_PROFILES=public`")
                .contains("**one A record**").contains("**No AAAA record:**");

        Matcher volume = Pattern.compile("(?m)^WITNYX_PROXY_VOLUME=(\\S+)$").matcher(read("deploy/env.example"));
        assertThat(volume.find()).isTrue();
        assertThat(step).contains("docker volume create " + volume.group(1) + "'");

        assertThat(step.indexOf("docker volume create ")).isNotNegative()
                .isLessThan(step.indexOf("up -d --wait"));

        String conditions = section(step, "### 4.1 ", "### 4.2 ");
        assertThat(conditions).contains("**The owner's legal checks are done**",
                "A provider is chosen and the client registered", "the CLI's default address",
                "one A record and no AAAA record", "TCP 22 from your own address", "TCP 80 and TCP 443 over IPv4");
        int afterConditions = step.indexOf("\n### 4.2 ");
        assertThat(settings.stream().map(setting -> step.indexOf("`" + setting + "`")).toList())
                .allMatch(position -> position > afterConditions);
        assertThat(step).contains("TCP 80 and TCP 443 from any IPv4 address");
    }

    /**
     * After a web setting is corrected, the runbooks restart the app (review ruling R10): with ruling 12 the app stays
     * up with the web off, and compose only mounts deploy/config, so `up -d app` would change nothing. A restart returns
     * before the application has started, so the start-up log is read only after `up -d --wait app` (R27). The C5B2
     * runbook does the same when it sets the website address and turns the summary on.
     */
    @Test
    void afterAWebSettingIsCorrectedTheRunbooksRestartTheAppAndWaitBeforeReadingItsLog() throws IOException {
        String compose = "docker compose --env-file deploy/.env ";
        String restartWaitLog = compose + "restart app && " + compose + "up -d --wait app && " + compose
                + "logs --tail 30 app";
        String c5b1 = read("docs/ops/c5b1-runbook.md");
        List<String> sections = List.of(section(read("docs/ops/c5a-runbook.md"), "## 6. ", "## 7. "),
                section(c5b1, "### 2.5 ", "### 2.6 "), section(c5b1, "### 7.1 ", "### 7.2 "),
                section(read("docs/ops/c5b2-runbook.md"), "### 4.2 ", "### 4.3 "));
        for (String text : sections) {
            assertThat(text).contains(restartWaitLog)
                    .doesNotContain(compose + "restart app && " + compose + "logs")
                    .doesNotContain("Correct the setting and run the `up -d app` command");
        }
        assertThat(section(c5b1, "### 8.1 ", "### 8.2 ")).doesNotContain("then `up -d app`");
    }

    /**
     * The numbers the C5B1 runbook writes into the log lines it quotes are the code's constants (R27), so a changed
     * constant cannot leave a quoted line that the code no longer writes.
     */
    @Test
    void theNumbersInTheQuotedLogLinesAreTheCodesConstants() throws ReflectiveOperationException, IOException {
        String quotes = section(read("docs/ops/c5b1-runbook.md"), "### 8.1 From the app", "### 8.2 ");
        assertThat(quotes)
                .contains("at the receiving cap (" + constant("ingest.UploadGate", "RECEIVING") + " at once, at most "
                        + constant("ingest.UploadGate", "PER_TENANT") + " for one tenant)")
                .contains("after waiting " + ((Duration) constant("ingest.UploadGate", "PARSE_WAIT")).toSeconds()
                        + " s at the parse cap")
                .contains("already holds " + constant("web.PendingSignIns", "PER_ADDRESS") + " pending sign-ins")
                .contains("with a form body over " + constant("web.BodyGateFilter", "MAX_FORM_BYTES") + " bytes");
    }

    /**
     * The C5B1 runbook quotes the line of every bound that can refuse an SBOM, with the bound's name as the code has
     * it (plan C5B2, ruling 14), so a new bound or a renamed one cannot leave step 8.1 behind. The test below checks
     * that the quoted lines are ones the code writes.
     */
    @Test
    void theRunbookQuotesTheLineOfEveryBoundThatRefusesAnSbom() throws ReflectiveOperationException, IOException {
        String quotes = section(read("docs/ops/c5b1-runbook.md"), "### 8.1 From the app", "### 8.2 ");
        Class<?> bound = Class.forName("com.witnyx.cloud.ingest.SbomValueCount$Over");
        java.lang.reflect.Method name = Class.forName("com.witnyx.cloud.ingest.DeployController")
                .getDeclaredMethod("boundName", bound);
        name.setAccessible(true);

        assertThat(bound.getEnumConstants()).isNotEmpty();
        for (Object each : bound.getEnumConstants()) {
            assertThat(quotes).contains("- `ingest: SBOMs refused 413 at the " + name.invoke(null, each)
                    + " bound since the last such line: <count>` (WARN): ");
        }
    }

    /** A static field of a class of {@code com.witnyx.cloud}, package-private ones included. */
    private static Object constant(String className, String field) throws ReflectiveOperationException {
        java.lang.reflect.Field value = Class.forName("com.witnyx.cloud." + className).getDeclaredField(field);
        value.setAccessible(true);
        return value.get(null);
    }

    /**
     * The C5B1 runbook says that a second compose project on the server cannot start the app (review ruling R19):
     * the network edge has a fixed subnet, which it names as compose.yaml has it, and Docker refuses an overlapping one.
     */
    @Test
    @SuppressWarnings("unchecked")
    void theRunbookSaysASecondProjectCannotStartTheAppBesideTheFixedEdgeSubnet() throws IOException {
        Map<String, Object> compose = new Yaml().load(read("compose.yaml"));
        Map<String, Map<String, Object>> networks = (Map<String, Map<String, Object>>) compose.get("networks");
        List<Map<String, Object>> config =
                (List<Map<String, Object>>) ((Map<String, Object>) networks.get("edge").get("ipam")).get("config");
        String subnet = (String) config.getFirst().get("subnet");

        String upgrade = section(read("docs/ops/c5b1-runbook.md"), "### 2.3 ", "### 2.4 ");
        assertThat(upgrade).contains("`" + subnet + "`")
                .contains("a second compose project on this server cannot start `app`")
                .contains("Pool overlaps with other one on this address space");
        String c4 = read("docs/ops/c4-runbook.md");
        assertThat(c4).contains("cannot run `app`, so it cannot run `evidence-check` either (C5B1 runbook, step 2.3)")
                .doesNotContain("restore it into a scratch project with the drill of C1 step 9 and run `evidence-check`");
    }

    /**
     * The C5B1 runbook states the proxy's connection cap and its two port settings as the Caddyfile and compose.yaml
     * have them (review ruling R28), says how to read the settings back, and names the residual at going public as a
     * known limit, not a condition.
     */
    @Test
    @SuppressWarnings("unchecked")
    void theRunbookStatesTheProxysConnectionCapAndPortSettingsAsDeployed() throws IOException {
        String caddyfile = read("deploy/proxy/Caddyfile");
        Matcher cap = Pattern.compile("(?m)^\\s*max_conns_per_host (\\d+)$").matcher(caddyfile);
        assertThat(cap.find()).isTrue();
        assertThat(caddyfile).contains("keepalive_idle_conns_per_host " + cap.group(1));

        Map<String, Object> compose = new Yaml().load(read("compose.yaml"));
        Map<String, Map<String, Object>> services = (Map<String, Map<String, Object>>) compose.get("services");
        Map<String, Object> sysctls = (Map<String, Object>) services.get("proxy").get("sysctls");
        String reuse = String.valueOf(sysctls.get("net.ipv4.tcp_tw_reuse"));
        String range = String.valueOf(sysctls.get("net.ipv4.ip_local_port_range"));
        assertThat(range).matches("\\d+ \\d+");

        String runbook = read("docs/ops/c5b1-runbook.md");
        String burst = section(runbook, "### 7.6 ", "## 8. ");
        assertThat(burst).contains("**At most " + cap.group(1) + " connections to the app on each route**")
                .contains("`net.ipv4.tcp_tw_reuse: " + reuse + "`")
                .contains("`net.ipv4.ip_local_port_range: \"" + range + "\"`");
        assertThat(section(runbook, "## 5. ", "## 6. "))
                .contains("cat /proc/sys/net/ipv4/tcp_tw_reuse /proc/sys/net/ipv4/ip_local_port_range")
                .contains("Expected: `" + reuse + "`, then `" + range.replace(" ", "` and `") + "`");
        assertThat(section(runbook, "### 4.1 ", "### 4.2 ")).contains("**A known limit, not a condition.**")
                .contains("One address can fill a route's " + cap.group(1)).contains("going public does not wait");
    }

    /**
     * Every log line the C5B1 runbook quotes from the application (step 8.1) is one that the code writes: it matches
     * a format of {@code src/main} whose fixed text is the line's, where the runbook writes {@code <...>} and the
     * format {@code {}} for a value. A format with little fixed text cannot stand in for a longer line.
     */
    @Test
    void everyLogLineTheRunbookQuotesFromTheApplicationIsOneTheCodeWrites() throws IOException {
        List<String> lines = quotedLines(section(read("docs/ops/c5b1-runbook.md"), "### 8.1 From the app", "### 8.2 "));
        assertThat(lines).hasSizeGreaterThanOrEqualTo(10)
                .contains("web: forwarded headers arrived from an address that is not trusted; check "
                        + "WITNYX_PROXY_ADDRESS");

        assertTheCodeWritesEach(lines);
    }

    /**
     * Every log line the C5B2 runbook quotes is one that the code writes, as for the C5B1 runbook: step 10's list,
     * with the summary's lines (plan C5B2, ruling 3, amendments A2 and A8) and, from the alerts' mail sender, the line
     * of a failed email, which the C3 daily check counts (A13); and every inline code span elsewhere in the runbook
     * that starts with "summary: ", as steps 3, 4.2, 4.3 and 6.5 quote them (review ruling R42).
     */
    @Test
    void everyLogLineTheC5b2RunbookQuotesIsOneTheCodeWrites() throws IOException {
        String runbook = read("docs/ops/c5b2-runbook.md");
        List<String> lines = quotedLines(section(runbook, "## 10. ", "## 11. "));
        assertThat(lines).hasSizeGreaterThanOrEqualTo(10)
                .contains("summary: <n> tenants (<n> stopped) for <yyyy-MM>: <n> emails (<n> accepted, <n> refused, "
                        + "<n> failed)")
                .contains("summary: no summary goes out while witnyx.alerts.enabled is false")
                .contains("alerts: email <uuid> failed (<class> < <class>)");
        assertThat(lines.stream().filter(line -> line.startsWith("summary: ")).count()).isGreaterThanOrEqualTo(7);
        assertTheCodeWritesEach(lines);

        String prose = Pattern.compile("(?ms)^ *(`{3,})[a-z]*\n.*?^ *\\1$").matcher(runbook).replaceAll("");
        List<String> spans = Pattern.compile("`([^`\n]+)`").matcher(prose).results().map(result -> result.group(1))
                .filter(span -> span.matches("summary: \\S.*")).toList();
        assertThat(spans).hasSizeGreaterThanOrEqualTo(13)
                .contains("summary: <n> tenants (0 stopped) for <yyyy-MM>: <n> emails (<n> accepted, 0 refused, "
                        + "0 failed)");
        assertTheCodeWritesEach(spans);
    }

    /**
     * The C5B2 runbook lets a partner go in amendment A5's order (review ruling R42): the final export, only once
     * origin binding is decided, then the keys revoked, then the people erased, since erasing first strips their names
     * from the dossier; and it says what stays.
     */
    @Test
    void theC5b2RunbookLetsAPartnerGoInTheOrderOfAmendmentA5() throws IOException {
        String step = section(read("docs/ops/c5b2-runbook.md"), "## 8. ", "## 9. ");
        int export = step.indexOf("**A final export, only once origin binding is decided**");
        int revoke = step.indexOf(" app key-revoke ");
        int erase = step.indexOf(" app identity-erase ");
        assertThat(export).as("the final export").isNotNegative();
        assertThat(revoke).as("key-revoke after the export").isGreaterThan(export);
        assertThat(erase).as("identity-erase after key-revoke").isGreaterThan(revoke);
        assertThat(step.indexOf("**What stays.**")).as("what stays, after the three").isGreaterThan(erase);
    }

    /**
     * The C5B2 runbook's upgrade checks the migration plan C5B2 adds, V11, under the name Flyway logs for it, and only
     * then reinstalls backup.sh, whose counts file it describes with one line for each table the migrations up to V11
     * create (amendment A14; another test checks that the script counts every table). Its settings are the defaults of
     * application.yml, and the block that starts the beta turns the summary on with them (rulings 3 and 9).
     */
    @Test
    void theC5b2RunbooksUpgradeAndSettingsMatchTheMigrationTheBackupAndTheDefaults() throws IOException {
        String runbook = read("docs/ops/c5b2-runbook.md");
        String upgrade = section(runbook, "## 2. ", "## 3. ");

        java.util.function.ToIntFunction<Path> version = file -> Integer.parseInt(file.getFileName().toString()
                .substring(1, file.getFileName().toString().indexOf("__")));
        List<Path> migrations;
        try (Stream<Path> files = Files.list(Path.of("src/main/resources/db/migration"))) {
            migrations = files.filter(file -> file.getFileName().toString().matches("V\\d+__.+\\.sql"))
                    .filter(file -> version.applyAsInt(file) <= 11)
                    .sorted(java.util.Comparator.comparingInt(version)).toList();
        }
        String v11 = migrations.getLast().getFileName().toString();
        assertThat(v11).startsWith("V11__");
        assertThat(upgrade)
                .contains("Migrating schema \"public\" to version \"11 - "
                        + v11.substring(5, v11.length() - 4).replace('_', ' ') + "\"")
                .contains("now at version v11`")
                .contains(migrations.stream().map(file -> String.valueOf(version.applyAsInt(file)))
                        .collect(Collectors.joining(",")) + "\n");

        List<String> tables = new ArrayList<>();
        for (Path migration : migrations) {
            Pattern.compile("(?mi)^\\s*CREATE TABLE\\s+(?:IF NOT EXISTS\\s+)?(\\w+)")
                    .matcher(Files.readString(migration, StandardCharsets.UTF_8)).results()
                    .forEach(result -> tables.add(result.group(1)));
        }
        assertThat(upgrade).contains("Expected: " + tables.size() + " lines, from `" + tables.getFirst() + " <n>` to `"
                + tables.getLast() + " <n>`");
        assertThat(upgrade.indexOf("Install the current `backup.sh`"))
                .isGreaterThan(upgrade.indexOf("now at version v"));

        List<PropertySource<?>> main = new YamlPropertySourceLoader().load("main",
                new ClassPathResource("application.yml"));
        SummaryProperties defaults = summaryProperties(main);
        String[] cron = defaults.cron().split(" ");
        String settings = section(runbook, "## 3. ", "## 4. ");
        assertThat(settings).contains("| `witnyx.summary.cron` | `" + defaults.cron() + "` | ")
                .contains(String.format("daily at %02d:%02d", Integer.parseInt(cron[2]), Integer.parseInt(cron[1])))
                .contains("| `witnyx.summary.send-days` | `" + defaults.sendDays() + "` | ")
                .contains("days 1 to " + defaults.sendDays() + ",")
                .contains("| `witnyx.summary.enabled` | `false` | ")
                .contains("`witnyx.alerts.enabled` are both `true`")
                .contains("| `witnyx.web.website-url` | empty");

        Matcher block = Pattern.compile("(?m)^```yaml\n(witnyx:\n  summary:\n[\\s\\S]*?)^```$")
                .matcher(section(runbook, "### 4.2 ", "### 4.3 "));
        assertThat(block.find()).as("the block that turns the summary on").isTrue();
        List<PropertySource<?>> beta = new ArrayList<>(new YamlPropertySourceLoader().load("beta settings",
                new ByteArrayResource(block.group(1).getBytes(StandardCharsets.UTF_8))));
        beta.addAll(main);
        assertThat(summaryProperties(beta))
                .isEqualTo(new SummaryProperties(true, defaults.cron(), defaults.sendDays()));
        assertThat(section(runbook, "## 6. ", "## 7. "))
                .contains(String.format("**Daily at %02d:%02d UTC**", Integer.parseInt(cron[2]),
                        Integer.parseInt(cron[1])))
                .contains("On days 1 to " + defaults.sendDays() + " of a month");
    }

    /**
     * The sign-up runbook (plan M7) names each setting with its environment variable and default, as application.yml
     * reads them, and step 9 lists exactly the log lines the sign-up code writes, each with the level of the call that
     * writes it, a {@code <...>} standing for each value. The start-up line about a version is checked by its end:
     * its middle is {@code SignUpProperties}' message.
     */
    @Test
    void theSignUpRunbooksSettingsAndLogLinesMatchTheCode() throws IOException {
        String runbook = read("docs/ops/sign-up-runbook.md");
        String yaml = read("src/main/resources/application.yml");
        for (String[] setting : List.of(new String[] {"enabled", "ENABLED", "false"},
                new String[] {"max-workspaces", "MAX_WORKSPACES", "25"}, new String[] {"max-per-day", "MAX_PER_DAY", "5"},
                new String[] {"terms-version", "TERMS_VERSION", ""}, new String[] {"dpa-version", "DPA_VERSION", ""},
                new String[] {"notify-to", "NOTIFY_TO", ""})) {
            assertThat(yaml).contains("    " + setting[0] + ": ${WITNYX_SIGNUP_" + setting[1] + ":" + setting[2] + "}\n");
            assertThat(runbook).contains("| `witnyx.signup." + setting[0] + "` | `WITNYX_SIGNUP_" + setting[1] + "` | "
                    + (setting[2].isEmpty() ? "empty" : "`" + setting[2] + "`") + " | ");
        }

        Map<String, String> code = signUpLogLines();
        String versionLine = "sign-up: {}; sign-up stays off until the setting is corrected and the service restarted";
        assertThat(code).containsEntry(versionLine, "ERROR");
        Map<String, String> documented = new LinkedHashMap<>();
        Matcher lines = Pattern.compile("`((?:web sign-up |sign-up: |web sign-in failed: the session of the sign-up)"
                        + "[^`]*)` \\((INFO|WARN|ERROR)")
                .matcher(section(runbook, "## 9. ", "## Never"));
        while (lines.find()) {
            if (lines.group(1).contains("-version must be") || lines.group(1).contains("notify-to must be")) {
                assertThat(lines.group(1)).endsWith(versionLine.substring("sign-up: {}".length()));
                assertThat(lines.group(2)).isEqualTo("ERROR");
            } else {
                assertThat(documented.put(lines.group(1).replaceAll("<[^>]*>", "{}"), lines.group(2)))
                        .as("a line quoted twice: %s", lines.group(1)).isNull();
            }
        }
        Map<String, String> expected = new LinkedHashMap<>(code);
        expected.remove(versionLine);
        assertThat(documented).hasSize(16).containsExactlyInAnyOrderEntriesOf(expected);
    }

    /**
     * The strings of the sign-up page's wording that the runbook's step 6 gives the lawyer, in backticks, are the
     * strings of {@code signup.tsx} and {@code welcome.tsx}: tags and the {@code {" "}} between words are taken away,
     * a {@code <...>} in the runbook stands for any value, and the operator's contact (plan M9b, ruling M9b-5) is one
     * of those values.
     */
    @Test
    void theSignUpRunbooksWordingIsTheWordingOfThePages() throws IOException {
        String pages = read("web/src/routes/signup.tsx") + "\n" + read("web/src/routes/welcome.tsx");
        String page = pages.replace("{operatorContact}", "").replace("{\" \"}", " ")
                .replaceAll("</?[A-Za-z][^>]*>", "").replaceAll("\\s+", " ").replaceAll(" ([,.])", "$1");
        String wording = section(read("docs/ops/sign-up-runbook.md"), "## 6. ", "## 7. ");
        wording = wording.substring(wording.indexOf("**\"Create your workspace\""),
                wording.indexOf("**What is recorded.**"));
        List<String> checked = new ArrayList<>();
        for (String quoted : Pattern.compile("`([^`]+)`").matcher(wording).results().map(result -> result.group(1))
                .filter(text -> !text.contains("<website>")).toList()) {
            for (String piece : quoted.split("<[^>]*>")) {
                assertThat(page).as("the pages' wording for %s", quoted).contains(piece.strip());
            }
            checked.add(quoted);
        }
        assertThat(checked).hasSize(31);
    }

    /** The code's log calls of the sign-up, text and level: a literal that starts as the runbook's step 9 lines do. */
    private static Map<String, String> signUpLogLines() throws IOException {
        Pattern joint = Pattern.compile("\"\\s*\\+\\s*\"");
        Pattern call = Pattern.compile("log\\.(info|warn|error)\\(\\s*\"((?:[^\"\\\\\\n]|\\\\.)*)\"");
        Map<String, String> lines = new LinkedHashMap<>();
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path file : files.filter(path -> path.toString().endsWith(".java")).toList()) {
                String source = joint.matcher(Files.readString(file, StandardCharsets.UTF_8)).replaceAll("");
                call.matcher(source).results().forEach(result -> {
                    String text = result.group(2);
                    if (text.startsWith("web sign-up ") || text.startsWith("sign-up: ")
                            || text.equals("web sign-in failed: the session of the sign-up is gone")) {
                        lines.put(text, result.group(1).toUpperCase(Locale.ROOT));
                    }
                });
            }
        }
        return lines;
    }

    /** The C5A runbook's one settings block (step 5.3), from {@code witnyx:} to its closing fence. */
    private static String runbookWebBlock(String runbook) {
        Matcher block = Pattern.compile("(?m)^```yaml\n(witnyx:\n  web:\n[\\s\\S]*?)^```$").matcher(runbook);
        assertThat(block.find()).as("the runbook's settings block").isTrue();
        String yaml = block.group(1);
        assertThat(block.find()).as("a second settings block").isFalse();
        return yaml;
    }

    /**
     * The web settings of {@code yaml}, bound as the application binds them, with the client secret that deploy/.env
     * gives: the one setting no file holds.
     */
    private static WebProperties webProperties(String yaml) throws IOException {
        List<ConfigurationPropertySource> sources = new ArrayList<>();
        sources.add(new MapConfigurationPropertySource(Map.of("witnyx.web.oidc.client-secret", "from-env")));
        ConfigurationPropertySources.from(new YamlPropertySourceLoader().load("web settings",
                new ByteArrayResource(yaml.getBytes(StandardCharsets.UTF_8)))).forEach(sources::add);
        return new Binder(sources).bind("witnyx.web", WebProperties.class).get();
    }

    /** The summary settings that {@code yaml} gives, bound as the application binds them. */
    private static SummaryProperties summaryProperties(List<PropertySource<?>> yaml) {
        return new Binder(ConfigurationPropertySources.from(yaml)).bind("witnyx.summary", SummaryProperties.class)
                .get();
    }

    private static List<String> images(String text) {
        Matcher matcher = IMAGE_LINE.matcher(text);
        return matcher.results().map(result -> result.group(1)).toList();
    }

    /** Every key of {@code map} and of the maps and lists inside it, at any depth. */
    private static List<String> keys(Map<?, ?> map) {
        List<String> keys = new ArrayList<>();
        map.forEach((key, value) -> {
            keys.add(String.valueOf(key));
            keys.addAll(keysIn(value));
        });
        return keys;
    }

    private static List<String> keysIn(Object value) {
        if (value instanceof Map<?, ?> map) {
            return keys(map);
        }
        if (value instanceof List<?> list) {
            return list.stream().flatMap(item -> keysIn(item).stream()).toList();
        }
        return List.of();
    }
}
