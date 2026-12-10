package com.witnyx.cloud.deploy;

import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.entry;

/**
 * The Kubernetes files of plan K1 (rulings R1 to R4, R6, R7, R9, R12 and R13): the base, the two overlays and the
 * migrations' Job template under {@code deploy/k8s}. Each object keeps what holds under compose (spec section 3): one
 * application instance, the owner's password only where it is needed, least rights, the reviewed proxy in front,
 * forwarded headers believed from the proxy alone, IPv4 only, and volumes that outlive the setup. The network
 * policies let only Traefik reach the proxy, and only the database's clients reach the database, and
 * keep every other pod from the metadata service's range (plan K3, ruling R7), and the ops jobs get exactly what
 * their scripts read. Where compose already says something, this test reads it from
 * {@code compose.yaml}, so the two cannot drift apart. It reads the files with SnakeYAML and needs neither a cluster
 * nor {@code kubectl}; Tasks 4 and 5 of the plan apply them to a real k3s.
 */
class KubernetesFilesTest {

    private static final Path K8S = Path.of("deploy/k8s");
    private static final Path BASE = K8S.resolve("base");
    private static final Path MIGRATE = K8S.resolve("jobs/migrate.yaml");
    private static final Path OPS = K8S.resolve("ops");
    private static final List<String> OVERLAYS = List.of("local", "hetzner");
    /** The overlay of witnyx/infra's one server (plan M5): the one place that names the public host. */
    private static final Path LEAN = K8S.resolve("overlays/lean");
    private static final String PART_OF = "app.kubernetes.io/part-of";
    private static final String COMPONENT = "app.kubernetes.io/component";
    /**
     * Every pod's component (ruling R2, and the radar check that Task 2 ported). Selectors and network policies use
     * these labels and nothing else.
     */
    private static final List<String> COMPONENTS = List.of("db", "app", "migrate", "admin", "backup", "freshness",
            "ledger-check", "radar-check");
    private static final String STORAGE_CLASS = "witnyx-retain";
    /** The images the deploy script tags (ruling R7). Each file names them with the tag unset. */
    private static final List<String> PRIVATE_IMAGES =
            List.of("witnyx-cloud", "witnyx-ops");
    /** The token that deploy.sh replaces with the app's whole image name, witnyx-cloud:TAG (ruling R1). */
    private static final String CLOUD_IMAGE = "@CLOUD_IMAGE@";

    /**
     * The containers that run the application image (spec section 3, item 1): the one app pod, the migrations and the
     * one-shot admin pods of ruling R14; nothing else.
     */
    private static final List<String> APPLICATION_RUNNERS =
            List.of("Job/migrate/migrate", "Pod/admin-/admin", "StatefulSet/app/app");
    /**
     * Who reads each Secret (ruling R10), as "Kind/name". The owner's password reaches only the database, the
     * migrations and the four ops CronJobs (ruling R12 and the radar check; Global Constraints, item 2), and the
     * backup's key only the backup.
     */
    private static final Map<String, List<String>> SECRET_READERS = Map.of(
            "db-owner", List.of("CronJob/backup", "CronJob/freshness", "CronJob/ledger-check", "CronJob/radar-check",
                    "Job/migrate", "StatefulSet/db"),
            "db-app", List.of("Pod/admin-", "StatefulSet/app", "StatefulSet/db"),
            "app-secrets", List.of("StatefulSet/app"),
            "backup-target", List.of("CronJob/backup"));
    /**
     * The pods that get a service account token, each its own account's, named as its component. Only the two checks
     * that read the app's log may (ruling R13).
     */
    private static final List<String> TOKEN_MOUNTED = List.of("CronJob/ledger-check", "CronJob/radar-check");
    /**
     * Each container's memory limit, which is also its request, but for {@link #REQUESTS_BELOW_LIMITS} (spec section 3,
     * item 3; rulings R3, R4, R9, R12 and R14). Map.ofEntries, so the list can grow past ten.
     */
    private static final Map<String, String> MEMORY = Map.ofEntries(
            Map.entry("StatefulSet/db/db", "1Gi"),
            Map.entry("StatefulSet/app/app", "2Gi"),
            Map.entry("StatefulSet/app/proxy", "256Mi"),
            Map.entry("Job/migrate/migrate", "512Mi"),
            Map.entry("CronJob/backup/backup", "256Mi"),
            Map.entry("CronJob/freshness/freshness", "256Mi"),
            Map.entry("CronJob/ledger-check/ledger-check", "256Mi"),
            Map.entry("CronJob/radar-check/radar-check", "256Mi"),
            Map.entry("CronJob/backup/wait-for-db", "32Mi"),
            Map.entry("CronJob/freshness/wait-for-db", "32Mi"),
            Map.entry("CronJob/ledger-check/wait-for-db", "32Mi"),
            Map.entry("CronJob/radar-check/wait-for-db", "32Mi"),
            Map.entry("Pod/admin-/admin", "2Gi"),
            Map.entry("Pod/admin-/holder", "64Mi"));
    /**
     * The containers that request less memory than their limit, with that request. The admin pod's command keeps the
     * app's 2Gi limit but requests 512Mi, so it fits beside app-0 on one CX23. Once it uses more than it requests, it is
     * the first pod the kubelet evicts and the first the kernel's OOM killer picks if the node runs short of memory,
     * because app-0 requests all it may use. Every other container requests its limit.
     */
    private static final Map<String, String> REQUESTS_BELOW_LIMITS = Map.of("Pod/admin-/admin", "512Mi");
    /**
     * The user and group each container runs as. The database's entrypoint starts as root to prepare its folders and
     * then runs PostgreSQL as its own user, as under compose, so it is the one container not listed. The ops jobs run
     * as the ops image's user, postgres (70).
     */
    private static final Map<String, String> USERS = Map.ofEntries(
            Map.entry("StatefulSet/app/app", "10001:10001"),
            Map.entry("StatefulSet/app/proxy", "1000:1000"),
            Map.entry("Job/migrate/migrate", "10001:10001"),
            Map.entry("CronJob/backup/backup", "70:70"),
            Map.entry("CronJob/freshness/freshness", "70:70"),
            Map.entry("CronJob/ledger-check/ledger-check", "70:70"),
            Map.entry("CronJob/radar-check/radar-check", "70:70"),
            Map.entry("CronJob/backup/wait-for-db", "70:70"),
            Map.entry("CronJob/freshness/wait-for-db", "70:70"),
            Map.entry("CronJob/ledger-check/wait-for-db", "70:70"),
            Map.entry("CronJob/radar-check/wait-for-db", "70:70"),
            Map.entry("Pod/admin-/admin", "10001:10001"),
            Map.entry("Pod/admin-/holder", "10001:10001"));
    /**
     * The ops jobs of ruling R12, and the radar check at the C3 runbook's time, with their schedules in UTC. Each runs
     * the script of its own name.
     */
    private static final Map<String, String> OPS_SCHEDULES = Map.of("backup", "30 2 * * *", "freshness", "0 8 * * *",
            "ledger-check", "5 8 * * *", "radar-check", "10 8 * * *");
    /**
     * How long a run of each ops job may take, in seconds, before it is stopped and fails. Only one run at a time, so a
     * run that hung would otherwise keep every later one from starting, with no failed Job to show it.
     */
    private static final Map<String, Integer> OPS_DEADLINES =
            Map.of("backup", 4 * 3600, "freshness", 600, "ledger-check", 600, "radar-check", 600);
    /**
     * The settings each ops script reads from its environment with a default (Task 2). A CronJob may set them, as
     * literals; without them the runbooks' values apply.
     */
    private static final Map<String, List<String>> OPS_SETTINGS = Map.of("backup", List.of(),
            "freshness", List.of("SOURCES", "ANCHORS_EXPECTED"), "ledger-check", List.of("DAILY_SOURCES"),
            "radar-check", List.of("ALERTS", "MAX_ATTEMPTS", "PRODUCTION"));
    /**
     * Each ops job's first container. k3s's network policy controller lets a new pod reach the database only once it
     * has seen the pod, about 50 ms after the pod starts, and each script connects at once (Task 5 measured both). So
     * each pod first asks the database until it answers, for at most a minute.
     */
    private static final List<String> WAIT_FOR_DB = List.of("/bin/sh", "-c", "for try in $(seq 1 60); do pg_isready -q"
            + " -h db -p 5432 -t 2 && exit 0; sleep 1; done; echo 'wait-for-db: FAILED: the database did not answer for"
            + " a minute'; exit 1");
    /** The components that may reach the database (ruling R6): every pod that holds one of its passwords. */
    private static final List<String> DATABASE_CLIENTS =
            List.of("app", "migrate", "admin", "backup", "freshness", "ledger-check", "radar-check");
    /**
     * The link-local range, where Hetzner's metadata service answers every process of a server at 169.254.169.254 and
     * serves the server's user data, with the k3s tokens the cluster's module writes there. No pod of the namespace may
     * connect to it (plan K3, ruling R7).
     */
    private static final String METADATA = "169.254.0.0/16";
    /**
     * The policies that select the database: the namespace's refusal of every incoming connection, which allows
     * nothing, and its own two. Policies add up, so any other that selected it would widen what it may do.
     */
    private static final List<String> DATABASE_POLICIES =
            List.of("default-deny-ingress", "db-from-clients", "db-egress-dns-only");
    /** Where the ops image's base declares a VOLUME, which is also its user's home folder. */
    private static final String IMAGE_VOLUME = "/var/lib/postgresql";
    /** The capabilities a container adds back: only the database, compose's four (plan C5B1, amendment A26). */
    private static final Map<String, List<String>> ADDED_CAPABILITIES =
            Map.of("StatefulSet/db/db", List.of("CHOWN", "DAC_READ_SEARCH", "SETGID", "SETUID"));

    /** A compose value taken from deploy/.env: ${NAME}, ${NAME:-} (empty when unset) or ${NAME:?message}. */
    private static final Pattern FROM_ENV_FILE = Pattern.compile("\\$\\{([A-Z_]+)(:-|:\\?[^}]*)?}");

    /** One document of a file under deploy/k8s. */
    private record Manifest(Path file, Map<String, Object> body) {

        String kind() {
            return (String) body.get("kind");
        }

        Map<String, Object> metadata() {
            return map(body, "metadata");
        }

        /**
         * "Kind/name". A pod that a script makes has a token where its name ends, such as "admin-@SUFFIX@"; its id
         * keeps the start of the name, such as "admin-".
         */
        String id() {
            String name = (String) metadata().get("name");
            int token = name.indexOf('@');
            return kind() + "/" + (token < 0 ? name : name.substring(0, token));
        }

        Map<String, Object> labels() {
            return map(metadata(), "labels");
        }

        /** The pod template, a pod's own metadata and spec, or null for an object that runs no pod. */
        Map<String, Object> template() {
            return switch (kind()) {
                case "StatefulSet", "Deployment", "Job" -> map(body, "spec", "template");
                case "CronJob" -> map(body, "spec", "jobTemplate", "spec", "template");
                case "Pod" -> body;
                default -> null;
            };
        }

        Map<String, Object> podSpec() {
            return map(template(), "spec");
        }

        /** The init containers and the containers. */
        List<Map<String, Object>> containers() {
            return Stream.concat(maps(podSpec(), "initContainers").stream(), maps(podSpec(), "containers").stream())
                    .toList();
        }

        Map<String, Object> container(String name) {
            List<Map<String, Object>> found = containers().stream().filter(c -> name.equals(c.get("name"))).toList();
            assertThat(found).as("%s/%s", id(), name).hasSize(1);
            return found.getFirst();
        }
    }

    private static String read(Path path) throws IOException {
        return Files.readString(path, StandardCharsets.UTF_8);
    }

    private static Object at(Object node, String... path) {
        Object value = node;
        for (String key : path) {
            if (!(value instanceof Map<?, ?> map)) {
                return null;
            }
            value = map.get(key);
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object node, String... path) {
        Object value = at(node, path);
        return value == null ? Map.of() : (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> maps(Object node, String... path) {
        Object value = at(node, path);
        return value == null ? List.of() : (List<Map<String, Object>>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<String> strings(Object node, String... path) {
        Object value = at(node, path);
        return value == null ? List.of() : (List<String>) value;
    }

    private static boolean isManifest(Path file) {
        String name = file.getFileName().toString();
        return name.endsWith(".yaml") && !name.equals("kustomization.yaml");
    }

    @SuppressWarnings("unchecked")
    private static List<Manifest> load(Path file) throws IOException {
        List<Manifest> documents = new ArrayList<>();
        for (Object document : new Yaml().loadAll(read(file))) {
            if (document != null) {
                documents.add(new Manifest(file, (Map<String, Object>) document));
            }
        }
        return documents;
    }

    /** Every document of every YAML file under deploy/k8s, the kustomizations aside. */
    private static List<Manifest> manifests() throws IOException {
        List<Manifest> manifests = new ArrayList<>();
        try (Stream<Path> files = Files.walk(K8S)) {
            for (Path file : files.filter(KubernetesFilesTest::isManifest).sorted().toList()) {
                manifests.addAll(load(file));
            }
        }
        return manifests;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> kustomization(Path folder) throws IOException {
        return new Yaml().load(read(folder.resolve("kustomization.yaml")));
    }

    /** The base: every document of the files its kustomization lists. */
    private static List<Manifest> base() throws IOException {
        List<Manifest> base = new ArrayList<>();
        for (String resource : strings(kustomization(BASE), "resources")) {
            base.addAll(load(BASE.resolve(resource)));
        }
        return base;
    }

    private static Manifest one(List<Manifest> manifests, String id) {
        List<Manifest> found = manifests.stream().filter(manifest -> manifest.id().equals(id)).toList();
        assertThat(found).as(id).hasSize(1);
        return found.getFirst();
    }

    /** The base's generated ConfigMaps, by name. */
    private static Map<String, Map<String, Object>> generators() throws IOException {
        Map<String, Map<String, Object>> generators = new TreeMap<>();
        for (Map<String, Object> generator : maps(kustomization(BASE), "configMapGenerator")) {
            generators.put((String) generator.get("name"), generator);
        }
        return generators;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> composeService(String name) throws IOException {
        Map<String, Object> compose = new Yaml().load(read(Path.of("compose.yaml")));
        return map(compose, "services", name);
    }

    /** The Secret that holds a key of deploy/.env on the cluster (ruling R10). */
    private static String secretOf(String key) {
        return switch (key) {
            case "DB_OWNER_PASSWORD" -> "db-owner";
            case "DB_APP_PASSWORD" -> "db-app";
            default -> "app-secrets";
        };
    }

    /**
     * A compose service's environment as its pod's must be: the same literals, and each value of deploy/.env read from
     * the Secret holding its key, optional where compose lets it be empty.
     */
    private static Map<String, String> composeEnvironment(String service) throws IOException {
        Map<String, String> environment = new TreeMap<>();
        map(composeService(service), "environment").forEach((name, value) -> {
            Matcher fromFile = FROM_ENV_FILE.matcher(String.valueOf(value));
            environment.put(name, fromFile.matches()
                    ? "secret " + secretOf(fromFile.group(1)) + "/" + fromFile.group(1)
                            + (":-".equals(fromFile.group(2)) ? " optional" : "")
                    : "value " + value);
        });
        return environment;
    }

    /** A container's environment in the form of {@link #composeEnvironment}. */
    private static Map<String, String> environment(Map<String, Object> container) {
        Map<String, String> environment = new TreeMap<>();
        for (Map<String, Object> variable : maps(container, "env")) {
            Map<String, Object> secret = map(variable, "valueFrom", "secretKeyRef");
            assertThat(map(variable, "valueFrom").keySet()).as("%s", variable.get("name"))
                    .isSubsetOf("secretKeyRef");
            environment.put((String) variable.get("name"), secret.isEmpty()
                    ? "value " + variable.get("value")
                    : "secret " + secret.get("name") + "/" + secret.get("key")
                            + (Boolean.TRUE.equals(secret.get("optional")) ? " optional" : ""));
        }
        return environment;
    }

    /** A container's environment of literals only. */
    private static Map<String, String> literals(Map<String, Object> container) {
        Map<String, String> environment = new TreeMap<>();
        for (Map<String, Object> variable : maps(container, "env")) {
            assertThat(variable).as("%s", variable.get("name")).containsOnlyKeys("name", "value");
            environment.put((String) variable.get("name"), (String) variable.get("value"));
        }
        return environment;
    }

    /** Compose's healthcheck of a service as an exec probe runs it: without a shell, and with compose's $$ as $. */
    @SuppressWarnings("unchecked")
    private static List<String> composeHealthcheck(String service) throws IOException {
        List<String> test = (List<String>) at(composeService(service), "healthcheck", "test");
        List<String> command = switch (test.getFirst()) {
            case "CMD" -> test.subList(1, test.size());
            case "CMD-SHELL" -> List.of(test.get(1).split(" "));
            default -> throw new AssertionError(service + ": " + test);
        };
        return command.stream().map(argument -> argument.replace("$$", "$")).toList();
    }

    /** The Secrets a pod reads: through a variable, all its keys at once, or a volume, projected or not. */
    private static Set<String> secretsRead(Map<String, Object> podSpec, List<Map<String, Object>> containers) {
        Set<String> secrets = new TreeSet<>();
        for (Map<String, Object> container : containers) {
            for (Map<String, Object> variable : maps(container, "env")) {
                Object name = at(variable, "valueFrom", "secretKeyRef", "name");
                if (name != null) {
                    secrets.add((String) name);
                }
            }
            for (Map<String, Object> source : maps(container, "envFrom")) {
                Object name = at(source, "secretRef", "name");
                if (name != null) {
                    secrets.add((String) name);
                }
            }
        }
        for (Map<String, Object> volume : maps(podSpec, "volumes")) {
            Object name = at(volume, "secret", "secretName");
            if (name != null) {
                secrets.add((String) name);
            }
            for (Map<String, Object> source : maps(volume, "projected", "sources")) {
                Object projected = at(source, "secret", "name");
                if (projected != null) {
                    secrets.add((String) projected);
                }
            }
        }
        return secrets;
    }

    private static Map<String, Object> volume(Manifest workload, String name) {
        List<Map<String, Object>> found = maps(workload.podSpec(), "volumes").stream()
                .filter(volume -> name.equals(volume.get("name"))).toList();
        assertThat(found).as("%s volume %s", workload.id(), name).hasSize(1);
        return found.getFirst();
    }

    /** The port a workload's container opens: each opens exactly one. */
    private static int containerPort(Manifest workload, String container) {
        List<Map<String, Object>> ports = maps(workload.container(container), "ports");
        assertThat(ports).as("%s/%s", workload.id(), container).hasSize(1);
        return (Integer) ports.getFirst().get("containerPort");
    }

    /** A selector of the pods whose component is one of these. */
    private static Map<String, Object> components(List<String> components) {
        return Map.of("matchExpressions", List.of(Map.of("key", COMPONENT, "operator", "In", "values", components)));
    }

    /** The spec of a network policy that lets one peer reach one TCP port of the pods it selects. */
    private static Map<String, Object> ingressTo(Map<String, Object> pods, Map<String, Object> peer, int port) {
        return Map.of("podSelector", pods, "policyTypes", List.of("Ingress"), "ingress",
                List.of(Map.of("from", List.of(peer), "ports", List.of(Map.of("protocol", "TCP", "port", port)))));
    }

    /**
     * Whether a policy's pod selector selects a pod with these labels, as Kubernetes reads it: every label of
     * matchLabels, and every expression of matchExpressions, where NotIn and DoesNotExist also match a pod without the
     * key. An empty selector selects every pod.
     */
    private static boolean selects(Map<String, Object> selector, Map<String, Object> labels) {
        for (Map.Entry<String, Object> label : map(selector, "matchLabels").entrySet()) {
            if (!label.getValue().equals(labels.get(label.getKey()))) {
                return false;
            }
        }
        for (Map<String, Object> expression : maps(selector, "matchExpressions")) {
            Object value = labels.get(expression.get("key"));
            List<String> values = strings(expression, "values");
            boolean matches = switch ((String) expression.get("operator")) {
                case "In" -> value != null && values.contains(value);
                case "NotIn" -> value == null || !values.contains(value);
                case "Exists" -> value != null;
                case "DoesNotExist" -> value == null;
                default -> throw new AssertionError("an unknown operator: " + expression);
            };
            if (!matches) {
                return false;
            }
        }
        return true;
    }

    /** The first and the last address of an IPv4 block such as 10.42.0.0/16, as numbers. */
    private static long[] range(String block) {
        String[] parts = block.split("/");
        long address = 0;
        for (String octet : parts[0].split("\\.")) {
            address = address * 256 + Integer.parseInt(octet);
        }
        long size = 1L << (32 - Integer.parseInt(parts[1]));
        long first = address - address % size;
        return new long[] {first, first + size - 1};
    }

    /**
     * Whether an egress rule lets a pod connect to some address of the IPv4 block. A rule without peers lets it connect
     * anywhere; an ipBlock does wherever it shares addresses with the block, unless one of its exceptions holds all
     * of them. A peer that selects pods or namespaces names pods' addresses, from the pod range, never the block.
     */
    private static boolean reaches(Map<String, Object> rule, String block) {
        List<Map<String, Object>> peers = maps(rule, "to");
        if (peers.isEmpty()) {
            return true;
        }
        long[] target = range(block);
        for (Map<String, Object> peer : peers) {
            Object cidr = at(peer, "ipBlock", "cidr");
            if (cidr == null || ((String) cidr).contains(":")) {
                continue;
            }
            long[] allowed = range((String) cidr);
            long first = Math.max(allowed[0], target[0]);
            long last = Math.min(allowed[1], target[1]);
            if (first <= last && strings(peer, "ipBlock", "except").stream().map(KubernetesFilesTest::range)
                    .noneMatch(except -> except[0] <= first && last <= except[1])) {
                return true;
            }
        }
        return false;
    }

    @Test
    void theBaseListsEveryFileInItsFolderAndEachOverlayAddsOnlyItsStorageClass() throws IOException {
        Map<String, Object> base = kustomization(BASE);
        try (Stream<Path> files = Files.list(BASE)) {
            assertThat(strings(base, "resources")).containsExactlyInAnyOrderElementsOf(
                    files.filter(KubernetesFilesTest::isManifest).map(file -> file.getFileName().toString()).toList());
        }
        assertThat(base).containsEntry("namespace", "witnyx");
        assertThat(one(base(), "Namespace/witnyx").labels()).doesNotContainKey(COMPONENT);

        for (String overlay : OVERLAYS) {
            assertThat(kustomization(K8S.resolve("overlays/" + overlay))).as(overlay).containsOnly(
                    entry("apiVersion", "kustomize.config.k8s.io/v1beta1"), entry("kind", "Kustomization"),
                    entry("resources", List.of("../../base", "storage-class.yaml")));
        }
    }

    @Test
    void theTwoConfigMapsAreMadeFromTheFilesComposeMountsUnderFixedNames() throws IOException {
        Map<String, Object> base = kustomization(BASE);
        assertThat(at(base, "generatorOptions", "disableNameSuffixHash")).isEqualTo(true);
        assertThat(map(base, "generatorOptions", "labels")).containsOnly(entry(PART_OF, "witnyx"));

        Map<String, Map<String, Object>> generators = generators();
        assertThat(generators).containsOnlyKeys("db-init", "proxy-caddyfile");
        try (Stream<Path> files = Files.list(Path.of("deploy/db-init"))) {
            assertThat(strings(generators.get("db-init"), "files")).containsExactlyElementsOf(
                    files.map(file -> "../../db-init/" + file.getFileName()).sorted().toList());
        }
        assertThat(strings(generators.get("proxy-caddyfile"), "files")).containsExactly("../../proxy/Caddyfile");
        for (Map<String, Object> generator : generators.values()) {
            for (String file : strings(generator, "files")) {
                assertThat(BASE.resolve(file).normalize()).isRegularFile();
            }
        }
        assertThat(strings(composeService("db"), "volumes"))
                .contains("./deploy/db-init:/docker-entrypoint-initdb.d:ro");
        assertThat(strings(composeService("proxy"), "volumes"))
                .contains("./deploy/proxy/Caddyfile:/etc/caddy/Caddyfile:ro");

        assertThat(map(generators.get("db-init"), "options", "labels")).containsOnly(entry(COMPONENT, "db"));
        assertThat(map(generators.get("proxy-caddyfile"), "options", "labels")).containsOnly(entry(COMPONENT, "app"));
    }

    @Test
    void everyObjectIsPartOfWitnyxAndEveryPodNamesTheOneComponentItsSelectorsUse() throws IOException {
        List<Manifest> manifests = manifests();
        Set<String> podComponents = new TreeSet<>();
        for (Manifest manifest : manifests) {
            assertThat(manifest.labels()).as(manifest.id()).containsEntry(PART_OF, "witnyx");
            for (Map<String, Object> claim : maps(manifest.body(), "spec", "volumeClaimTemplates")) {
                assertThat(map(claim, "metadata", "labels")).as(manifest.id()).containsEntry(PART_OF, "witnyx");
            }
            if (manifest.template() == null) {
                continue;
            }
            Object component = manifest.labels().get(COMPONENT);
            assertThat(COMPONENTS).as(manifest.id()).contains((String) component);
            assertThat(map(manifest.template(), "metadata", "labels")).as(manifest.id())
                    .containsOnly(entry(PART_OF, "witnyx"), entry(COMPONENT, component));
            if (Set.of("StatefulSet", "Deployment").contains(manifest.kind())) {
                assertThat(map(manifest.body(), "spec", "selector")).as(manifest.id())
                        .containsOnly(entry("matchLabels", Map.of(COMPONENT, component)));
            }
            podComponents.add((String) component);
        }
        for (Manifest service : manifests.stream().filter(manifest -> "Service".equals(manifest.kind())).toList()) {
            Object component = service.labels().get(COMPONENT);
            assertThat(map(service.body(), "spec", "selector")).as(service.id())
                    .containsOnly(entry(COMPONENT, component));
            assertThat(podComponents).as(service.id()).contains((String) component);
        }
        assertThat(podComponents).contains("db", "app", "migrate");
    }

    @Test
    void onlyTheAppPodsObjectsAreLabelledAppSoTheDeployAppliesThemAfterTheMigrations() throws IOException {
        List<String> labelledApp = base().stream().filter(manifest -> "app".equals(manifest.labels().get(COMPONENT)))
                .map(Manifest::id).toList();
        assertThat(labelledApp).containsExactlyInAnyOrder("Service/app", "StatefulSet/app");
        assertThat(map(generators().get("proxy-caddyfile"), "options", "labels")).containsEntry(COMPONENT, "app");

        List<String> configMaps = maps(one(base(), "StatefulSet/app").podSpec(), "volumes").stream()
                .map(volume -> (String) at(volume, "configMap", "name")).filter(name -> name != null).toList();
        assertThat(configMaps).containsExactlyInAnyOrder("app-config", "proxy-caddyfile");
    }

    @Test
    void exactlyOneApplicationInstanceRunsAndOnlyTheMigrationsBesideIt() throws IOException {
        Manifest app = one(base(), "StatefulSet/app");
        assertThat(map(app.body(), "spec")).containsEntry("replicas", 1).containsEntry("serviceName", "app")
                .containsEntry("podManagementPolicy", "OrderedReady")
                .containsEntry("updateStrategy", Map.of("type", "OnDelete"));
        assertThat(app.podSpec()).containsEntry("terminationGracePeriodSeconds", 120);
        assertThat(composeService("app")).containsEntry("stop_grace_period", "120s");
        assertThat(app.containers()).extracting(container -> container.get("name")).containsExactly("app", "proxy");

        List<String> runners = new ArrayList<>();
        for (Manifest manifest : manifests()) {
            for (Map<String, Object> container : manifest.containers()) {
                String image = (String) container.get("image");
                if (image.startsWith("witnyx-cloud:") || image.equals(CLOUD_IMAGE)) {
                    runners.add(manifest.id() + "/" + container.get("name"));
                }
            }
        }
        assertThat(runners).containsExactlyInAnyOrderElementsOf(APPLICATION_RUNNERS);
    }

    @Test
    void eachSecretReachesOnlyItsReadersAndTheOwnersPasswordOnlyTheDatabaseAndTheMigrations() throws IOException {
        Map<String, Set<String>> readers = new TreeMap<>();
        for (Manifest manifest : manifests()) {
            if (manifest.template() != null) {
                for (String secret : secretsRead(manifest.podSpec(), manifest.containers())) {
                    readers.computeIfAbsent(secret, name -> new TreeSet<>()).add(manifest.id());
                }
            }
        }
        Map<String, Set<String>> expected = new TreeMap<>();
        SECRET_READERS.forEach((secret, workloads) -> expected.put(secret, new TreeSet<>(workloads)));
        assertThat(readers).isEqualTo(expected);
    }

    @Test
    void everyContainerHasLeastRightsItsUserAndItsMemoryLimit() throws IOException {
        Map<String, String> memory = new TreeMap<>();
        Map<String, String> requests = new TreeMap<>();
        Map<String, String> users = new TreeMap<>();
        for (Manifest manifest : manifests()) {
            if (manifest.template() == null) {
                continue;
            }
            Map<String, Object> pod = manifest.podSpec();
            assertThat(pod).as(manifest.id()).doesNotContainKeys("hostNetwork", "hostPID", "hostIPC")
                    .containsEntry("automountServiceAccountToken", TOKEN_MOUNTED.contains(manifest.id()))
                    .containsEntry("enableServiceLinks", false);
            assertThat(map(pod, "securityContext", "seccompProfile")).as(manifest.id())
                    .containsOnly(entry("type", "RuntimeDefault"));
            for (Map<String, Object> container : manifest.containers()) {
                String id = manifest.id() + "/" + container.get("name");
                Map<String, Object> security = map(container, "securityContext");
                assertThat(security).as(id).containsEntry("readOnlyRootFilesystem", true)
                        .containsEntry("allowPrivilegeEscalation", false).doesNotContainKey("privileged");
                assertThat(at(security, "capabilities", "drop")).as(id).isEqualTo(List.of("ALL"));
                assertThat(at(security, "capabilities", "add")).as(id).isEqualTo(ADDED_CAPABILITIES.get(id));

                Map<String, Object> resources = map(container, "resources");
                memory.put(id, (String) at(resources, "limits", "memory"));
                if (!at(resources, "limits", "memory").equals(at(resources, "requests", "memory"))) {
                    requests.put(id, (String) at(resources, "requests", "memory"));
                }

                Object user = security.getOrDefault("runAsUser", at(pod, "securityContext", "runAsUser"));
                Object group = security.getOrDefault("runAsGroup", at(pod, "securityContext", "runAsGroup"));
                if (user != null || group != null) {
                    users.put(id, user + ":" + group);
                    assertThat(at(pod, "securityContext", "runAsNonRoot")).as(id).isEqualTo(true);
                }
            }
        }
        assertThat(memory).isEqualTo(new TreeMap<>(MEMORY));
        assertThat(requests).isEqualTo(new TreeMap<>(REQUESTS_BELOW_LIMITS));
        assertThat(users).isEqualTo(new TreeMap<>(USERS));
        assertThat(composeService("app")).containsEntry("mem_limit", "2g");
        assertThat(composeService("db")).containsEntry("mem_limit", "1g")
                .containsEntry("cap_add", ADDED_CAPABILITIES.get("StatefulSet/db/db"));
        assertThat(composeService("proxy")).containsEntry("user", USERS.get("StatefulSet/app/proxy"));
    }

    @Test
    void theAppPodsOnlyPortIsTheProxysAnd8080IsOnNoServiceAndInNoPortList() throws IOException {
        List<Manifest> base = base();
        Manifest service = one(base, "Service/app");
        assertThat(map(service.body(), "spec")).containsEntry("clusterIP", "None");
        assertThat(maps(service.body(), "spec", "ports"))
                .containsExactly(Map.of("name", "http", "port", 8081, "targetPort", "http"));

        Manifest app = one(base, "StatefulSet/app");
        assertThat(app.container("app")).doesNotContainKey("ports");
        assertThat(maps(app.container("proxy"), "ports"))
                .containsExactly(Map.of("name", "http", "containerPort", 8081));
        assertThat(literals(app.container("proxy"))).containsEntry("SITE_ADDRESS", "http://:8081")
                .containsEntry("UPSTREAM", "127.0.0.1:8080");
    }

    @Test
    void theAppHasComposesEnvironmentListensOnLoopbackAndBelievesForwardedHeadersOnlyFromTheProxy()
            throws IOException {
        Map<String, String> expected = composeEnvironment("app");
        assertThat(expected).containsEntry("WITNYX_PROXY_ADDRESS", "value 172.31.255.2/32");
        expected.put("WITNYX_PROXY_ADDRESS", "value 127.0.0.1/32");
        expected.put("SERVER_ADDRESS", "value 127.0.0.1");

        assertThat(environment(one(base(), "StatefulSet/app").container("app"))).isEqualTo(expected);
    }

    @Test
    void theAppWritesOnlyToTmpInMemoryAndToItsArtefactsVolumeAsTheImagesUser() throws IOException {
        Manifest app = one(base(), "StatefulSet/app");
        assertThat(maps(app.container("app"), "volumeMounts")).containsExactly(
                Map.of("name", "tmp", "mountPath", "/tmp"),
                Map.of("name", "artefacts", "mountPath", "/var/lib/witnyx/artefacts"),
                Map.of("name", "app-config", "mountPath", "/etc/witnyx", "readOnly", true));
        assertThat(volume(app, "tmp")).containsEntry("emptyDir", Map.of("medium", "Memory", "sizeLimit", "512Mi"));
        assertThat(strings(composeService("app"), "tmpfs")).containsExactly("/tmp:size=512m,mode=1777");
        assertThat(volume(app, "app-config"))
                .containsEntry("configMap", Map.of("name", "app-config", "optional", true));
        assertThat(strings(composeService("app"), "volumes")).contains("./deploy/config:/etc/witnyx:ro");

        assertThat(map(app.podSpec(), "securityContext")).containsEntry("runAsUser", 10001)
                .containsEntry("runAsGroup", 10001).containsEntry("fsGroup", 10001)
                .containsEntry("fsGroupChangePolicy", "OnRootMismatch");
        assertThat(maps(app.body(), "spec", "volumeClaimTemplates")).extracting(claim -> at(claim, "metadata", "name"))
                .containsExactly("artefacts");
    }

    @Test
    void theAppsProbesAreComposesHealthcheckWithoutALivenessProbe() throws IOException {
        Map<String, Object> app = one(base(), "StatefulSet/app").container("app");
        List<String> healthcheck = composeHealthcheck("app");
        assertThat(healthcheck.subList(0, 2)).containsExactly("bash", "-c");
        assertThat(at(app, "startupProbe", "exec", "command")).isEqualTo(healthcheck);
        assertThat(at(app, "readinessProbe", "exec", "command")).isEqualTo(healthcheck);
        assertThat(app).doesNotContainKey("livenessProbe");

        Map<String, Object> compose = map(composeService("app"), "healthcheck");
        assertThat(compose).containsEntry("start_period", "2m").containsEntry("start_interval", "5s")
                .containsEntry("interval", "30s").containsEntry("timeout", "5s").containsEntry("retries", 3);
        assertThat(map(app, "startupProbe")).containsEntry("periodSeconds", 5).containsEntry("timeoutSeconds", 5)
                .containsEntry("failureThreshold", 24);
        assertThat(map(app, "readinessProbe")).containsEntry("periodSeconds", 30).containsEntry("timeoutSeconds", 5)
                .containsEntry("failureThreshold", 3);
    }

    @Test
    void theProxyRunsTheReviewedCaddyfileWithExactlyTheEnvironmentProxyTestRuns() throws IOException {
        Manifest app = one(base(), "StatefulSet/app");
        Map<String, Object> proxy = app.container("proxy");
        assertThat(literals(proxy)).isEqualTo(ProxyTest.POD_ENVIRONMENT);
        assertThat(literals(proxy).get("CADDY_SERVER_OPTIONS")).contains(ProxyTest.POD_RANGE);

        String text = read(BASE.resolve("app.yaml"));
        assertThat(text).containsPattern("(?m)^ +- name: CADDY_SERVER_OPTIONS\\n +value: \\|-$");
        assertThat(text).containsPattern("(?m)^ +# .*http:// never runs ACME.*\\n( +# .*\\n)*"
                + "^ +- name: ACME_EMAIL\\n +value: unused@example\\.invalid$");

        assertThat(maps(proxy, "volumeMounts")).containsExactly(
                Map.of("name", "proxy-caddyfile", "mountPath", "/etc/caddy", "readOnly", true),
                Map.of("name", "proxy-data", "mountPath", "/data"),
                Map.of("name", "proxy-config", "mountPath", "/config"));
        assertThat(volume(app, "proxy-caddyfile")).containsEntry("configMap", Map.of("name", "proxy-caddyfile"));
        assertThat(volume(app, "proxy-data")).containsEntry("emptyDir", Map.of("medium", "Memory"));
        assertThat(volume(app, "proxy-config")).containsEntry("emptyDir", Map.of("medium", "Memory"));
        assertThat(at(proxy, "readinessProbe", "tcpSocket")).isEqualTo(Map.of("port", "http"));
        assertThat(proxy).doesNotContainKeys("livenessProbe", "command", "args");
    }

    @Test
    void theAppPodKeepsOnlyComposesSysctlThatKubernetesCallsSafe() throws IOException {
        Map<String, Object> compose = map(composeService("proxy"), "sysctls");
        assertThat(compose).containsOnlyKeys("net.ipv4.ip_unprivileged_port_start", "net.ipv4.tcp_tw_reuse",
                "net.ipv4.ip_local_port_range");

        List<Manifest> manifests = manifests();
        assertThat(maps(one(manifests, "StatefulSet/app").podSpec(), "securityContext", "sysctls")).containsExactly(
                Map.of("name", "net.ipv4.ip_local_port_range", "value", compose.get("net.ipv4.ip_local_port_range")));
        for (Manifest manifest : manifests) {
            if (manifest.template() != null && !manifest.id().equals("StatefulSet/app")) {
                assertThat(maps(manifest.podSpec(), "securityContext", "sysctls")).as(manifest.id()).isEmpty();
            }
        }
    }

    @Test
    void theDatabaseIsComposesWithAReadOnlyRootAndItsDataOnAKeptVolume() throws IOException {
        List<Manifest> base = base();
        Manifest db = one(base, "StatefulSet/db");
        assertThat(map(db.body(), "spec")).containsEntry("replicas", 1).containsEntry("serviceName", "db");
        Map<String, Object> container = db.container("db");
        assertThat(environment(container)).isEqualTo(composeEnvironment("db"));
        assertThat(at(container, "readinessProbe", "exec", "command")).isEqualTo(composeHealthcheck("db"));
        assertThat(maps(container, "ports")).containsExactly(Map.of("name", "postgres", "containerPort", 5432));

        assertThat(maps(container, "volumeMounts")).containsExactly(
                Map.of("name", "data", "mountPath", "/var/lib/postgresql"),
                Map.of("name", "db-init", "mountPath", "/docker-entrypoint-initdb.d", "readOnly", true),
                Map.of("name", "run", "mountPath", "/var/run/postgresql"),
                Map.of("name", "tmp", "mountPath", "/tmp"));
        assertThat(strings(composeService("db"), "volumes")).contains("db-data:/var/lib/postgresql");
        assertThat(volume(db, "db-init")).containsEntry("configMap", Map.of("name", "db-init", "defaultMode", 0555));
        assertThat(volume(db, "run")).containsEntry("emptyDir", Map.of());
        assertThat(volume(db, "tmp")).containsEntry("emptyDir", Map.of());
        assertThat(maps(db.body(), "spec", "volumeClaimTemplates")).extracting(claim -> at(claim, "metadata", "name"))
                .containsExactly("data");

        Manifest service = one(base, "Service/db");
        assertThat(map(service.body(), "spec")).containsEntry("clusterIP", "None");
        assertThat(maps(service.body(), "spec", "ports"))
                .containsExactly(Map.of("name", "postgres", "port", 5432, "targetPort", "postgres"));
        assertThat(map(composeService("app"), "environment"))
                .containsEntry("SPRING_DATASOURCE_URL", "jdbc:postgresql://db:5432/witnyx");
    }

    @Test
    void theDatabasePrefersANodeWithoutTheAppAndStillStartsBesideItOnOneNode() throws IOException {
        // On two workers the requests fit only with db-0 away from app-0's node, which must keep room for the backup
        // and the admin pods that run beside app-0 (ruling R18, W71). Preferred, never required: on one node (the local
        // run, or two workers down to one) db-0 still starts beside app-0.
        Manifest db = one(base(), "StatefulSet/db");
        assertThat(map(db.podSpec(), "affinity")).isEqualTo(Map.of("podAntiAffinity", Map.of(
                "preferredDuringSchedulingIgnoredDuringExecution", List.of(Map.of("weight", 100,
                        "podAffinityTerm", Map.of(
                                "labelSelector", Map.of("matchLabels", Map.of(COMPONENT, "app")),
                                "topologyKey", "kubernetes.io/hostname"))))));
        for (Manifest manifest : manifests()) {
            assertThat(map(manifest.podSpec(), "affinity", "podAntiAffinity")).as(manifest.id())
                    .doesNotContainKey("requiredDuringSchedulingIgnoredDuringExecution");
        }
    }

    @Test
    void evidenceOutlivesTheSetupInBothOverlays() throws IOException {
        Map<String, String> provisioners = Map.of("local", "rancher.io/local-path", "hetzner", "csi.hetzner.cloud");
        for (String overlay : OVERLAYS) {
            List<Manifest> classes = load(K8S.resolve("overlays/" + overlay + "/storage-class.yaml"));
            assertThat(classes).as(overlay).extracting(Manifest::id).containsExactly("StorageClass/" + STORAGE_CLASS);
            assertThat(classes.getFirst().body()).as(overlay).containsEntry("reclaimPolicy", "Retain")
                    .containsEntry("volumeBindingMode", "WaitForFirstConsumer")
                    .containsEntry("provisioner", provisioners.get(overlay));
        }
        assertThat(load(K8S.resolve("overlays/hetzner/storage-class.yaml")).getFirst().body())
                .containsEntry("allowVolumeExpansion", true);

        Map<String, Object> claim = Map.of("accessModes", List.of("ReadWriteOnce"), "storageClassName", STORAGE_CLASS,
                "resources", Map.of("requests", Map.of("storage", "10Gi")));
        for (Manifest manifest : manifests()) {
            if ("StatefulSet".equals(manifest.kind())) {
                assertThat(map(manifest.body(), "spec", "persistentVolumeClaimRetentionPolicy")).as(manifest.id())
                        .containsOnly(entry("whenDeleted", "Retain"), entry("whenScaled", "Retain"));
            }
            for (Map<String, Object> template : maps(manifest.body(), "spec", "volumeClaimTemplates")) {
                assertThat(map(template, "spec")).as(manifest.id()).isEqualTo(claim);
            }
            if ("PersistentVolumeClaim".equals(manifest.kind())) {
                assertThat(map(manifest.body(), "spec")).as(manifest.id()).isEqualTo(claim);
            }
        }
    }

    @Test
    void privateImagesAreNamedWithoutATagAndPublicOnesArePinnedByComposesDigests() throws IOException {
        Set<String> pinned = Set.of((String) composeService("db").get("image"),
                (String) composeService("proxy").get("image"));
        assertThat(pinned).hasSize(2).allMatch(image -> image.matches("[a-z]+:[0-9a-z.-]+@sha256:[0-9a-f]{64}"));
        List<String> unset = PRIVATE_IMAGES.stream().map(name -> name + ":unset").toList();

        Set<String> seen = new TreeSet<>();
        for (Manifest manifest : manifests()) {
            for (Map<String, Object> container : manifest.containers()) {
                String id = manifest.id() + "/" + container.get("name");
                String image = (String) container.get("image");
                if (pinned.contains(image)) {
                    assertThat(container).as(id).containsEntry("imagePullPolicy", "IfNotPresent");
                } else {
                    assertThat(container).as(id).containsEntry("imagePullPolicy", "Never");
                    assertThat(unset.contains(image)
                            || (manifest.file().startsWith(K8S.resolve("jobs")) && image.equals(CLOUD_IMAGE)))
                            .as("%s: %s", id, image).isTrue();
                }
                seen.add(image);
            }
        }
        assertThat(seen).containsAll(pinned).contains(CLOUD_IMAGE, "witnyx-cloud:unset",
                "witnyx-ops:unset");

        assertThat(kustomization(BASE)).doesNotContainKey("images");
        for (String overlay : OVERLAYS) {
            assertThat(kustomization(K8S.resolve("overlays/" + overlay))).doesNotContainKey("images");
        }
        assertThat(read(MIGRATE).split(Pattern.quote(CLOUD_IMAGE), -1)).as("the token appears once").hasSize(2);
    }

    @Test
    void theMigrationsRunOnceWithComposesEnvironmentAndNothingToWriteButMemory() throws IOException {
        List<Manifest> documents = load(MIGRATE);
        assertThat(documents).extracting(Manifest::id).containsExactly("Job/migrate");
        Manifest job = documents.getFirst();
        assertThat(job.metadata()).doesNotContainKey("namespace");
        assertThat(map(job.body(), "spec")).containsEntry("backoffLimit", 0);
        assertThat(job.podSpec()).containsEntry("restartPolicy", "Never");
        assertThat(job.containers()).extracting(container -> container.get("name")).containsExactly("migrate");

        Map<String, Object> container = job.container("migrate");
        assertThat(container).containsEntry("image", CLOUD_IMAGE).doesNotContainKeys("command", "args", "ports");
        assertThat(environment(container)).isEqualTo(composeEnvironment("migrate"));
        assertThat(maps(container, "volumeMounts")).containsExactly(Map.of("name", "tmp", "mountPath", "/tmp"),
                Map.of("name", "artefacts", "mountPath", "/var/lib/witnyx/artefacts"));
        assertThat(volume(job, "tmp")).containsEntry("emptyDir", Map.of("medium", "Memory", "sizeLimit", "64Mi"));
        assertThat(volume(job, "artefacts")).containsEntry("emptyDir", Map.of("medium", "Memory", "sizeLimit", "1Mi"));
        assertThat(strings(composeService("migrate"), "tmpfs")).containsExactly("/tmp:size=64m,mode=1777",
                "/var/lib/witnyx/artefacts:size=1m,uid=10001,gid=10001,mode=0700");
    }

    @Test
    void theLeanOverlayIsHetznersWithTheHostItsCertificateTheRedirectTheSolversPolicyAndTheAppForOneServer()
            throws IOException {
        Map<String, Object> kustomization = kustomization(LEAN);
        assertThat(strings(kustomization, "resources"))
                .containsExactly("../hetzner", "ingress.yaml", "redirect-https.yaml", "acme-http01-solver.yaml");

        Manifest ingress = one(load(LEAN.resolve("ingress.yaml")), "Ingress/app");
        assertThat(ingress.labels()).containsOnly(entry(PART_OF, "witnyx"));
        assertThat(map(ingress.metadata(), "annotations")).containsOnly(
                entry("cert-manager.io/cluster-issuer", "letsencrypt-prod"),
                entry("traefik.ingress.kubernetes.io/router.middlewares", "witnyx-redirect-https@kubernetescrd"));
        Map<String, Object> spec = map(ingress.body(), "spec");
        assertThat(spec).containsEntry("ingressClassName", "traefik");
        assertThat(maps(spec, "tls")).containsExactly(
                Map.of("hosts", List.of("app.witnyx.dev"), "secretName", "app-witnyx-dev-tls"));
        List<Map<String, Object>> rules = maps(spec, "rules");
        assertThat(rules).hasSize(1);
        assertThat(rules.getFirst()).containsEntry("host", "app.witnyx.dev");
        assertThat(maps(rules.getFirst(), "http", "paths")).containsExactly(Map.of("path", "/", "pathType", "Prefix",
                "backend", Map.of("service", Map.of("name", "app", "port", Map.of("number", 8081)))));
        // The Ingress's backend is the proxy's port, the app's Service's only one.
        assertThat(containerPort(one(base(), "StatefulSet/app"), "proxy")).isEqualTo(8081);

        Manifest redirect = one(load(LEAN.resolve("redirect-https.yaml")), "Middleware/redirect-https");
        assertThat(redirect.body()).containsEntry("apiVersion", "traefik.io/v1alpha1");
        assertThat(map(redirect.body(), "spec")).containsOnly(
                entry("redirectScheme", Map.of("scheme", "https", "permanent", true)));

        // Traefik's pods alone reach the solver, on its port, as they reach the proxy (app-from-traefik).
        Manifest solver = one(load(LEAN.resolve("acme-http01-solver.yaml")),
                "NetworkPolicy/acme-http01-solver-from-traefik");
        Map<String, Object> traefik = Map.of("namespaceSelector",
                Map.of("matchLabels", Map.of("kubernetes.io/metadata.name", "kube-system")),
                "podSelector", Map.of("matchLabels", Map.of("app.kubernetes.io/name", "traefik")));
        assertThat(map(solver.body(), "spec")).isEqualTo(ingressTo(
                Map.of("matchLabels", Map.of("acme.cert-manager.io/http01-solver", "true")), traefik, 8089));
        assertThat(map(one(base(), "NetworkPolicy/app-from-traefik").body(), "spec"))
                .isEqualTo(ingressTo(Map.of("matchLabels", Map.of(COMPONENT, "app")), traefik, 8081));

        // The patch: the sign-up switch off, and the proxy's trusted ranges, which cover the node's pod range
        // 10.42.0.0/24 but its network address and its gateway 10.42.0.1, each address once.
        List<Map<String, Object>> patches = maps(kustomization, "patches");
        assertThat(patches).hasSize(1);
        Map<String, Object> patch = new Yaml().load((String) patches.getFirst().get("patch"));
        assertThat(patch).containsEntry("kind", "StatefulSet").containsEntry("metadata", Map.of("name", "app"));
        List<Map<String, Object>> containers = maps(patch, "spec", "template", "spec", "containers");
        assertThat(containers).extracting(c -> c.get("name")).containsExactly("app", "proxy");
        assertThat(maps(containers.get(0), "env")).containsExactly(Map.of("name", "WITNYX_SIGNUP_ENABLED", "value", "false"));
        List<Map<String, Object>> proxyEnv = maps(containers.get(1), "env");
        assertThat(proxyEnv).extracting(e -> e.get("name")).containsExactly("CADDY_SERVER_OPTIONS");
        String options = (String) proxyEnv.getFirst().get("value");
        String[] words = options.lines().toList().getFirst().split(" ");
        // Exactly what ProxyTest runs for these ranges (AGENTS.md), so its trials hold for the lean value.
        assertThat(options).isEqualTo(ProxyTest.serverOptions(String.join(" ", List.of(words).subList(2, words.length))));
        assertThat(words[0] + " " + words[1]).isEqualTo("trusted_proxies static");
        long next = range("10.42.0.2/32")[0];
        for (String block : List.of(words).subList(2, words.length)) {
            long[] addresses = range(block);
            assertThat(addresses[0]).as(block).isEqualTo(next);
            next = addresses[1] + 1;
        }
        assertThat(next).isEqualTo(range("10.42.1.0/32")[0]);
    }

    @Test
    void onlyTheLeanOverlayNamesTheHostOrHoldsAnIngressAndEveryServiceIsIPv4Only() throws IOException {
        for (Manifest manifest : manifests()) {
            if (!manifest.file().startsWith(K8S.resolve("local")) && !manifest.file().startsWith(LEAN)) {
                assertThat(manifest.kind()).as(manifest.file().toString()).isNotEqualTo("Ingress");
            }
            if ("Service".equals(manifest.kind())) {
                assertThat(map(manifest.body(), "spec")).as(manifest.id())
                        .containsEntry("ipFamilyPolicy", "SingleStack").containsEntry("ipFamilies", List.of("IPv4"));
            }
        }
        for (String folder : List.of("base", "overlays", "jobs")) {
            try (Stream<Path> files = Files.walk(K8S.resolve(folder))) {
                for (Path file : files.filter(Files::isRegularFile).filter(file -> !file.startsWith(LEAN)).toList()) {
                    assertThat(read(file)).as(file.toString()).doesNotContainPattern("witnyx\\.(dev|com)");
                }
            }
        }
    }

    @Test
    void theNetworkPoliciesLetOnlyTraefikReachTheProxyAndOnlyTheDatabasesClientsReachTheDatabase()
            throws IOException {
        List<Manifest> base = base();
        Map<String, Object> kubeSystem = Map.of("matchLabels", Map.of("kubernetes.io/metadata.name", "kube-system"));
        Map<String, Object> traefik = Map.of("namespaceSelector", kubeSystem,
                "podSelector", Map.of("matchLabels", Map.of("app.kubernetes.io/name", "traefik")));
        Map<String, Object> dns = Map.of("namespaceSelector", kubeSystem,
                "podSelector", Map.of("matchLabels", Map.of("k8s-app", "kube-dns")));
        Map<String, Object> db = Map.of("matchLabels", Map.of(COMPONENT, "db"));
        int proxy = containerPort(one(base, "StatefulSet/app"), "proxy");
        int postgres = containerPort(one(base, "StatefulSet/db"), "db");
        assertThat(List.of(proxy, postgres)).containsExactly(8081, 5432);

        Map<String, Object> expected = new TreeMap<>(Map.of(
                "default-deny-ingress", Map.of("podSelector", Map.of(), "policyTypes", List.of("Ingress")),
                "app-from-traefik", ingressTo(Map.of("matchLabels", Map.of(COMPONENT, "app")), traefik, proxy),
                "db-from-clients", ingressTo(db, Map.of("podSelector", components(DATABASE_CLIENTS)), postgres),
                "db-egress-dns-only", Map.of("podSelector", db, "policyTypes", List.of("Egress"), "egress",
                        List.of(Map.of("to", List.of(dns), "ports", List.of(Map.of("protocol", "UDP", "port", 53),
                                Map.of("protocol", "TCP", "port", 53))))),
                "egress-except-metadata", Map.of("podSelector", Map.of("matchExpressions",
                        List.of(Map.of("key", COMPONENT, "operator", "NotIn", "values", List.of("db")))),
                        "policyTypes", List.of("Egress"), "egress", List.of(Map.of("to", List.of(Map.of("ipBlock",
                                Map.of("cidr", "0.0.0.0/0", "except", List.of(METADATA)))))))));
        Map<String, Object> policies = new TreeMap<>();
        for (Manifest manifest : manifests()) {
            if ("NetworkPolicy".equals(manifest.kind()) && !manifest.file().startsWith(LEAN)) {
                // No component: deploy.sh applies them all in its first apply, before the app pod exists. The lean
                // overlay's one policy has a test of its own.
                assertThat(manifest.labels()).as(manifest.id()).containsOnly(entry(PART_OF, "witnyx"));
                assertThat(manifest.file()).as(manifest.id()).isEqualTo(BASE.resolve("network-policies.yaml"));
                policies.put((String) manifest.metadata().get("name"), map(manifest.body(), "spec"));
            }
        }
        assertThat(policies).isEqualTo(expected);

        Set<String> holders = new TreeSet<>();
        for (Manifest manifest : manifests()) {
            if (manifest.template() != null && !"db".equals(manifest.labels().get(COMPONENT))) {
                Set<String> secrets = secretsRead(manifest.podSpec(), manifest.containers());
                if (secrets.contains("db-owner") || secrets.contains("db-app")) {
                    holders.add((String) manifest.labels().get(COMPONENT));
                }
            }
        }
        assertThat(holders).contains("app", "migrate", "backup", "freshness", "ledger-check", "radar-check");
        assertThat(DATABASE_CLIENTS).containsAll(holders).doesNotContain("db");
        assertThat(COMPONENTS).containsAll(DATABASE_CLIENTS);
    }

    @Test
    void everyPodButTheDatabaseIsKeptFromTheMetadataServiceAndOnlyTheDatabasesOwnPoliciesSelectIt()
            throws IOException {
        // The two rules on their own cases first.
        Map<String, Object> anywhere = Map.of("ipBlock", Map.of("cidr", "0.0.0.0/0"));
        Map<String, Object> exceptMetadata =
                Map.of("ipBlock", Map.of("cidr", "0.0.0.0/0", "except", List.of(METADATA)));
        assertThat(reaches(Map.of(), METADATA)).isTrue();
        assertThat(reaches(Map.of("to", List.of(anywhere)), METADATA)).isTrue();
        assertThat(reaches(Map.of("to", List.of(Map.of("ipBlock", Map.of("cidr", "169.254.169.254/32")))), METADATA))
                .isTrue();
        assertThat(reaches(Map.of("to", List.of(Map.of("ipBlock", Map.of("cidr", "0.0.0.0/0",
                "except", List.of("169.254.169.0/24"))))), METADATA)).isTrue();
        assertThat(reaches(Map.of("to", List.of(exceptMetadata)), METADATA)).isFalse();
        assertThat(reaches(Map.of("to", List.of(exceptMetadata, anywhere)), METADATA)).isTrue();
        assertThat(reaches(Map.of("to", List.of(Map.of("ipBlock", Map.of("cidr", "10.0.0.0/8")))), METADATA)).isFalse();
        assertThat(reaches(Map.of("to", List.of(Map.of("podSelector", Map.of()))), METADATA)).isFalse();
        Map<String, Object> notDb = Map.of("matchExpressions",
                List.of(Map.of("key", COMPONENT, "operator", "NotIn", "values", List.of("db"))));
        assertThat(selects(notDb, Map.of())).isTrue();
        assertThat(selects(notDb, Map.of(COMPONENT, "app"))).isTrue();
        assertThat(selects(notDb, Map.of(COMPONENT, "db"))).isFalse();
        assertThat(selects(components(List.of("db")), Map.of())).isFalse();
        assertThat(selects(Map.of("matchLabels", Map.of(COMPONENT, "db")), Map.of(COMPONENT, "app"))).isFalse();
        assertThat(selects(Map.of(), Map.of(COMPONENT, "db"))).isTrue();

        Map<String, Map<String, Object>> policies = new TreeMap<>();
        for (Manifest manifest : base()) {
            if ("NetworkPolicy".equals(manifest.kind())) {
                policies.put((String) manifest.metadata().get("name"), map(manifest.body(), "spec"));
            }
        }
        // Every pod template of the base and the job templates, and a pod with no component at all, as the local run's
        // probes: some policy limits where it may connect, and none lets it connect to the metadata service's range.
        // The database is selected by its own policies alone, so its DNS-only egress stays as it is. The restore drill
        // puts every policy of the base into its namespace and runs only the base's database there.
        Map<String, Map<String, Object>> pods = new TreeMap<>();
        for (Manifest manifest : manifests()) {
            if (manifest.template() != null) {
                pods.put(manifest.id(), map(manifest.template(), "metadata", "labels"));
            }
        }
        pods.put("a pod without labels", Map.of());
        Set<String> kept = new TreeSet<>();
        for (Map.Entry<String, Map<String, Object>> pod : pods.entrySet()) {
            List<String> selecting = policies.keySet().stream()
                    .filter(name -> selects(map(policies.get(name), "podSelector"), pod.getValue())).toList();
            if ("db".equals(pod.getValue().get(COMPONENT))) {
                assertThat(selecting).as(pod.getKey()).containsExactlyInAnyOrderElementsOf(DATABASE_POLICIES);
            }
            List<String> egress = selecting.stream()
                    .filter(name -> strings(policies.get(name), "policyTypes").contains("Egress")).toList();
            assertThat(egress).as(pod.getKey()).isNotEmpty();
            for (String name : egress) {
                for (Map<String, Object> rule : maps(policies.get(name), "egress")) {
                    assertThat(reaches(rule, METADATA)).as("%s: %s", pod.getKey(), name).isFalse();
                }
            }
            kept.add(String.valueOf(pod.getValue().get(COMPONENT)));
        }
        assertThat(kept).containsAll(COMPONENTS).contains("null");
    }

    @Test
    void theOpsJobsRunTheirScriptsOnceADayInUtcOneAtATimeAndNeverAgainAfterAFailure() throws IOException {
        List<Manifest> base = base();
        assertThat(manifests().stream().filter(manifest -> "CronJob".equals(manifest.kind())).map(Manifest::id))
                .containsExactlyInAnyOrder("CronJob/backup", "CronJob/freshness", "CronJob/ledger-check",
                        "CronJob/radar-check");
        String dockerfile = read(OPS.resolve("Dockerfile"));
        for (String name : OPS_SCHEDULES.keySet()) {
            Manifest job = one(base, "CronJob/" + name);
            assertThat(job.labels()).as(name).containsEntry(COMPONENT, name);
            assertThat(map(job.body(), "spec")).as(name).containsEntry("schedule", OPS_SCHEDULES.get(name))
                    .containsEntry("timeZone", "Etc/UTC").containsEntry("concurrencyPolicy", "Forbid")
                    .containsEntry("successfulJobsHistoryLimit", 3).containsEntry("failedJobsHistoryLimit", 5);
            assertThat(map(job.body(), "spec", "jobTemplate", "metadata", "labels")).as(name)
                    .containsOnly(entry(PART_OF, "witnyx"), entry(COMPONENT, name));
            assertThat(map(job.body(), "spec", "jobTemplate", "spec")).as(name).containsEntry("backoffLimit", 0)
                    .containsEntry("activeDeadlineSeconds", OPS_DEADLINES.get(name));
            assertThat(job.podSpec()).as(name).containsEntry("restartPolicy", "Never");
            assertThat(maps(job.podSpec(), "initContainers")).as(name).extracting(container -> container.get("name"))
                    .containsExactly("wait-for-db");
            assertThat(maps(job.podSpec(), "containers")).as(name).extracting(container -> container.get("name"))
                    .containsExactly(name);
            assertThat(job.container("wait-for-db")).as(name).containsEntry("image", "witnyx-ops:unset")
                    .containsEntry("command", WAIT_FOR_DB).doesNotContainKeys("args", "ports", "env", "envFrom");
            assertThat(job.container(name)).as(name).containsEntry("image", "witnyx-ops:unset")
                    .containsEntry("command", List.of("/usr/local/bin/" + name + ".sh"))
                    .doesNotContainKeys("args", "ports", "envFrom");
            assertThat(OPS.resolve(name + ".sh")).isRegularFile();
            assertThat(dockerfile)
                    .containsPattern("(?m)^COPY .* " + Pattern.quote(name + ".sh") + " .*/usr/local/bin/$");
        }
    }

    @Test
    void eachOpsJobGetsTheOwnersPasswordAndOnlyWhatItsScriptReads() throws IOException {
        List<Manifest> base = base();
        for (String name : OPS_SCHEDULES.keySet()) {
            String script = read(OPS.resolve(name + ".sh"));
            Map<String, String> environment = environment(one(base, "CronJob/" + name).container(name));
            Map<String, String> expected = new TreeMap<>(Map.of("PGPASSWORD", "secret db-owner/DB_OWNER_PASSWORD"));
            if ("backup".equals(name)) {
                expected.put("BACKUP_DESTINATION", "secret backup-target/BACKUP_DESTINATION");
                expected.put("BACKUP_PORT", "secret backup-target/BACKUP_PORT");
            }
            for (String setting : OPS_SETTINGS.get(name)) {
                assertThat(script).as(name).contains(setting + "=${" + setting + ":-");
                String value = environment.get(setting);
                if (value != null) {
                    assertThat(value).as("%s %s", name, setting).startsWith("value ");
                    expected.put(setting, value);
                }
            }
            assertThat(environment).as(name).isEqualTo(expected);
            for (String variable : expected.keySet()) {
                assertThat(script).as(name).contains(variable);
            }
        }
    }

    @Test
    void theBackupRunsBesideTheAppReadsTheArtefactsReadOnlyAndKeepsItsDumpsOnAKeptVolume() throws IOException {
        List<Manifest> base = base();
        Manifest app = one(base, "StatefulSet/app");
        Manifest backup = one(base, "CronJob/backup");
        assertThat(map(backup.podSpec(), "affinity")).isEqualTo(Map.of("podAffinity", Map.of(
                "requiredDuringSchedulingIgnoredDuringExecution", List.of(Map.of(
                        "labelSelector", Map.of("matchLabels", Map.of(COMPONENT, "app")),
                        "topologyKey", "kubernetes.io/hostname")))));

        Object artefactsGroup = at(app.podSpec(), "securityContext", "runAsGroup");
        assertThat(artefactsGroup).isEqualTo(10001);
        assertThat(map(backup.podSpec(), "securityContext")).containsOnly(entry("runAsUser", 70),
                entry("runAsGroup", 70), entry("runAsNonRoot", true), entry("fsGroup", 70),
                entry("fsGroupChangePolicy", "OnRootMismatch"), entry("supplementalGroups", List.of(artefactsGroup)),
                entry("seccompProfile", Map.of("type", "RuntimeDefault")));

        String claim = at(maps(app.body(), "spec", "volumeClaimTemplates").getFirst(), "metadata", "name") + "-"
                + app.metadata().get("name") + "-0";
        assertThat(claim).isEqualTo("artefacts-app-0");
        assertThat(maps(backup.container("backup"), "volumeMounts")).containsExactly(
                Map.of("name", "backup-target", "mountPath", "/etc/witnyx-backup", "readOnly", true),
                Map.of("name", "artefacts", "mountPath", "/artefacts", "readOnly", true),
                Map.of("name", "backups", "mountPath", "/var/backups/witnyx"),
                Map.of("name", "home", "mountPath", IMAGE_VOLUME, "readOnly", true));
        assertThat(volume(backup, "backup-target")).containsEntry("secret", Map.of("secretName", "backup-target",
                "defaultMode", 0400, "items", List.of(Map.of("key", "id_ed25519", "path", "id_ed25519"),
                        Map.of("key", "known_hosts", "path", "known_hosts"))));
        assertThat(volume(backup, "artefacts"))
                .containsEntry("persistentVolumeClaim", Map.of("claimName", claim, "readOnly", true));
        assertThat(volume(backup, "backups")).containsEntry("persistentVolumeClaim", Map.of("claimName", "backups"));
        assertThat(one(base, "PersistentVolumeClaim/backups").labels()).containsEntry(COMPONENT, "backup");

        assertThat(read(OPS.resolve("backup.sh"))).contains("/etc/witnyx-backup/id_ed25519",
                "/etc/witnyx-backup/known_hosts", "/artefacts/sha256/", "OUT=/var/backups/witnyx/");
    }

    @Test
    void everyOpsContainerCoversItsImagesVolumeReadOnlySoOnlyTheDumpsVolumeIsWritable() throws IOException {
        Map<String, List<String>> writable = new TreeMap<>();
        for (Manifest manifest : manifests()) {
            for (Map<String, Object> container : manifest.containers()) {
                if (!((String) container.get("image")).startsWith("witnyx-ops:")) {
                    continue;
                }
                String id = manifest.id() + "/" + container.get("name");
                List<Map<String, Object>> mounts = maps(container, "volumeMounts");
                List<Map<String, Object>> home =
                        mounts.stream().filter(mount -> IMAGE_VOLUME.equals(mount.get("mountPath"))).toList();
                assertThat(home).as(id).hasSize(1);
                assertThat(home.getFirst()).as(id).containsEntry("readOnly", true);
                assertThat(volume(manifest, (String) home.getFirst().get("name"))).as(id)
                        .containsOnlyKeys("name", "emptyDir");
                writable.put(id, mounts.stream().filter(mount -> !Boolean.TRUE.equals(mount.get("readOnly")))
                        .map(mount -> (String) mount.get("mountPath")).toList());
            }
        }
        assertThat(writable).containsEntry("CronJob/backup/backup", List.of("/var/backups/witnyx"))
                .containsEntry("CronJob/freshness/freshness", List.of())
                .containsEntry("CronJob/ledger-check/ledger-check", List.of())
                .containsEntry("CronJob/radar-check/radar-check", List.of());
        for (String name : OPS_SCHEDULES.keySet()) {
            assertThat(writable).containsEntry("CronJob/" + name + "/wait-for-db", List.of());
        }
    }

    @Test
    void onlyTheTwoLogChecksGetATokenEachAndItMayReadTheAppsLogAndNothingElse() throws IOException {
        List<Manifest> manifests = manifests();
        List<Manifest> base = base();
        assertThat(manifests).extracting(Manifest::kind).doesNotContain("ClusterRole", "ClusterRoleBinding");
        List<String> accounts = TOKEN_MOUNTED.stream().map(id -> id.substring(id.indexOf('/') + 1)).toList();
        assertThat(accounts).containsExactly("ledger-check", "radar-check");
        List<String> access = new ArrayList<>(List.of("Role/read-app-log", "RoleBinding/read-app-log"));
        for (String account : accounts) {
            access.add("ServiceAccount/" + account);
            Manifest serviceAccount = one(base, "ServiceAccount/" + account);
            assertThat(serviceAccount.labels()).as(account).containsEntry(COMPONENT, account);
            assertThat(serviceAccount.body()).as(account).containsEntry("automountServiceAccountToken", false);
        }
        assertThat(manifests.stream().filter(manifest -> Set.of("ServiceAccount", "Role", "RoleBinding")
                .contains(manifest.kind())).map(Manifest::id)).containsExactlyInAnyOrderElementsOf(access);
        for (String id : List.of("Role/read-app-log", "RoleBinding/read-app-log")) {
            assertThat(one(base, id).labels()).as(id).containsOnly(entry(PART_OF, "witnyx"));
        }

        Manifest app = one(base, "StatefulSet/app");
        String pod = app.metadata().get("name") + "-0";
        assertThat(app.container("app")).isNotEmpty();
        assertThat(maps(one(base, "Role/read-app-log").body(), "rules")).containsExactly(Map.of("apiGroups",
                List.of(""), "resources", List.of("pods/log"), "resourceNames", List.of(pod), "verbs", List.of("get")));
        Manifest binding = one(base, "RoleBinding/read-app-log");
        assertThat(map(binding.body(), "roleRef"))
                .isEqualTo(Map.of("apiGroup", "rbac.authorization.k8s.io", "kind", "Role", "name", "read-app-log"));
        // No namespace: kustomize writes the rendered account's. A written one would not follow another namespace.
        assertThat(maps(binding.body(), "subjects")).containsExactlyElementsOf(
                accounts.stream().map(account -> Map.<String, Object>of("kind", "ServiceAccount", "name", account))
                        .toList());
        for (String account : accounts) {
            assertThat(read(OPS.resolve(account + ".sh"))).as(account)
                    .contains("/pods/" + pod + "/log?container=app&sinceSeconds=");
        }

        for (Manifest manifest : manifests) {
            if (manifest.template() != null) {
                assertThat(manifest.podSpec()).as(manifest.id()).doesNotContainKey("serviceAccount");
                assertThat(at(manifest.podSpec(), "serviceAccountName")).as(manifest.id())
                        .isEqualTo(TOKEN_MOUNTED.contains(manifest.id()) ? manifest.labels().get(COMPONENT) : null);
            }
        }
    }
}
