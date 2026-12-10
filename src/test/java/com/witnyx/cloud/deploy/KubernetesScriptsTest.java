package com.witnyx.cloud.deploy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.regex.MatchResult;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.entry;

/**
 * The operating scripts of plan K1 (rulings R10, R11 and R14 to R16, interface 7): {@code deploy/k8s/lib.sh}, the
 * five scripts that source it, and the admin pod's template {@code deploy/k8s/jobs/admin.yaml}. No script touches the
 * default kubeconfig or prints a secret; the deploy renders a temporary overlay and starts the app only after the
 * migrations; an admin pod runs compose's administration line; the restore drill runs the C2 runbook's checks and
 * deletes only what it made. Plan K3 adds the one way to a node over SSH, {@code node_ssh}, the pinned images, and
 * {@code deploy/k8s/cluster-check.sh}, the read-only check of the cluster, which reads it through kubectl get alone,
 * and {@code deploy/k8s/restore.sh}, the real restore into the service's own namespace, which deletes only the
 * database's StatefulSet and claim, keeps the volume as the way back and resumes exactly the CronJobs it suspended. The
 * test reads the files and runs {@code sh} on the library alone, or on a script with stand-ins for {@code kubectl},
 * {@code docker} and {@code ssh}; it needs neither a cluster nor {@code kubectl}, and the plans run the scripts on a
 * real k3s.
 */
class KubernetesScriptsTest {

    private static final Path K8S = Path.of("deploy/k8s");
    private static final Path LIB = K8S.resolve("lib.sh");
    private static final Path ADMIN = K8S.resolve("jobs/admin.yaml");
    /** The scripts that the owner runs. Each sources the library, which is never run. */
    private static final List<String> SCRIPTS =
            List.of("secrets.sh", "load-images.sh", "deploy.sh", "admin.sh", "restore-drill.sh", "cluster-check.sh",
                    "restore.sh");
    /** The first three code lines of every script. */
    private static final List<String> PREAMBLE = List.of("set -eu", ". \"$(dirname \"$0\")/lib.sh\"", "require_kubeconfig");
    /** Two host keys of a node and one of another, made with ssh-keygen for the tests, each with its comment. */
    private static final String NODE_A_ED25519 = "ssh-ed25519"
            + " AAAAC3NzaC1lZDI1NTE5AAAAIB3DcZjGHbbMPvNTezp3PcSL63FwkwRNFnXYTjoCy+Ln root@node-a";
    private static final String NODE_A_ECDSA = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAAB"
            + "BBG8bwswqBCdDh+QPuTqaaMObx7dSGqV4gGk4Dxu4zwNt9FHA18JKxbNlVxi+dAI1hyHFHGwNyLnzTYNoI/psy+o= root@node-a";
    private static final String NODE_B_ED25519 = "ssh-ed25519"
            + " AAAAC3NzaC1lZDI1NTE5AAAAIIoVVh1+fdeA3bAeUC+F2Pb7rOPh4W9i7DPtYkqVGz/1 root@node-b";
    /** The options of every SSH to a node, in node_ssh, with HOME in place of the home folder. */
    private static final String NODE_SSH_OPTIONS = "-F none -o BatchMode=yes -o StrictHostKeyChecking=yes"
            + " -o UserKnownHostsFile=HOME/.ssh/witnyx-cluster.known_hosts -o GlobalKnownHostsFile=/dev/null"
            + " -o UpdateHostKeys=no -o IdentitiesOnly=yes -o ConnectTimeout=30 -i HOME/.ssh/witnyx-cluster";
    /** The images the deploy tags (ruling R7). */
    private static final List<String> PRIVATE_IMAGES =
            List.of("witnyx-cloud", "witnyx-ops");
    private static final List<String> APP_SECRETS = List.of("WITNYX_GITHUB_TOKEN", "WITNYX_NVD_API_KEY",
            "WITNYX_SMTP_PASSWORD", "WITNYX_ACK_KEY", "WITNYX_OIDC_CLIENT_SECRET");
    /** The keys of deploy/k8s/secrets.env (ruling R10), in the order of the example. */
    private static final List<String> SECRET_KEYS = Stream.of(List.of("DB_OWNER_PASSWORD", "DB_APP_PASSWORD"),
            APP_SECRETS, List.of("BACKUP_DESTINATION", "BACKUP_PORT")).flatMap(List::stream).toList();
    /** The comment that marks the lines admin.sh drops without ADMIN_EXPORT_TO. */
    private static final String EXPORT_MARK = "# with ADMIN_EXPORT_TO";
    /** The database's image, pinned by its index digest; the admin pod's holder runs it for its tar. */
    private static final String POSTGRES_IMAGE =
            "postgres:18-alpine@sha256:b6972e1115a4ff8eba5d7f7d19184926d1e16d7d1136ae1e1a7ebf286da0f015";
    /** The restore drill's exit: the clean-up runs, and a clean-up that left something makes a passing drill fail. */
    private static final String DRILL_TRAP =
            "trap 'status=$?; cleanup; [ -z \"$LEFT\" ] || [ \"$status\" -ne 0 ] || status=1; exit \"$status\"' EXIT";

    private static String read(Path path) throws IOException {
        return Files.readString(path, StandardCharsets.UTF_8);
    }

    private static String script(String name) throws IOException {
        return read(K8S.resolve(name));
    }

    /** A script's commands: no comment line, no blank line, and each line continued with a backslash joined. */
    private static List<String> code(String script) {
        List<String> lines = new ArrayList<>();
        StringBuilder command = new StringBuilder();
        for (String line : script.lines().toList()) {
            String stripped = line.strip();
            if (command.isEmpty() && (stripped.isEmpty() || stripped.startsWith("#"))) {
                continue;
            }
            if (stripped.endsWith("\\")) {
                command.append(stripped, 0, stripped.length() - 1);
                continue;
            }
            lines.add(command.append(stripped).toString());
            command.setLength(0);
        }
        return lines;
    }

    private static int indexOf(List<String> code, String part) {
        for (int i = 0; i < code.size(); i++) {
            if (code.get(i).contains(part)) {
                return i;
            }
        }
        throw new AssertionError("no line contains " + part);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> documents(String text) {
        List<Map<String, Object>> documents = new ArrayList<>();
        for (Object document : new Yaml().loadAll(text)) {
            if (document != null) {
                documents.add((Map<String, Object>) document);
            }
        }
        return documents;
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

    private static Map<String, Object> named(List<Map<String, Object>> items, String name) {
        List<Map<String, Object>> found = items.stream().filter(item -> name.equals(item.get("name"))).toList();
        assertThat(found).as(name).hasSize(1);
        return found.getFirst();
    }

    /** The pod spec of the StatefulSet app in the base. */
    private static Map<String, Object> appPod() throws IOException {
        return documents(read(K8S.resolve("base/app.yaml"))).stream()
                .filter(document -> "StatefulSet".equals(document.get("kind"))).findFirst()
                .map(document -> map(document, "spec", "template", "spec")).orElseThrow();
    }

    /** The admin pod, as admin.sh makes it with ADMIN_EXPORT_TO (all lines) or without it (the marked lines dropped). */
    private static Map<String, Object> adminPod(boolean exports) throws IOException {
        String text = read(ADMIN).lines().filter(line -> exports || !line.endsWith(EXPORT_MARK))
                .collect(Collectors.joining("\n"));
        List<Map<String, Object>> documents = documents(text);
        assertThat(documents).hasSize(1);
        return documents.getFirst();
    }

    /** A container's environment: "value V" for a literal, "secret NAME/KEY" for a Secret's key. */
    private static Map<String, String> environment(Map<String, Object> container) {
        Map<String, String> environment = new TreeMap<>();
        for (Map<String, Object> variable : maps(container, "env")) {
            Map<String, Object> secret = map(variable, "valueFrom", "secretKeyRef");
            environment.put((String) variable.get("name"), secret.isEmpty()
                    ? "value " + variable.get("value")
                    : "secret " + secret.get("name") + "/" + secret.get("key")
                            + (Boolean.TRUE.equals(secret.get("optional")) ? " optional" : ""));
        }
        return environment;
    }

    /** The "-e NAME=VALUE" options of compose's documented administration line (the comment above its app service). */
    private static Map<String, String> composeAdminOptions() throws IOException {
        List<String> lines = read(Path.of("compose.yaml")).lines()
                .filter(line -> line.contains("SPRING_PROFILES_ACTIVE=admin")).toList();
        assertThat(lines.getFirst()).contains(" app <command> <arguments>");
        Map<String, String> options = new LinkedHashMap<>();
        Pattern.compile(" -e ([A-Z_]+)=(\\S*)").matcher(lines.getFirst()).results()
                .forEach(option -> options.put(option.group(1), option.group(2)));
        return options;
    }

    /** The queries a drill passes to its sql function, in order. */
    private static List<String> queries(String text) {
        return Pattern.compile("sql \"([^\"]*)\"").matcher(text).results().map(match -> match.group(1)).toList();
    }

    private record Run(int status, String out, String err) {
    }

    /** Runs COMMAND in the repository's root with ENVIRONMENT alone and its standard input closed. */
    private static Run run(Map<String, String> environment, String... command) throws Exception {
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.environment().clear();
        builder.environment().putAll(environment);
        Process process = builder.start();
        process.getOutputStream().close();
        String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        String err = new String(process.getErrorStream().readAllBytes(), StandardCharsets.UTF_8);
        assertThat(process.waitFor(60, TimeUnit.SECONDS)).isTrue();
        return new Run(process.exitValue(), out, err);
    }

    /** Sources the library in sh, as a script named probe.sh in deploy/k8s, and runs one of its functions. */
    private static Run library(String function, Map<String, String> environment) throws Exception {
        return library("deploy/k8s/probe.sh", function, environment);
    }

    /** Sources the library in sh, as the script SCRIPT, and runs one of its functions. */
    private static Run library(String script, String function, Map<String, String> environment) throws Exception {
        // No kubectl on this path, unless ENVIRONMENT names another: the library's checks must stop before any.
        Map<String, String> all = new TreeMap<>(Map.of("PATH", "/usr/bin:/bin"));
        all.putAll(environment);
        return run(all, "sh", "-c", ". deploy/k8s/lib.sh; " + function, script);
    }

    /** Writes an executable sh script NAME into the folder BIN, a stand-in for a command. */
    private static void stub(Path bin, String name, String script) throws IOException {
        Path file = bin.resolve(name);
        Files.writeString(file, "#!/bin/sh\n" + script, StandardCharsets.UTF_8);
        assertThat(file.toFile().setExecutable(true)).isTrue();
    }

    /**
     * The restore drill's clean-up as the script defines it, from its variables to its traps, run in sh after a drill
     * that made its namespace and ended with STATUS. The folder BIN holds a kubectl stub that fails at the step FAILING.
     */
    private static Run drillCleanUp(Path bin, String failing, int status) throws Exception {
        String text = script("restore-drill.sh");
        String last = "trap 'exit 143' TERM\n";
        String cleanUp = text.substring(text.indexOf("\nMADE=\n") + 1, text.indexOf(last) + last.length());
        ProcessBuilder builder = new ProcessBuilder("sh", "-c",
                "set -eu\nNS=witnyx-drill\nWORK=\n" + cleanUp + "MADE=1\nexit " + status + "\n");
        builder.environment().clear();
        builder.environment().put("PATH", bin + ":/usr/bin:/bin");
        builder.environment().put("FAILING", failing);
        Process process = builder.start();
        process.getOutputStream().close();
        String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        String err = new String(process.getErrorStream().readAllBytes(), StandardCharsets.UTF_8);
        assertThat(process.waitFor(20, TimeUnit.SECONDS)).isTrue();
        return new Run(process.exitValue(), out, err);
    }

    @Test
    void everyScriptIsAnExecutablePosixScriptThatChecksTheKubeconfigBeforeAnyCommand() throws IOException {
        Map<Path, List<String>> preambles = new LinkedHashMap<>();
        SCRIPTS.forEach(name -> preambles.put(K8S.resolve(name), PREAMBLE));
        for (Map.Entry<Path, List<String>> script : preambles.entrySet()) {
            String name = script.getKey().toString();
            String text = read(script.getKey());
            assertThat(Files.isExecutable(script.getKey())).as("%s is executable", name).isTrue();
            assertThat(text).as(name).startsWith("#!/bin/sh\n");
            List<String> code = code(text);
            assertThat(code.subList(0, 3)).as(name).containsExactlyElementsOf(script.getValue());
            for (String line : code) {
                assertThat(line).as(name).doesNotContain("pipefail").doesNotContain("bash")
                        .doesNotContain("--kubeconfig").doesNotContain("kubectl config")
                        .doesNotContainPattern("set -[a-z]*x");
            }
        }
        String lib = read(LIB);
        assertThat(Files.isExecutable(LIB)).as("lib.sh is only sourced").isFalse();
        assertThat(lib).doesNotStartWith("#!").contains("\nrequire_kubeconfig() {\n").contains("\nnamespace() {\n")
                .contains("\nfail() {\n").contains("\nwait_ready() {\n").contains("\nis_ipv4() {\n")
                .contains("\nnode_ssh() {\n");
        assertThat(lib.lines()).noneMatch(line -> line.startsWith("set ") || line.startsWith("kubectl"));
    }

    @Test
    void everyScriptPassesShDashN() throws Exception {
        List<Path> scripts = new ArrayList<>();
        Stream.concat(SCRIPTS.stream(), Stream.of("lib.sh")).forEach(name -> scripts.add(K8S.resolve(name)));
        for (Path script : scripts) {
            String name = script.toString();
            Process process = new ProcessBuilder("sh", "-n", name).redirectErrorStream(true).start();
            String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            assertThat(process.waitFor(20, TimeUnit.SECONDS)).isTrue();
            assertThat(process.exitValue()).as("sh -n %s: %s", name, out).isZero();
        }
    }

    @Test
    void requireKubeconfigAcceptsOnlyOneFileOfItsOwnAndNeverTheDefaultByItsPathItsRealPathOrAHardLink(
            @TempDir Path home) throws Exception {
        Path kube = Files.createDirectories(home.resolve(".kube"));
        Path standard = Files.writeString(kube.resolve("config"), "apiVersion: v1\n");
        Path link = Files.createSymbolicLink(home.resolve("link.kubeconfig"), standard);
        // A hard link has a path of its own and is its own real path, but it is the same file.
        Path hard = Files.createLink(home.resolve("hard.kubeconfig"), standard);
        Path own = Files.writeString(home.resolve("cluster.kubeconfig"), "apiVersion: v1\n");
        String check = "require_kubeconfig; echo accepted";

        Map<String, String> refusals = new LinkedHashMap<>();
        refusals.put("", "KUBECONFIG is not set: set it to the cluster's own kubeconfig file");
        refusals.put(own + ":" + own, "KUBECONFIG names more than one file");
        refusals.put(home.resolve("missing").toString(), "KUBECONFIG names no file");
        refusals.put(standard.toString(), "KUBECONFIG is the default kubeconfig, which no script uses");
        refusals.put(link.toString(), "KUBECONFIG resolves to the default kubeconfig, which no script uses");
        refusals.put(kube.resolve("../.kube/config").toString(),
                "KUBECONFIG resolves to the default kubeconfig, which no script uses");
        refusals.put(hard.toString(), "KUBECONFIG is a hard link to the default kubeconfig, which no script uses");
        for (Map.Entry<String, String> refusal : refusals.entrySet()) {
            Map<String, String> environment = new TreeMap<>(Map.of("HOME", home.toString()));
            if (!refusal.getKey().isEmpty()) {
                environment.put("KUBECONFIG", refusal.getKey());
            }
            Run run = library(check, environment);
            assertThat(run.status()).as(refusal.getKey()).isEqualTo(1);
            assertThat(run.out()).as(refusal.getKey()).isEmpty();
            assertThat(run.err()).as(refusal.getKey()).startsWith("probe: FAILED: " + refusal.getValue());
        }
        Run accepted = library(check, Map.of("HOME", home.toString(), "KUBECONFIG", own.toString()));
        assertThat(accepted.status()).isZero();
        assertThat(accepted.out()).isEqualTo("accepted\n");
    }

    @Test
    void theNamespaceIsWitnyxUnlessANameIsGivenAndAWrongNameStopsTheScript() throws Exception {
        assertThat(library("namespace", Map.of()).out()).isEqualTo("witnyx\n");
        assertThat(library("namespace", Map.of("WITNYX_NAMESPACE", "k1-t6")).out()).isEqualTo("k1-t6\n");
        for (String wrong : List.of("Bad_Name", "-k1", "k1-", "k1 t6", "a".repeat(64))) {
            Run run = library("namespace; echo went on", Map.of("WITNYX_NAMESPACE", wrong));
            assertThat(run.status()).as(wrong).isEqualTo(1);
            assertThat(run.out()).as(wrong).isEmpty();
            assertThat(run.err()).as(wrong).startsWith("probe: FAILED: a namespace ");
        }
    }

    @Test
    void theLibraryNamesTheRepositorysRootAndItsDeployK8sFolder() throws Exception {
        String root = Path.of("").toRealPath().toString();
        for (String script : List.of("deploy/k8s/probe.sh")) {
            Run run = library(script, "echo \"$ROOT\"; echo \"$K8S\"", Map.of());
            assertThat(run.err()).as(script).isEmpty();
            assertThat(run.out()).as(script).isEqualTo(root + "\n" + root + "/deploy/k8s\n");
        }
    }

    @Test
    void nodeSshLogsInOnlyWithTheClustersKeyAndKnownHostsAndRefusesAnythingButAnIpv4Address(@TempDir Path home)
            throws Exception {
        // A stand-in ssh that prints its arguments, each in brackets.
        Path bin = Files.createDirectories(home.resolve("bin"));
        stub(bin, "ssh", "for argument do printf '[%s]' \"$argument\"; done\necho\n");
        Map<String, String> environment = Map.of("HOME", home.toString(), "PATH", bin + ":/usr/bin:/bin");
        String call = "node_ssh 192.0.2.10 k3s ctr version";
        Path ssh = home.resolve(".ssh");

        Run noKey = library(call, environment);
        assertThat(noKey.status()).isEqualTo(1);
        assertThat(noKey.out()).isEmpty();
        assertThat(noKey.err()).isEqualTo("probe: FAILED: no cluster key " + ssh
                + "/witnyx-cluster: the runbook says how to make it\n");
        Files.writeString(Files.createDirectories(ssh).resolve("witnyx-cluster"), "a key\n");
        Run noHosts = library(call, environment);
        assertThat(noHosts.status()).isEqualTo(1);
        assertThat(noHosts.err()).isEqualTo("probe: FAILED: no known hosts file " + ssh
                + "/witnyx-cluster.known_hosts: witnyx/infra's terraform apply writes it\n");
        Files.writeString(ssh.resolve("witnyx-cluster.known_hosts"), "");

        Run run = library(call, environment);
        assertThat(run.err()).isEmpty();
        assertThat(run.status()).isZero();
        String expected = (NODE_SSH_OPTIONS.replace("HOME", home.toString()) + " root@192.0.2.10 k3s ctr version")
                .replace(" ", "][");
        assertThat(run.out()).isEqualTo("[" + expected + "]\n");

        for (String wrong : List.of("", "node-1", "-oProxyCommand=sh", "192.0.2", "192.0.2.10.1", "192.0.2.256",
                "192.0.02.10", "192..2.10", ".192.0.2.10", "192.0.2.10.", " 192.0.2.10", "192.0.2.10/32", "::1")) {
            Run refused = library("node_ssh '" + wrong + "' true", environment);
            assertThat(refused.status()).as(wrong).isEqualTo(1);
            assertThat(refused.out()).as(wrong).isEmpty();
            assertThat(refused.err()).as(wrong).isEqualTo("probe: FAILED: not a node's IPv4 address: " + wrong + "\n");
        }
        assertThat(library("node_ssh 192.0.2.10", environment).err())
                .isEqualTo("probe: FAILED: node_ssh takes a node's address and a command\n");
        for (String address : List.of("0.0.0.0", "10.0.0.1", "203.0.113.7", "255.255.255.255")) {
            assertThat(library("is_ipv4 " + address + " && echo yes", Map.of()).out()).as(address).isEqualTo("yes\n");
        }
    }

    @Test
    void theDeployRendersATemporaryOverlayAndAppliesTheAppOnlyAfterTheMigrations() throws IOException {
        String text = script("deploy.sh");
        List<String> code = code(text);
        assertThat(code).contains("WORK=$(mktemp -d \"$ROOT/target/k8s-deploy.XXXXXX\")",
                "kubectl kustomize --load-restrictor LoadRestrictionsNone \"$WORK\" > \"$WORK/rendered.yaml\"");
        assertThat(text).contains("\nresources:\n  - ../../deploy/k8s/overlays/$OVERLAY\nimages:\n");
        assertThat(Pattern.compile("(?m)^  - name: (\\S+)\\n    newTag: \"\\$[A-Z]+_TAG\"$").matcher(text).results()
                .map(match -> match.group(1)).toList()).containsExactlyElementsOf(PRIVATE_IMAGES);

        List<Integer> order = Stream.of("kubectl apply -l 'app.kubernetes.io/component!=app' -f \"$WORK/rendered.yaml\"",
                "wait_ready pod/db-0 300", "delete job migrate --ignore-not-found",
                "sed \"s|@CLOUD_IMAGE@|witnyx-cloud:$CLOUD_TAG|\" \"$K8S/jobs/migrate.yaml\" | kubectl -n \"$NS\" apply -f -",
                "deploy: the migrations are done",
                "kubectl apply -l 'app.kubernetes.io/component=app' -f \"$WORK/rendered.yaml\"",
                "kubectl -n \"$NS\" delete pod app-0", "wait_ready pod/app-0 180").map(part -> indexOf(code, part))
                .toList();
        assertThat(order).isSorted().doesNotHaveDuplicates();
        assertThat(String.join("\n", code)).contains("controller-revision-hash").contains("updateRevision")
                .doesNotContain("currentRevision");
        assertThat(code.get(indexOf(code, "case \"$OVERLAY\" in") + 1)).isEqualTo("local | lean) ;;");

        for (String name : SCRIPTS) {
            for (String line : code(script(name))) {
                assertThat(line).as(name).doesNotContainPattern("apply .*-k\\b").doesNotContain("kustomize build")
                        .doesNotContain("--kustomize");
                if (line.contains("kubectl kustomize")) {
                    assertThat(line).as(name).contains("--load-restrictor LoadRestrictionsNone");
                }
            }
        }
        assertThat(code(script("restore-drill.sh")))
                .contains("WORK=$(mktemp -d \"$ROOT/target/k8s-drill.XXXXXX\")");
        assertThat(script("restore-drill.sh")).contains("\nresources:\n  - ../../deploy/k8s/base\nEOF\n");
    }

    @Test
    void theDeployRefusesTheHetznerOverlayAndPointsToLean(@TempDir Path temp) throws Exception {
        Path kubeconfig = Files.writeString(temp.resolve("kubeconfig"), "");
        Run run = run(Map.of("PATH", "/usr/bin:/bin", "HOME", temp.toString(), "KUBECONFIG", kubeconfig.toString()),
                "sh", "deploy/k8s/deploy.sh", "hetzner", "c1", "o1");
        assertThat(run.status()).isNotZero();
        assertThat(run.err()).contains("the overlay hetzner is not deployed on its own: use lean");
        assertThat(run.out()).isEmpty();
    }

    @Test
    void theRestoreOnTheHetznerCsiClassRefusesAnotherNamespaceThanWitnyxBeforeAnyChange(@TempDir Path state)
            throws Exception {
        deployedService(state);
        Files.writeString(state.resolve("class"), "csi.hetzner.cloud");
        Run run = restore(state, Map.of("WITNYX_NAMESPACE", "elsewhere"), DELETE_CLAIM,
                state.resolve("dumps/" + DUMP_NAME + ".dump").toString());
        assertThat(run.status()).isEqualTo(1);
        assertThat(run.out()).isEmpty();
        assertThat(run.err()).isEqualTo("restore: FAILED: the overlay lean needs the namespace witnyx, not elsewhere\n");
        assertThat(calls(state)).allMatch(call -> call.startsWith("kubectl get "));
        assertThat(state.resolve("record")).doesNotExist();
    }

    @Test
    void theRestoreOnTheHetznerCsiClassDeploysWithTheLeanOverlay(@TempDir Path state) throws Exception {
        deployedService(state);
        Files.writeString(state.resolve("class"), "csi.hetzner.cloud");
        Files.writeString(state.resolve("counts"), dumpCounts());
        Run run = restore(state, DELETE_CLAIM, state.resolve("dumps/" + DUMP_NAME + ".dump").toString());
        assertThat(run.err()).isEmpty();
        assertThat(run.status()).isZero();
        assertThat(run.out().lines()).contains("restore: deploy/k8s/deploy.sh lean c1 o1");
        assertThat(calls(state)).contains("deploy.sh lean c1 o1").doesNotContain("deploy.sh hetzner c1 o1");
    }

    @Test
    void theDeployRefusesTheLeanOverlayInAnotherNamespaceThanWitnyxBeforeTouchingTheCluster(@TempDir Path temp)
            throws Exception {
        // The lean Ingress names its middleware witnyx-redirect-https@kubernetescrd, in the namespace witnyx.
        Path kubeconfig = Files.writeString(temp.resolve("kubeconfig"), "");
        Map<String, String> environment = Map.of("PATH", "/usr/bin:/bin", "HOME", temp.toString(),
                "KUBECONFIG", kubeconfig.toString(), "WITNYX_NAMESPACE", "elsewhere");
        Run run = run(environment, "sh", "deploy/k8s/deploy.sh", "lean", "c1", "o1");
        assertThat(run.status()).isNotZero();
        assertThat(run.err()).contains("the overlay lean needs the namespace witnyx, not elsewhere");
        assertThat(run.out()).isEmpty();
    }

    @Test
    void secretsEnvIsIgnoredAndItsExampleHoldsExactlyTheKeysOfRulingR10WithEmptyValues() throws IOException {
        assertThat(read(Path.of(".gitignore")).lines()).contains("deploy/k8s/secrets.env");
        List<String> example = code(script("secrets.env.example"));
        assertThat(example).containsExactlyElementsOf(SECRET_KEYS.stream().map(key -> key + "=").toList());

        List<String> composeKeys = read(Path.of("deploy/env.example")).lines().filter(line -> line.matches("[A-Z_]+=.*"))
                .map(line -> line.substring(0, line.indexOf('='))).toList();
        assertThat(composeKeys).containsAll(SECRET_KEYS.subList(0, 7));
        List<String> fromAppSecrets = maps(named(maps(appPod(), "containers"), "app"), "env").stream()
                .filter(variable -> "app-secrets".equals(at(variable, "valueFrom", "secretKeyRef", "name")))
                .map(variable -> (String) variable.get("name")).toList();
        assertThat(fromAppSecrets).containsExactlyElementsOf(APP_SECRETS);

        assertThat(code(script("secrets.sh"))).contains("OWNER_KEYS=\"DB_OWNER_PASSWORD\"",
                "APP_KEYS=\"DB_APP_PASSWORD\"", "APP_SECRET_KEYS=\"" + String.join(" ", APP_SECRETS) + "\"",
                "BACKUP_KEYS=\"BACKUP_DESTINATION BACKUP_PORT\"");
        assertThat(code(script("secrets.sh"))).contains(
                "grep -q '^DB_OWNER_PASSWORD=.' \"$WORK/db-owner.env\" || fail \"SECRETS_ENV must set DB_OWNER_PASSWORD\"",
                "grep -q '^DB_APP_PASSWORD=.' \"$WORK/db-app.env\" || fail \"SECRETS_ENV must set DB_APP_PASSWORD\"",
                "[ -n \"$object\" ] || fail \"line $number of SECRETS_ENV has a key that secrets.sh does not know\"");
    }

    @Test
    void eachSecretGoesFromADryRunThroughAPipeIntoAServerSideApplyAndNoScriptPrintsOne() throws IOException {
        for (String name : List.of("secrets.sh", "restore-drill.sh")) {
            for (String line : code(script(name))) {
                if (line.contains("kubectl create secret") || line.contains("kubectl create configmap")) {
                    assertThat(line).as(name).contains(" --dry-run=client -o yaml | ");
                }
                assertThat(line).as(name).doesNotContain("--from-literal");
            }
        }
        assertThat(String.join("\n", code(script("secrets.sh")))).contains("kubectl label --local -f -"
                + " app.kubernetes.io/part-of=witnyx -o yaml | kubectl -n \"$NS\" apply --server-side"
                + " --field-manager=witnyx-secrets --force-conflicts -f -");
        assertThat(String.join("\n", code(script("restore-drill.sh")))).contains("--dry-run=client -o yaml"
                + " | kubectl -n \"$NS\" apply --server-side --field-manager=witnyx-restore-drill -f - > /dev/null");

        Pattern secretValue = Pattern.compile("\\$\\{?(line|" + String.join("|", SECRET_KEYS) + ")\\b");
        for (String name : Stream.concat(SCRIPTS.stream(), Stream.of("lib.sh")).toList()) {
            for (String line : code(script(name))) {
                if (line.matches("(.*[;|&] *)?(echo|printf) .*") && secretValue.matcher(line).find()) {
                    assertThat(line).as("%s writes a value only into its private folder", name)
                            .containsPattern("> \"\\$WORK/[^\"]*\"$");
                }
                if (line.contains("get secret")) {
                    assertThat(line).as("%s reads a Secret by its name only", name).contains(" -o name ");
                }
            }
        }
        assertThat(code(script("secrets.sh")))
                .filteredOn(line -> line.contains("$line") && line.matches(".*\\b(echo|printf)\\b.*"))
                .containsExactly("printf '%s\\n' \"$line\" >> \"$WORK/$object.env\"");
    }

    @Test
    void theAdminPodRunsComposesAdministrationLineWithTheFiveSecretsBlankAndAlertsOff() throws IOException {
        Map<String, String> options = composeAdminOptions();
        assertThat(options).containsEntry("SPRING_PROFILES_ACTIVE", "admin")
                .containsEntry("WITNYX_ALERTS_ENABLED", "false").hasSize(2 + APP_SECRETS.size());
        APP_SECRETS.forEach(secret -> assertThat(options).containsEntry(secret, ""));

        Map<String, String> expected = environment(named(maps(appPod(), "containers"), "app"));
        options.forEach((name, value) -> expected.put(name, "value " + value));
        Map<String, Object> admin = named(maps(adminPod(false), "spec", "initContainers"), "admin");
        assertThat(environment(admin)).isEqualTo(expected);
        assertThat(environment(admin).values()).filteredOn(value -> value.startsWith("secret "))
                .containsExactly("secret db-app/DB_APP_PASSWORD");
        assertThat(read(ADMIN).lines().filter(line -> !line.strip().startsWith("#")))
                .noneMatch(line -> line.contains("app-secrets") || line.contains("db-owner"));
    }

    @Test
    void theAdminPodHasTheAppsRootTmpMemoryAndSettingsAndReadsTheArtefactsOnTheAppsNode() throws IOException {
        Map<String, Object> pod = adminPod(false);
        Map<String, Object> app = appPod();
        Map<String, Object> appContainer = named(maps(app, "containers"), "app");
        assertThat(pod).containsEntry("kind", "Pod");
        assertThat(map(pod, "metadata")).containsOnly(entry("name", "admin-@SUFFIX@"), entry("labels",
                Map.of("app.kubernetes.io/part-of", "witnyx", "app.kubernetes.io/component", "admin")));
        Map<String, Object> spec = map(pod, "spec");
        assertThat(spec).containsEntry("restartPolicy", "Never").containsEntry("automountServiceAccountToken", false)
                .containsEntry("enableServiceLinks", false);
        assertThat(map(spec, "securityContext")).containsEntry("runAsUser", 10001).containsEntry("runAsGroup", 10001)
                .containsEntry("runAsNonRoot", true);
        assertThat(maps(spec, "initContainers")).extracting(container -> container.get("name")).containsExactly("admin");
        assertThat(maps(spec, "containers")).extracting(container -> container.get("name")).containsExactly("holder");

        Map<String, Object> admin = named(maps(spec, "initContainers"), "admin");
        assertThat(admin).containsEntry("image", "@CLOUD_IMAGE@").containsEntry("imagePullPolicy", "Never")
                .containsEntry("args", List.of("@ARGUMENTS@")).doesNotContainKeys("command", "ports");
        // The app's memory limit, but a request of 512Mi (KubernetesFilesTest.REQUESTS_BELOW_LIMITS).
        assertThat(map(admin, "resources", "limits")).isEqualTo(map(appContainer, "resources", "limits"));
        assertThat(map(admin, "resources", "requests")).containsOnly(entry("memory", "512Mi"));
        assertThat(admin.get("securityContext")).isEqualTo(appContainer.get("securityContext"));
        assertThat(maps(admin, "volumeMounts")).containsExactly(Map.of("name", "tmp", "mountPath", "/tmp"),
                Map.of("name", "artefacts", "mountPath", "/var/lib/witnyx/artefacts", "readOnly", true),
                Map.of("name", "app-config", "mountPath", "/etc/witnyx", "readOnly", true));
        assertThat(named(maps(spec, "volumes"), "tmp")).isEqualTo(named(maps(app, "volumes"), "tmp"));
        assertThat(named(maps(spec, "volumes"), "app-config")).isEqualTo(named(maps(app, "volumes"), "app-config"));
        assertThat(named(maps(spec, "volumes"), "artefacts")).containsEntry("persistentVolumeClaim",
                Map.of("claimName", "artefacts-app-0", "readOnly", true));
        assertThat(maps(spec, "affinity", "podAffinity", "requiredDuringSchedulingIgnoredDuringExecution"))
                .containsExactly(Map.of("labelSelector",
                        Map.of("matchLabels", Map.of("app.kubernetes.io/component", "app")),
                        "topologyKey", "kubernetes.io/hostname"));

        Map<String, Object> holder = named(maps(spec, "containers"), "holder");
        assertThat(holder).containsEntry("image", POSTGRES_IMAGE).containsEntry("imagePullPolicy", "IfNotPresent")
                .doesNotContainKey("env");
        assertThat(holder.get("securityContext")).isEqualTo(appContainer.get("securityContext"));
        // The image's VOLUME, covered read-only, so the holder can write nowhere.
        assertThat(maps(holder, "volumeMounts"))
                .containsExactly(Map.of("name", "home", "mountPath", "/var/lib/postgresql", "readOnly", true));
        assertThat(named(maps(spec, "volumes"), "home")).isEqualTo(Map.of("name", "home", "emptyDir", Map.of()));
        assertThat(read(Path.of("compose.yaml"))).contains("image: " + POSTGRES_IMAGE);
        assertThat(holder.get("command")).asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.LIST)
                .startsWith("/bin/sh", "-c");
    }

    @Test
    void withoutAnExportFolderThePodHasNoExportsAndWithOneBothContainersMountIt() throws IOException {
        assertThat(code(script("admin.sh"))).contains("sed '/" + EXPORT_MARK + "$/d' \"$K8S/jobs/admin.yaml\"");
        List<String> marked = read(ADMIN).lines().filter(line -> line.endsWith(EXPORT_MARK)).toList();
        assertThat(marked).allMatch(line -> line.contains("exports") || line.contains("emptyDir")
                || line.contains("sizeLimit"));
        assertThat(read(ADMIN).lines().filter(line -> line.matches(".*(name: exports|mountPath: /exports).*")))
                .hasSize(5).allMatch(line -> line.endsWith(EXPORT_MARK));

        Map<String, Object> with = adminPod(true);
        assertThat(named(maps(with, "spec", "volumes"), "exports")).containsEntry("emptyDir", Map.of("sizeLimit", "10Gi"));
        for (Map<String, Object> container : Stream.concat(maps(with, "spec", "initContainers").stream(),
                maps(with, "spec", "containers").stream()).toList()) {
            assertThat(maps(container, "volumeMounts")).as("%s", container.get("name"))
                    .contains(Map.of("name", "exports", "mountPath", "/exports"));
        }

        Map<String, Object> without = adminPod(false);
        assertThat(maps(without, "spec", "volumes")).extracting(volume -> volume.get("name"))
                .containsExactly("tmp", "artefacts", "app-config", "home");
        for (Map<String, Object> container : Stream.concat(maps(without, "spec", "initContainers").stream(),
                maps(without, "spec", "containers").stream()).toList()) {
            assertThat(maps(container, "volumeMounts")).as("%s", container.get("name"))
                    .noneMatch(mount -> "/exports".equals(mount.get("mountPath")));
        }
        assertThat(code(script("admin.sh"))).contains(
                "[ -n \"$EXPORT_TO\" ] || fail \"an argument names a file in /exports: set ADMIN_EXPORT_TO=DIR to get it\"",
                "kubectl -n \"$NS\" cp -c holder \"$POD:/exports\" \"$WORK/exports\" > /dev/null");
    }

    @Test
    void everyJobTemplateHoldsTheCloudImageTokenOnceAndTheScriptsPutTheAppsImageInItsPlace() throws IOException {
        try (Stream<Path> files = Files.list(K8S.resolve("jobs"))) {
            List<Path> templates = files.filter(file -> file.toString().endsWith(".yaml")).sorted().toList();
            assertThat(templates).extracting(file -> file.getFileName().toString())
                    .containsExactly("admin.yaml", "migrate.yaml");
            for (Path template : templates) {
                assertThat(read(template).split(Pattern.quote("@CLOUD_IMAGE@"), -1)).as("%s", template).hasSize(2);
            }
        }
        assertThat(read(ADMIN).split(Pattern.quote("\"@ARGUMENTS@\""), -1)).hasSize(2);
        assertThat(read(ADMIN).split(Pattern.quote("@SUFFIX@"), -1)).hasSize(2);
        List<String> admin = code(script("admin.sh"));
        assertThat(admin).contains("fi | sed -e \"s|@CLOUD_IMAGE@|$IMAGE|\" -e \"s|@SUFFIX@|$SUFFIX|\""
                        + " | ADMIN_ARGUMENTS=$ARGUMENTS LC_ALL=C awk '{",
                "token = \"\\\"@ARGUMENTS@\\\"\"");
        assertThat(String.join("\n", admin)).contains("kubectl -n \"$NS\" get statefulset app --ignore-not-found"
                + " -o jsonpath='{.spec.template.spec.containers[?(@.name==\"app\")].image}'");
        assertThat(admin).contains(
                "quoted=$(printf '%s\\n' \"$argument\" | LC_ALL=C sed -e 's/\\\\/\\\\\\\\/g' -e 's/\"/\\\\\"/g'"
                        + " -e 's/\\$/$$/g')",
                "[ \"$(printf '%s' \"$argument\" | LC_ALL=C tr -d '\\001-\\037\\177')\" = \"$argument\" ]"
                        + " || fail \"an argument holds a control character or a line break\"",
                "trap 'status=$?; cleanup; exit \"$status\"' EXIT", "exit \"$CODE\"");
    }

    @Test
    void theAdminPodIsNamedBeforeItIsMadeSoASignalDuringTheCreateStillDeletesIt() throws IOException {
        // The script picks the pod's name, admin- and 8 hex characters, and sets POD before kubectl create, so the
        // clean-up deletes the pod even when a signal comes while it is being made. The template's name is the same
        // start with the token in place of the 8 characters.
        List<String> code = code(script("admin.sh"));
        List<Integer> order = Stream.of("command -v openssl > /dev/null || fail \"openssl is missing\"",
                "SUFFIX=$(openssl rand -hex 4) || fail \"openssl gave no name for the pod\"",
                "trap 'status=$?; cleanup; exit \"$status\"' EXIT", "POD=admin-$SUFFIX",
                "render | kubectl -n \"$NS\" create -f - > /dev/null").map(part -> indexOf(code, part)).toList();
        assertThat(order).isSorted().doesNotHaveDuplicates();
        assertThat(code.get(order.get(4) - 1)).isEqualTo("POD=admin-$SUFFIX");
        assertThat(code.get(order.get(4))).isEqualTo("render | kubectl -n \"$NS\" create -f - > /dev/null");
        assertThat(code).contains("[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;",
                "*) fail \"openssl gave no name of 8 hex characters for the pod\" ;;")
                .noneMatch(line -> line.contains("-o name")).noneMatch(line -> line.matches("POD=.*\\bkubectl\\b.*"));
        assertThat(code).filteredOn(line -> line.startsWith("POD=")).containsExactly("POD=", "POD=admin-$SUFFIX");
        assertThat(at(adminPod(true), "metadata", "name")).isEqualTo("admin-@SUFFIX@");
        assertThat(read(ADMIN)).doesNotContain("generateName");
    }

    @Test
    void theRestoreDrillRunsTheC2RunbooksFiveChecksWithItsQueriesAndCountsWhatTheBackupCounts() throws IOException {
        String runbook = read(Path.of("docs/ops/c2-runbook.md"));
        String step = runbook.substring(runbook.indexOf("### 9.1 Restore drill"),
                runbook.indexOf("Then remove the drill as in C1 step 9.5."));
        String drill = script("restore-drill.sh");
        assertThat(queries(step)).hasSize(5);
        assertThat(queries(drill)).containsExactlyElementsOf(queries(step));

        Matcher backup = Pattern.compile("(?m)^COUNTS=\"([^\"]*)\"$").matcher(read(K8S.resolve("ops/backup.sh")));
        assertThat(backup.find()).isTrue();
        assertThat(queries(drill).getFirst()).isEqualTo(backup.group(1));

        List<String> code = code(drill);
        for (String line : List.of("echo \"counts match: $(echo $COUNTS)\"", "echo \"chains check out\"",
                "echo \"row-level security is on\"", "echo \"definer functions belong to witnyx_definer\"",
                "echo \"artefacts check out\"")) {
            assertThat(String.join("\n", code)).contains(line);
            assertThat(step).contains(line);
        }
        assertThat(code).contains("sql() { kubectl -n \"$NS\" exec db-0 -c db -- psql -U witnyx_owner -d witnyx"
                        + " -At -F ' ' -v ON_ERROR_STOP=1 -c \"$1\" </dev/null; }",
                "kubectl -n \"$NS\" exec -i db-0 -c db -- pg_restore -U witnyx_owner -d witnyx --exit-on-error"
                        + " < \"$DUMP\" || fail \"pg_restore stopped at the error above\"",
                "kubectl apply -l app.kubernetes.io/component=db -f \"$WORK/rendered.yaml\"");
        assertThat(String.join("\n", code)).contains("shasum -a 256 -c --quiet \"$WORK/named.sha256\"")
                .doesNotContain("sha256sum");
        assertThat(step).contains("sha256sum -c --quiet -");
    }

    @Test
    void theRestoreDrillDeletesOnlyTheNamespaceItMadeAndItsVolumes() throws IOException {
        List<String> code = code(script("restore-drill.sh"));
        List<Integer> order = Stream.of("SERVICE=$(namespace)",
                "WITNYX_NAMESPACE=${WITNYX_DRILL_NAMESPACE:-witnyx-drill}", "NS=$(namespace)",
                "[ \"$NS\" != \"$SERVICE\" ] || fail", "! kubectl get namespace \"$NS\" -o name", DRILL_TRAP,
                "kubectl create namespace \"$NS\" > /dev/null", "MADE=1").map(part -> indexOf(code, part)).toList();
        assertThat(order).isSorted().doesNotHaveDuplicates();
        assertThat(code.get(indexOf(code, "kubectl create namespace \"$NS\"") + 1)).isEqualTo("MADE=1");
        String cleanup = String.join("\n", code.subList(indexOf(code, "cleanup() {"), indexOf(code, "trap 'status")));
        // The volumes are those bound to the claims of the namespace the drill made, read before it is deleted and
        // matched by the claim's uid, never every volume whose claim was in a namespace of that name: a volume kept by
        // Retain from an earlier namespace of the same name holds evidence (spec section 3, item 7).
        assertThat(cleanup).contains("if [ -n \"$MADE\" ]; then",
                "claims=$(kubectl -n \"$NS\" get pvc -o jsonpath='{range .items[*]}{.metadata.uid}={.spec.volumeName}{\" \"}{end}')",
                "if ! bound=$(kubectl get pv \"$volume\" -o jsonpath='{.spec.claimRef.uid}'); then",
                "[ \"$bound\" = \"${claim%%=*}\" ] || continue",
                "TO_DELETE='{\"spec\":{\"persistentVolumeReclaimPolicy\":\"Delete\"}}'",
                "if kubectl patch pv \"$volume\" --type=merge -p \"$TO_DELETE\" > /dev/null; then",
                "kubectl delete namespace \"$NS\" --wait=true", "kubectl wait --for=delete \"pv/$volume\"")
                .doesNotContain("claimRef.namespace").doesNotContain("get pv -o");
        assertThat(cleanup.indexOf("get pvc")).isLessThan(cleanup.indexOf("kubectl patch pv"));
        assertThat(cleanup.indexOf("kubectl patch pv")).isLessThan(cleanup.indexOf("kubectl delete namespace"));
        assertThat(code).filteredOn(line -> line.startsWith("kubectl delete")).isNotEmpty()
                .allMatch(line -> line.contains("\"$NS\""));
    }

    @Test
    void theRestoreDrillsCleanUpNamesWhatItLeavesAndThenFailsEvenAfterPassingChecks(@TempDir Path bin)
            throws Exception {
        // Each step of the clean-up that fails, a read or a change, prints one FAILED line that names what stays and
        // the command that finishes it, and the drill then exits 1 although its checks passed.
        Path kubectl = bin.resolve("kubectl");
        Files.writeString(kubectl, """
                #!/bin/sh
                # The clean-up's calls, for one claim, uid-drill, bound to the volume pv-drill. Fails at the step $FAILING.
                case "$*" in
                    "-n witnyx-drill get pvc -o jsonpath="*) step=claims answer="uid-drill=pv-drill " ;;
                    "get pv pv-drill -o jsonpath={.spec.claimRef.uid}") step=volume answer=uid-drill ;;
                    "patch pv pv-drill --type=merge -p "*) step=patch answer= ;;
                    "delete namespace witnyx-drill --wait=true --timeout=300s") step=namespace answer= ;;
                    "wait --for=delete pv/pv-drill --timeout=120s") step=wait answer= ;;
                    *) echo "kubectl: not expected: $*" >&2; exit 2 ;;
                esac
                [ "$step" != "$FAILING" ] || exit 1
                printf '%s' "$answer"
                """, StandardCharsets.UTF_8);
        assertThat(kubectl.toFile().setExecutable(true)).isTrue();

        Run clean = drillCleanUp(bin, "", 0);
        assertThat(clean.status()).isZero();
        assertThat(clean.out()).isEqualTo("restore-drill: deleted the namespace witnyx-drill and its 1 volume(s)\n");
        assertThat(clean.err()).isEmpty();

        Map<String, String> leaves = new LinkedHashMap<>();
        leaves.put("claims", "the namespace witnyx-drill");
        leaves.put("volume", "the volume pv-drill");
        leaves.put("patch", "the volume pv-drill");
        leaves.put("namespace", "the namespace witnyx-drill");
        leaves.put("wait", "the volume pv-drill");
        for (Map.Entry<String, String> step : leaves.entrySet()) {
            Run run = drillCleanUp(bin, step.getKey(), 0);
            assertThat(run.status()).as(step.getKey()).isEqualTo(1);
            assertThat(run.out()).as(step.getKey()).isEmpty();
            List<String> lines = run.err().lines().toList();
            assertThat(lines).as(step.getKey()).hasSize(1);
            assertThat(lines.getFirst()).as(step.getKey()).startsWith("restore-drill: FAILED: ")
                    .contains(step.getValue()).contains(": kubectl ");
        }
        // The data keeps its Retain until the policy is Delete: deleting only the volume's object would leave the disk.
        assertThat(drillCleanUp(bin, "patch", 0).err()).isEqualTo("restore-drill: FAILED: the volume pv-drill keeps its"
                + " data: kubectl patch pv pv-drill --type=merge -p"
                + " '{\"spec\":{\"persistentVolumeReclaimPolicy\":\"Delete\"}}'\n");
        // A failed check, or a signal, keeps its own status.
        assertThat(drillCleanUp(bin, "", 1).status()).isEqualTo(1);
        assertThat(drillCleanUp(bin, "wait", 1).status()).isEqualTo(1);
        assertThat(drillCleanUp(bin, "patch", 130).status()).isEqualTo(130);
        assertThat(code(script("restore-drill.sh"))).contains(DRILL_TRAP);
    }

    @Test
    void theRestoreDrillClosesItsDatabaseWithEveryPolicyOfTheBaseBeforeTheDatabaseStarts() throws Exception {
        String text = script("restore-drill.sh");
        List<String> code = code(text);
        List<Integer> order = Stream.of("kubectl kustomize --load-restrictor LoadRestrictionsNone \"$WORK\"",
                "kubectl apply -f \"$WORK/policies.yaml\"",
                "kubectl -n \"$NS\" get networkpolicy default-deny-ingress db-from-clients db-egress-dns-only -o name",
                "kubectl apply -l app.kubernetes.io/component=db -f \"$WORK/rendered.yaml\"", "wait_ready pod/db-0 300",
                "pg_restore -U witnyx_owner").map(part -> indexOf(code, part)).toList();
        assertThat(order).isSorted().doesNotHaveDuplicates();
        assertThat(code.get(order.get(2))).endsWith("|| fail \"the namespace $NS lacks a policy that closes the database:"
                + " the restored data would be open to every pod\"");

        // The script's own filter, run on the base's files: it keeps every NetworkPolicy and nothing else.
        Matcher filter = Pattern.compile("(?s)\nawk '(.*?)' \"\\$WORK/rendered.yaml\" > \"\\$WORK/policies.yaml\"\n")
                .matcher(text);
        assertThat(filter.find()).isTrue();
        StringBuilder base = new StringBuilder();
        List<String> policies = new ArrayList<>();
        for (Object resource : (List<?>) map(new Yaml().load(read(K8S.resolve("base/kustomization.yaml")))).get("resources")) {
            String file = read(K8S.resolve("base").resolve((String) resource));
            base.append("---\n").append(file);
            documents(file).stream().filter(document -> "NetworkPolicy".equals(document.get("kind")))
                    .forEach(document -> policies.add((String) at(document, "metadata", "name")));
        }
        assertThat(policies).contains("default-deny-ingress", "db-from-clients", "db-egress-dns-only");
        Process awk = new ProcessBuilder("awk", filter.group(1)).start();
        awk.getOutputStream().write(base.toString().getBytes(StandardCharsets.UTF_8));
        awk.getOutputStream().close();
        String kept = new String(awk.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertThat(awk.waitFor(20, TimeUnit.SECONDS)).isTrue();
        assertThat(documents(kept)).extracting(document -> document.get("kind")).containsOnly("NetworkPolicy");
        assertThat(documents(kept)).extracting(document -> at(document, "metadata", "name"))
                .containsExactlyElementsOf(policies);

        // The throwaway passwords: from openssl into the private folder, into the Secrets, and removed.
        assertThat(code).contains("printf 'DB_OWNER_PASSWORD=%s\\n' \"$(openssl rand -hex 32)\" > \"$WORK/db-owner.env\"",
                "printf 'DB_APP_PASSWORD=%s\\n' \"$(openssl rand -hex 32)\" > \"$WORK/db-app.env\"",
                "rm \"$WORK/$secret.env\"", "[ -z \"$WORK\" ] || rm -rf \"$WORK\"",
                "trap 'exit 129' HUP", "trap 'exit 130' INT", "trap 'exit 143' TERM");
        assertThat(indexOf(code, "umask 077")).isLessThan(indexOf(code, "WORK=$(mktemp -d"));
    }

    // The real restore of plan K3 (ruling R10): deploy/k8s/restore.sh, run on a stand-in for the cluster.

    /** The restore's confirmation flag: both of its forms delete the running database's claim. */
    private static final String DELETE_CLAIM = "--delete-the-database-claim";
    /** A dump's name, as backup.sh writes it, in the folder dumps of the test's state. */
    private static final String DUMP_NAME = "witnyx-20261201T023000Z";
    /** A tidy fake of the cluster for restore.sh, kept in files of STATE (see deployedService). */
    private static final String FAKE_CLUSTER = """
            printf 'kubectl %s\\n' "$*" >> "$STATE/calls"
            # A change fails when the file fail-at names its step.
            step() {
                if [ "$1" = "$(cat "$STATE/fail-at" 2> /dev/null)" ]; then echo "kubectl: $1 failed" >&2; exit 1; fi
            }
            # Sets the phase of the volume $1 to $2.
            phase() {
                awk -v phase="$2" '{ $3 = phase; print }' "$STATE/pv/$1" > "$STATE/pv.next" && mv "$STATE/pv.next" "$STATE/pv/$1"
            }
            case "$*" in
                "get storageclass witnyx-retain --ignore-not-found -o jsonpath={.provisioner}")
                    [ ! -f "$STATE/class" ] || cat "$STATE/class" ;;
                "-n witnyx get statefulset app --ignore-not-found -o jsonpath="*) printf witnyx-cloud:c1 ;;
                "-n witnyx get cronjob backup --ignore-not-found -o jsonpath="*) printf witnyx-ops:o1 ;;
                "-n witnyx get secret db-owner -o name" | "-n witnyx get secret db-app -o name") echo "secret/$5" ;;
                "-n witnyx get networkpolicy default-deny-ingress db-from-clients db-egress-dns-only -o name")
                    echo policies ;;
                "-n witnyx get pods -o jsonpath="*) cat "$STATE/pods" ;;
                "-n witnyx get pvc data-db-0 --ignore-not-found -o jsonpath={.status.phase} {.spec.volumeName}")
                    [ ! -f "$STATE/claim" ] || printf 'Bound %s' "$(cat "$STATE/claim")" ;;
                "get pv "*" --ignore-not-found -o jsonpath="*) [ ! -f "$STATE/pv/$3" ] || printf '%s' "$(cat "$STATE/pv/$3")" ;;
                "get namespace witnyx -o jsonpath={.metadata.annotations.witnyx-restore-volume}")
                    [ ! -f "$STATE/record" ] || cat "$STATE/record" ;;
                "kustomize --load-restrictor LoadRestrictionsNone "*) echo "kind: StatefulSet" ;;
                "annotate namespace witnyx witnyx-restore-volume-") step forget; rm "$STATE/record" ;;
                "annotate namespace witnyx witnyx-restore-volume="*) step record; printf '%s' "${4#*=}" > "$STATE/record" ;;
                "-n witnyx get cronjobs -o jsonpath="*)
                    for cronjob in "$STATE"/cronjob/*; do printf '%s=%s ' "${cronjob##*/}" "$(cut -d ' ' -f 1 "$cronjob")"; done ;;
                "-n witnyx get cronjobs -l witnyx-restore=suspended -o jsonpath={.items[*].metadata.name}")
                    for cronjob in "$STATE"/cronjob/*; do ! grep -q ' restore$' "$cronjob" || printf '%s ' "${cronjob##*/}"; done ;;
                "-n witnyx patch cronjob "*'"suspend":true}}') step suspend; echo "true restore" > "$STATE/cronjob/$5" ;;
                "-n witnyx patch cronjob "*'"suspend":false}}') step resume; echo "false -" > "$STATE/cronjob/$5" ;;
                "-n witnyx get statefulset app -o jsonpath={.spec.replicas}") cat "$STATE/replicas" ;;
                "-n witnyx get pod app-0 --ignore-not-found -o jsonpath={.status.phase}")
                    [ ! -f "$STATE/app-0" ] || cat "$STATE/app-0" ;;
                "-n witnyx scale statefulset app --replicas=0")
                    step stop; echo 0 > "$STATE/replicas"; rm -f "$STATE/app-0" ;;
                "-n witnyx wait --for=delete pod/app-0 --timeout=180s") ;;
                "-n witnyx wait --for=delete pod/db-0 --timeout=180s") ;;
                "-n witnyx delete statefulset db --ignore-not-found --cascade=foreground --wait=true --timeout=180s")
                    step statefulset ;;
                "-n witnyx delete pvc data-db-0 --ignore-not-found --wait=true --timeout=180s")
                    step claim
                    if [ -f "$STATE/claim" ]; then phase "$(cat "$STATE/claim")" Released; rm "$STATE/claim"; fi ;;
                "patch pv "*' --type=merge -p {"spec":{"claimRef":{"uid":null,"resourceVersion":null}}}')
                    step unbind; phase "$3" Available ;;
                "apply -l app.kubernetes.io/component=db -f "*)
                    step database
                    volume=$(grep -l ' Available witnyx/data-db-0$' "$STATE"/pv/* | head -n 1)
                    if [ -n "$volume" ]; then
                        volume=${volume##*/}
                        phase "$volume" Bound
                    else
                        made=$(($(cat "$STATE/made") + 1))
                        echo "$made" > "$STATE/made"
                        volume=pv-new-$made
                        echo "Retain witnyx-retain Bound witnyx/data-db-0" > "$STATE/pv/$volume"
                        echo 0 > "$STATE/tables-$volume"
                    fi
                    echo "$volume" > "$STATE/claim" ;;
                "-n witnyx get pod/db-0") ;;
                "-n witnyx wait --for=condition=Ready pod/db-0 --timeout="*) ;;
                "-n witnyx get pvc data-db-0 -o jsonpath={.spec.volumeName}") cat "$STATE/claim" ;;
                "-n witnyx exec db-0 -c db -- psql "*"FROM pg_tables"*) cat "$STATE/tables-$(cat "$STATE/claim")" ;;
                "-n witnyx exec -i db-0 -c db -- pg_restore -U witnyx_owner -d witnyx --exit-on-error")
                    step pg_restore; cat > /dev/null; echo 20 > "$STATE/tables-$(cat "$STATE/claim")" ;;
                "-n witnyx exec db-0 -c db -- psql "*"SELECT 'evidence_chains'"*) cat "$STATE/counts" ;;
                *) echo "kubectl: not expected: $*" >&2; exit 2 ;;
            esac
            """;

    /** The counts file of the dump, as backup.sh writes it: one line per table of its query, each with one row. */
    private static String dumpCounts() throws IOException {
        Matcher query = Pattern.compile("(?m)^COUNTS=\"([^\"]*)\"$").matcher(read(K8S.resolve("ops/backup.sh")));
        assertThat(query.find()).isTrue();
        return Pattern.compile("SELECT '([a-z_]+)'").matcher(query.group(1)).results()
                .map(table -> table.group(1) + " 1\n").collect(Collectors.joining());
    }

    /**
     * A deployed service in the folder STATE, as FAKE_CLUSTER keeps it: the class of the local overlay; the StatefulSet
     * app at one replica ("replicas") and app-0 running ("app-0", gone while the app is stopped); the claim data-db-0
     * bound to the volume pv-old, whose database holds the tables; the volume of the artefacts; the four CronJobs,
     * radar-check suspended by the owner; the pods of the service and of two runs that ended; no record; and a dump with
     * its counts in the folder dumps. The counts the database gives after a restore are those of the file "counts".
     */
    private static void deployedService(Path state) throws IOException {
        Files.createDirectories(state.resolve("pv"));
        Files.createDirectories(state.resolve("cronjob"));
        Files.writeString(state.resolve("class"), "rancher.io/local-path");
        Files.writeString(state.resolve("replicas"), "1\n");
        Files.writeString(state.resolve("app-0"), "Running");
        Files.writeString(state.resolve("claim"), "pv-old\n");
        Files.writeString(state.resolve("pv/pv-old"), "Retain witnyx-retain Bound witnyx/data-db-0\n");
        Files.writeString(state.resolve("pv/pv-artefacts"), "Retain witnyx-retain Bound witnyx/artefacts-app-0\n");
        Files.writeString(state.resolve("tables-pv-old"), "20\n");
        Files.writeString(state.resolve("made"), "0\n");
        for (String cronjob : List.of("backup", "freshness", "ledger-check")) {
            Files.writeString(state.resolve("cronjob/" + cronjob), "false -\n");
        }
        Files.writeString(state.resolve("cronjob/radar-check"), "true -\n");
        Files.writeString(state.resolve("pods"), "app-0=app=Running\ndb-0=db=Running\n"
                + "backup-1=backup=Succeeded\nmigrate-1=migrate=Failed\n");
        Files.writeString(state.resolve("counts"), dumpCounts());
        Path dumps = Files.createDirectories(state.resolve("dumps"));
        Files.writeString(dumps.resolve(DUMP_NAME + ".dump"), "PGDMP and the rest of a dump\n");
        Files.writeString(dumps.resolve(DUMP_NAME + ".counts"), dumpCounts());
    }

    /**
     * Runs restore.sh, copied with lib.sh into STATE/repo/deploy/k8s beside a stand-in deploy.sh, against FAKE_CLUSTER,
     * with ENVIRONMENT over the default one (HOME is STATE, KUBECONFIG a file of its own). Both stand-ins record their
     * calls in "calls". deploy.sh starts app-0 (one replica, running); it fails before that when "fail-at" says deploy,
     * and after it when "fail-at" says started.
     */
    private static Run restore(Path state, Map<String, String> environment, String... arguments) throws Exception {
        Path k8s = Files.createDirectories(state.resolve("repo/deploy/k8s"));
        Files.copy(K8S.resolve("restore.sh"), k8s.resolve("restore.sh"), StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.COPY_ATTRIBUTES);
        Files.copy(LIB, k8s.resolve("lib.sh"), StandardCopyOption.REPLACE_EXISTING);
        stub(k8s, "deploy.sh", """
                printf 'deploy.sh %s\\n' "$*" >> "$STATE/calls"
                if [ "$(cat "$STATE/fail-at" 2> /dev/null)" = deploy ]; then echo "deploy: FAILED: stand-in" >&2; exit 1; fi
                echo 1 > "$STATE/replicas"
                printf Running > "$STATE/app-0"
                if [ "$(cat "$STATE/fail-at" 2> /dev/null)" = started ]; then
                    echo "deploy: FAILED: stand-in, after app-0 started" >&2
                    exit 1
                fi
                echo "deploy: done"
                """);
        Path bin = Files.createDirectories(state.resolve("bin"));
        stub(bin, "kubectl", FAKE_CLUSTER);
        Path kubeconfig = Files.writeString(state.resolve("cluster.kubeconfig"), "apiVersion: v1\n");
        Map<String, String> all = new TreeMap<>(Map.of("HOME", state.toString(), "KUBECONFIG", kubeconfig.toString(),
                "STATE", state.toString(), "PATH", bin + ":/usr/bin:/bin"));
        all.putAll(environment);
        all.values().removeIf(String::isEmpty);
        List<String> command = new ArrayList<>(List.of(k8s.resolve("restore.sh").toString()));
        command.addAll(List.of(arguments));
        return run(all, command.toArray(String[]::new));
    }

    private static Run restore(Path state, String... arguments) throws Exception {
        return restore(state, Map.of(), arguments);
    }

    /** The calls that change the cluster, in order, with STATE and the temporary folder's random part replaced. */
    private static List<String> changes(Path state) throws IOException {
        return calls(state).stream()
                .filter(call -> call.matches("(kubectl (-n witnyx )?(annotate|patch|scale|delete|apply|exec -i)|deploy\\.sh) .*"))
                .map(call -> call.replace(state.toString(), "STATE").replaceAll("k8s-restore\\.[A-Za-z0-9]+", "k8s-restore.X"))
                .toList();
    }

    /** The state of the fake's CronJobs: each one's suspend and whether the restore's label is on it. */
    private static Map<String, String> cronJobs(Path state) throws IOException {
        Map<String, String> cronJobs = new TreeMap<>();
        try (Stream<Path> files = Files.list(state.resolve("cronjob"))) {
            for (Path file : files.toList()) {
                cronJobs.put(file.getFileName().toString(), read(file).strip());
            }
        }
        return cronJobs;
    }

    private static String volumeState(Path state, String volume) throws IOException {
        return read(state.resolve("pv").resolve(volume)).strip();
    }

    private static final String SUSPEND = "--type=merge -p"
            + " {\"metadata\":{\"labels\":{\"witnyx-restore\":\"suspended\"}},\"spec\":{\"suspend\":true}}";
    private static final String RESUME = "--type=merge -p"
            + " {\"metadata\":{\"labels\":{\"witnyx-restore\":null}},\"spec\":{\"suspend\":false}}";
    private static final String DELETE_DATABASE =
            "kubectl -n witnyx delete statefulset db --ignore-not-found --cascade=foreground --wait=true --timeout=180s";
    private static final String DELETE_CLAIM_CALL =
            "kubectl -n witnyx delete pvc data-db-0 --ignore-not-found --wait=true --timeout=180s";
    private static final String APPLY_DATABASE =
            "kubectl apply -l app.kubernetes.io/component=db -f STATE/repo/target/k8s-restore.X/rendered.yaml";
    private static final String PG_RESTORE =
            "kubectl -n witnyx exec -i db-0 -c db -- pg_restore -U witnyx_owner -d witnyx --exit-on-error";
    private static final List<String> SUSPENDED_BY_THE_RESTORE = List.of("backup", "freshness", "ledger-check");

    private static List<String> patches(String patch) {
        return SUSPENDED_BY_THE_RESTORE.stream().map(name -> "kubectl -n witnyx patch cronjob " + name + " " + patch)
                .toList();
    }

    private static List<String> lines(String... lines) {
        return List.of(lines);
    }

    @Test
    void theRestoreRefusesWithoutItsFlagOrItsOwnKubeconfigAndChangesNothingWhenACheckBeforeTheChangesFails(
            @TempDir Path temp) throws Exception {
        String usage = "usage: deploy/k8s/restore.sh --delete-the-database-claim DUMP"
                + " | --delete-the-database-claim --volume VOLUME";
        // The kubeconfig rule: refused before any call of kubectl.
        Path first = temp.resolve("kubeconfig");
        deployedService(first);
        String dump = first.resolve("dumps/" + DUMP_NAME + ".dump").toString();
        Files.createDirectories(first.resolve(".kube"));
        Files.writeString(first.resolve(".kube/config"), "apiVersion: v1\n");
        Map<String, String> kubeconfigs = new LinkedHashMap<>();
        kubeconfigs.put("", "KUBECONFIG is not set: set it to the cluster's own kubeconfig file, never $HOME/.kube/config");
        kubeconfigs.put(first.resolve(".kube/config").toString(), "KUBECONFIG is the default kubeconfig, which no script uses");
        for (Map.Entry<String, String> kubeconfig : kubeconfigs.entrySet()) {
            Run run = restore(first, Map.of("KUBECONFIG", kubeconfig.getKey()), DELETE_CLAIM, dump);
            assertThat(run.status()).as(kubeconfig.getKey()).isEqualTo(1);
            assertThat(run.err()).as(kubeconfig.getKey()).isEqualTo("restore: FAILED: " + kubeconfig.getValue() + "\n");
            assertThat(calls(first)).as(kubeconfig.getKey()).isEmpty();
        }

        // Each case: what differs from the deployed service, the arguments, and the one line of the refusal.
        record Refusal(String name, Change change, List<String> arguments, String line) {
        }
        String dumps = "STATE/dumps/";
        String counts = dumps + DUMP_NAME + ".counts";
        List<Refusal> refusals = List.of(
                new Refusal("no arguments", state -> { }, List.of(), usage),
                new Refusal("no flag", state -> { }, List.of(dumps + DUMP_NAME + ".dump"), usage),
                new Refusal("the flag alone", state -> { }, List.of(DELETE_CLAIM), usage),
                new Refusal("--volume without a name", state -> { }, List.of(DELETE_CLAIM, "--volume"), usage),
                new Refusal("one argument too many", state -> { },
                        List.of(DELETE_CLAIM, dumps + DUMP_NAME + ".dump", "pv-old"), usage),
                new Refusal("not a volume's name", state -> { }, List.of(DELETE_CLAIM, "--volume", "-pv"),
                        "not a volume's name: -pv"),
                new Refusal("a dump of another name", state -> Files.writeString(state.resolve("dumps/x.dump"), "PGDMP"),
                        List.of(DELETE_CLAIM, dumps + "x.dump"),
                        "DUMP is a file witnyx-<time>.dump, as backup.sh names it: STATE/dumps/x.dump"),
                new Refusal("no dump", state -> Files.delete(state.resolve("dumps/" + DUMP_NAME + ".dump")),
                        List.of(DELETE_CLAIM, dumps + DUMP_NAME + ".dump"), "no dump STATE/dumps/" + DUMP_NAME + ".dump"),
                new Refusal("no counts beside it", state -> Files.delete(state.resolve("dumps/" + DUMP_NAME + ".counts")),
                        List.of(DELETE_CLAIM, dumps + DUMP_NAME + ".dump"),
                        "no counts file " + counts + " beside the dump"),
                new Refusal("not a dump of pg_dump",
                        state -> Files.writeString(state.resolve("dumps/" + DUMP_NAME + ".dump"), "-- PostgreSQL dump\n"),
                        List.of(DELETE_CLAIM, dumps + DUMP_NAME + ".dump"),
                        "STATE/dumps/" + DUMP_NAME + ".dump is not a dump of pg_dump -Fc"),
                new Refusal("counts of other tables", state -> Files.writeString(state.resolve("dumps/" + DUMP_NAME
                        + ".counts"), "evidence_chains 1\nevidence_entries 1\nanchors 1\nanchor_leaves 1\n"),
                        List.of(DELETE_CLAIM, dumps + DUMP_NAME + ".dump"), counts + " is not a counts file of backup.sh:"
                                + " one line per table, its name and its row count"),
                new Refusal("a count that is not a number", state -> Files.writeString(state.resolve("dumps/"
                        + DUMP_NAME + ".counts"), dumpCounts().replace("tenants 1", "tenants one")),
                        List.of(DELETE_CLAIM, dumps + DUMP_NAME + ".dump"), counts + " is not a counts file of backup.sh:"
                                + " one line per table, its name and its row count"),
                new Refusal("no class", state -> Files.delete(state.resolve("class")),
                        List.of(DELETE_CLAIM, dumps + DUMP_NAME + ".dump"),
                        "no storage class witnyx-retain: deploy the service first (deploy/k8s/deploy.sh)"),
                new Refusal("a class of no overlay", state -> Files.writeString(state.resolve("class"), "ebs.csi.aws.com"),
                        List.of(DELETE_CLAIM, dumps + DUMP_NAME + ".dump"),
                        "the class witnyx-retain provisions with a driver that no overlay names"),
                new Refusal("an admin pod", state -> Files.writeString(state.resolve("pods"), "admin-1a2b3c4d=admin=Running\n",
                        StandardOpenOption.APPEND), List.of(DELETE_CLAIM, dumps + DUMP_NAME + ".dump"),
                        "a pod runs beside the service and may use the database: admin-1a2b3c4d: wait until it ends"),
                new Refusal("a backup that waits", state -> Files.writeString(state.resolve("pods"), "backup-2=backup=Pending\n",
                        StandardOpenOption.APPEND), List.of(DELETE_CLAIM, "--volume", "pv-old"),
                        "a pod runs beside the service and may use the database: backup-2: wait until it ends"),
                new Refusal("a volume that is not kept", state -> Files.writeString(state.resolve("pv/pv-old"),
                        "Delete witnyx-retain Bound witnyx/data-db-0\n"),
                        List.of(DELETE_CLAIM, dumps + DUMP_NAME + ".dump"),
                        "the volume pv-old of the claim data-db-0 is not kept by Retain in the class witnyx-retain"),
                new Refusal("no claim and no record", state -> Files.delete(state.resolve("claim")),
                        List.of(DELETE_CLAIM, dumps + DUMP_NAME + ".dump"), "the namespace witnyx has no claim"
                                + " data-db-0 bound to a volume: deploy the service first (deploy/k8s/deploy.sh)"),
                new Refusal("the artefacts' volume", state -> { }, List.of(DELETE_CLAIM, "--volume", "pv-artefacts"),
                        "the volume pv-artefacts was not the database's in the namespace witnyx, or is not kept"
                                + " by Retain"),
                new Refusal("a volume that is not there", state -> { }, List.of(DELETE_CLAIM, "--volume", "pv-gone"),
                        "the volume pv-gone was not the database's in the namespace witnyx, or is not kept by"
                                + " Retain"));
        for (int i = 0; i < refusals.size(); i++) {
            Refusal refusal = refusals.get(i);
            Path state = temp.resolve("case-" + i);
            deployedService(state);
            refusal.change().apply(state);
            String[] arguments = refusal.arguments().stream().map(argument -> argument.replace("STATE", state.toString()))
                    .toArray(String[]::new);
            Run run = restore(state, arguments);
            assertThat(run.status()).as(refusal.name()).isEqualTo(1);
            assertThat(run.out()).as(refusal.name()).isEmpty();
            assertThat(run.err()).as(refusal.name())
                    .isEqualTo("restore: FAILED: " + refusal.line().replace("STATE", state.toString()) + "\n");
            // Only reads came before the refusal.
            assertThat(calls(state)).as(refusal.name())
                    .allMatch(call -> call.startsWith("kubectl get ") || call.startsWith("kubectl -n witnyx get "));
            assertThat(state.resolve("record")).as(refusal.name()).doesNotExist();
        }
    }

    /** A change to the fake cluster's files. */
    private interface Change {
        void apply(Path state) throws IOException;
    }

    @Test
    void theRestoreDeletesOnlyTheDatabasesStatefulSetAndClaimKeepsTheVolumeAndResumesExactlyTheCronJobsItSuspended(
            @TempDir Path state) throws Exception {
        deployedService(state);
        String dump = state.resolve("dumps/" + DUMP_NAME + ".dump").toString();
        // A first run stops at the counts: the restored copy has one tenant fewer than the dump's counts say.
        Files.writeString(state.resolve("counts"), dumpCounts().replace("tenants 1", "tenants 0"));
        Run stopped = restore(state, DELETE_CLAIM, dump);
        assertThat(stopped.status()).isEqualTo(1);
        assertThat(stopped.out().lines()).containsExactly(
                "restore: the volume pv-old, the database's until now, stays as the way back (Retain)",
                "restore: suspended the CronJob backup", "restore: suspended the CronJob freshness",
                "restore: suspended the CronJob ledger-check", "restore: app-0 is stopped",
                "restore: deleted the StatefulSet db and the claim data-db-0; the claim's volume pv-old stays (Retain)",
                "restore: db-0 is ready on the new volume pv-new-1", "restore: restored " + DUMP_NAME + ".dump");
        assertThat(stopped.err().lines()).containsExactly(
                "restore: FAILED: the row counts differ from " + DUMP_NAME + ".counts in: tenants",
                "restore: stopped before its end: the StatefulSet app stays at 0 replicas, and the CronJobs labelled"
                        + " witnyx-restore=suspended stay suspended",
                "restore: the volume pv-old stays the way back: run the restore again, or go back to it with"
                        + " deploy/k8s/restore.sh --delete-the-database-claim --volume pv-old");
        List<String> first = new ArrayList<>(List.of("kubectl annotate namespace witnyx witnyx-restore-volume=pv-old"));
        first.addAll(patches(SUSPEND));
        first.addAll(List.of("kubectl -n witnyx scale statefulset app --replicas=0", DELETE_DATABASE,
                DELETE_CLAIM_CALL, APPLY_DATABASE, PG_RESTORE));
        assertThat(changes(state)).containsExactlyElementsOf(first);
        assertThat(read(state.resolve("record"))).isEqualTo("pv-old");
        assertThat(cronJobs(state)).containsExactly(entry("backup", "true restore"), entry("freshness", "true restore"),
                entry("ledger-check", "true restore"), entry("radar-check", "true -"));

        // The run again finds the record, deletes the claim of the first run's volume, which stays too, and ends.
        Files.writeString(state.resolve("counts"), dumpCounts());
        Run run = restore(state, DELETE_CLAIM, dump);
        assertThat(run.err()).isEmpty();
        assertThat(run.status()).isZero();
        assertThat(run.out().lines()).containsExactly(
                "restore: a restore that stopped recorded the volume pv-old, the database's before it: it stays as the"
                        + " way back (Retain)",
                "restore: app-0 is stopped",
                "restore: deleted the StatefulSet db and the claim data-db-0; the claim's volume pv-new-1 stays (Retain)",
                "restore: db-0 is ready on the new volume pv-new-2", "restore: restored " + DUMP_NAME + ".dump",
                "restore: the row counts of the 21 tables match " + DUMP_NAME + ".counts",
                "restore: deploy/k8s/deploy.sh local c1 o1", "deploy: done",
                "restore: resumed the CronJob backup", "restore: resumed the CronJob freshness",
                "restore: resumed the CronJob ledger-check",
                "restore: done: the database runs on the volume pv-new-2 with " + DUMP_NAME + ".dump restored, and"
                        + " app-0 is ready",
                "restore: the volume pv-old stays: go back to it with deploy/k8s/restore.sh --delete-the-database-claim"
                        + " --volume pv-old",
                "restore: the volume pv-new-1, released by this run, stays too (Retain)");
        List<String> both = new ArrayList<>(first);
        both.addAll(List.of("kubectl -n witnyx scale statefulset app --replicas=0", DELETE_DATABASE,
                DELETE_CLAIM_CALL, APPLY_DATABASE, PG_RESTORE, "deploy.sh local c1 o1"));
        both.addAll(patches(RESUME));
        both.add("kubectl annotate namespace witnyx witnyx-restore-volume-");
        assertThat(changes(state)).containsExactlyElementsOf(both);

        // Nothing but the database's StatefulSet and claim is deleted, and each volume stays.
        assertThat(changes(state)).filteredOn(call -> call.contains(" delete "))
                .containsOnly(DELETE_DATABASE, DELETE_CLAIM_CALL);
        assertThat(code(script("restore.sh"))).filteredOn(line -> line.contains(" delete ")).containsExactly(
                "kubectl -n \"$NS\" delete statefulset db --ignore-not-found --cascade=foreground --wait=true"
                        + " --timeout=180s > /dev/null",
                "kubectl -n \"$NS\" delete pvc data-db-0 --ignore-not-found --wait=true --timeout=180s > /dev/null");
        assertThat(volumeState(state, "pv-old")).isEqualTo("Retain witnyx-retain Released witnyx/data-db-0");
        assertThat(volumeState(state, "pv-new-1")).isEqualTo("Retain witnyx-retain Released witnyx/data-db-0");
        assertThat(volumeState(state, "pv-new-2")).isEqualTo("Retain witnyx-retain Bound witnyx/data-db-0");
        assertThat(volumeState(state, "pv-artefacts"))
                .isEqualTo("Retain witnyx-retain Bound witnyx/artefacts-app-0");
        // Exactly the CronJobs it suspended are resumed; the one the owner suspended stays so. The record is gone.
        assertThat(cronJobs(state)).containsExactly(entry("backup", "false -"), entry("freshness", "false -"),
                entry("ledger-check", "false -"), entry("radar-check", "true -"));
        assertThat(state.resolve("record")).doesNotExist();
        try (Stream<Path> left = Files.list(state.resolve("repo/target"))) {
            assertThat(left).isEmpty();
        }
        // The counts are backup.sh's query, and the restore reaches the database only as its owner on db-0.
        Matcher backup = Pattern.compile("(?m)^COUNTS=\"([^\"]*)\"$").matcher(read(K8S.resolve("ops/backup.sh")));
        assertThat(backup.find()).isTrue();
        assertThat(code(script("restore.sh"))).contains("COUNTS=\"" + backup.group(1) + "\"",
                "sql() { kubectl -n \"$NS\" exec db-0 -c db -- psql -U witnyx_owner -d witnyx -At -F ' ' -v"
                        + " ON_ERROR_STOP=1 -c \"$1\" </dev/null; }");
    }

    @Test
    void theWayBackBindsAKeptVolumeAgainRestoresNothingAndAlsoEndsARestoreThatStopped(@TempDir Path temp)
            throws Exception {
        // After a restore, the way back to the volume it kept.
        Path state = temp.resolve("after");
        deployedService(state);
        assertThat(restore(state, DELETE_CLAIM, state.resolve("dumps/" + DUMP_NAME + ".dump").toString()).status())
                .isZero();
        Files.delete(state.resolve("calls"));
        Run back = restore(state, DELETE_CLAIM, "--volume", "pv-old");
        assertThat(back.err()).isEmpty();
        assertThat(back.status()).isZero();
        assertThat(back.out().lines()).containsExactly(
                "restore: the volume pv-new-1, the database's until now, stays as the way back (Retain)",
                "restore: suspended the CronJob backup", "restore: suspended the CronJob freshness",
                "restore: suspended the CronJob ledger-check", "restore: app-0 is stopped",
                "restore: deleted the StatefulSet db and the claim data-db-0; the claim's volume pv-new-1 stays (Retain)",
                "restore: db-0 is ready on the volume pv-old", "restore: deploy/k8s/deploy.sh local c1 o1",
                "deploy: done", "restore: resumed the CronJob backup", "restore: resumed the CronJob freshness",
                "restore: resumed the CronJob ledger-check",
                "restore: done: the database runs on the volume pv-old again, and app-0 is ready",
                "restore: the volume pv-new-1 stays: go back to it with deploy/k8s/restore.sh"
                        + " --delete-the-database-claim --volume pv-new-1");
        List<String> changes = new ArrayList<>(List.of("kubectl annotate namespace witnyx witnyx-restore-volume=pv-new-1"));
        changes.addAll(patches(SUSPEND));
        changes.addAll(List.of("kubectl -n witnyx scale statefulset app --replicas=0", DELETE_DATABASE,
                DELETE_CLAIM_CALL,
                "kubectl patch pv pv-old --type=merge -p {\"spec\":{\"claimRef\":{\"uid\":null,\"resourceVersion\":null}}}",
                APPLY_DATABASE, "deploy.sh local c1 o1"));
        changes.addAll(patches(RESUME));
        changes.add("kubectl annotate namespace witnyx witnyx-restore-volume-");
        assertThat(changes(state)).containsExactlyElementsOf(changes);
        assertThat(read(state.resolve("claim")).strip()).isEqualTo("pv-old");
        assertThat(volumeState(state, "pv-new-1")).isEqualTo("Retain witnyx-retain Released witnyx/data-db-0");

        // A restore that stopped in its deploy, then the way back to the volume it recorded: the record is ended.
        Path stopped = temp.resolve("stopped");
        deployedService(stopped);
        Files.writeString(stopped.resolve("fail-at"), "deploy");
        Run failed = restore(stopped, DELETE_CLAIM, stopped.resolve("dumps/" + DUMP_NAME + ".dump").toString());
        assertThat(failed.status()).isEqualTo(1);
        List<String> stopLines = new ArrayList<>(List.of("deploy: FAILED: stand-in",
                "restore: stopped before its end: the deploy did not finish (its lines above say where), and the"
                        + " CronJobs labelled witnyx-restore=suspended stay suspended"));
        stopLines.addAll(finishLines("pv-new-1", "pv-old"));
        assertThat(failed.err().lines()).containsExactlyElementsOf(stopLines);
        // The deploy stopped before app-0 started, so the way back is not refused; it names the volume it released.
        Files.delete(stopped.resolve("fail-at"));
        Run ended = restore(stopped, DELETE_CLAIM, "--volume", "pv-old");
        assertThat(ended.status()).isZero();
        assertThat(ended.out().lines()).startsWith("restore: a restore that stopped recorded the volume pv-old, the"
                + " database's before it: it stays as the way back (Retain)", "restore: app-0 is stopped")
                .contains("restore: deleted the StatefulSet db and the claim data-db-0; the claim's volume pv-new-1"
                        + " stays (Retain)", "restore: db-0 is ready on the volume pv-old")
                .endsWith("restore: resumed the CronJob backup", "restore: resumed the CronJob freshness",
                        "restore: resumed the CronJob ledger-check",
                        "restore: done: the database runs on the volume pv-old again, and app-0 is ready",
                        "restore: the volume pv-new-1, released by this run, stays too (Retain)");
        assertThat(stopped.resolve("record")).doesNotExist();
        assertThat(cronJobs(stopped)).containsExactly(entry("backup", "false -"), entry("freshness", "false -"),
                entry("ledger-check", "false -"), entry("radar-check", "true -"));

        // Before its claim is deleted, the volume the database runs on is a way back too: it starts on it again.
        Path same = temp.resolve("same");
        deployedService(same);
        Run again = restore(same, DELETE_CLAIM, "--volume", "pv-old");
        assertThat(again.status()).isZero();
        assertThat(again.out().lines()).contains("restore: db-0 is ready on the volume pv-old")
                .endsWith("restore: done: the database runs on the volume pv-old again, and app-0 is ready");
        assertThat(changes(same)).doesNotContain(PG_RESTORE);
        assertThat(volumeState(same, "pv-old")).isEqualTo("Retain witnyx-retain Bound witnyx/data-db-0");
    }

    /** The two commands that finish a restore that stopped from its step 5 on: the end of its step 6. */
    private static final String FINISH_RESUME = "for cronjob in $(kubectl -n witnyx get cronjobs -l"
            + " witnyx-restore=suspended -o jsonpath='{.items[*].metadata.name}'); do kubectl -n witnyx patch"
            + " cronjob \"$cronjob\" --type=merge -p"
            + " '{\"metadata\":{\"labels\":{\"witnyx-restore\":null}},\"spec\":{\"suspend\":false}}'; done";
    private static final String FINISH_RECORD = "kubectl annotate namespace witnyx witnyx-restore-volume-";
    /** The refusal of a run that finds a record while app-0 runs on the database of the restore that stopped. */
    private static final String APP_RUNS_ON = "app-0 runs on the volume pv-new-1, the database of a restore that stopped"
            + " after its deploy started: finish that restore (docs/ops/k8s-runbook.md, step 12.18), or stop the app"
            + " first to restore again or go back: kubectl -n witnyx scale statefulset app --replicas=0";

    /** The lines of a stop from step 5 on: the database on VOLUME may run, KEEP stays the way back. */
    private static List<String> finishLines(String volume, String keep) {
        return List.of("restore: if app-0 runs, it runs on the database of the volume " + volume + ", the service's now:"
                        + " finish the restore with these two commands, which resume the CronJobs it suspended and"
                        + " remove its record",
                FINISH_RESUME, FINISH_RECORD,
                "restore: if app-0 does not run, run the restore again; either way the volume " + keep + " stays the way"
                        + " back: deploy/k8s/restore.sh --delete-the-database-claim --volume " + keep);
    }

    @Test
    void aRestoreStoppedOnceItsDeployStartedTheAppIsFinishedByItsTwoCommandsAndNeverRunAgainWhileTheAppRuns(
            @TempDir Path temp) throws Exception {
        String stopped = "restore: stopped before its end: ";
        String suspended = "the CronJobs labelled witnyx-restore=suspended stay suspended";
        List<String> shells = Stream.of("/bin/sh", "/bin/zsh").filter(shell -> Files.isExecutable(Path.of(shell)))
                .toList();
        assertThat(shells).contains("/bin/sh");
        for (String shell : shells) {
            // Step 5: the deploy started app-0 on the new database, then stopped.
            Path state = temp.resolve("step-5-" + Path.of(shell).getFileName());
            deployedService(state);
            String dump = state.resolve("dumps/" + DUMP_NAME + ".dump").toString();
            Files.writeString(state.resolve("fail-at"), "started");
            Run first = restore(state, DELETE_CLAIM, dump);
            assertThat(first.status()).isEqualTo(1);
            assertThat(first.out().lines()).last().isEqualTo("restore: deploy/k8s/deploy.sh local c1 o1");
            List<String> stop = new ArrayList<>(List.of("deploy: FAILED: stand-in, after app-0 started",
                    stopped + "the deploy did not finish (its lines above say where), and " + suspended));
            stop.addAll(finishLines("pv-new-1", "pv-old"));
            assertThat(first.err().lines()).containsExactlyElementsOf(stop);
            Files.delete(state.resolve("fail-at"));
            List<String> before = changes(state);

            // Neither the restore again nor the way back while app-0 runs on it: one fixed line, and only reads.
            for (List<String> arguments : List.of(List.of(DELETE_CLAIM, dump), List.of(DELETE_CLAIM, "--volume", "pv-old"))) {
                Run refused = restore(state, arguments.toArray(String[]::new));
                assertThat(refused.status()).as("%s", arguments).isEqualTo(1);
                assertThat(refused.out()).as("%s", arguments).isEmpty();
                assertThat(refused.err()).as("%s", arguments).isEqualTo("restore: FAILED: " + APP_RUNS_ON + "\n");
                assertThat(changes(state)).as("%s", arguments).isEqualTo(before);
            }
            assertThat(read(state.resolve("record"))).isEqualTo("pv-old");
            assertThat(read(state.resolve("claim")).strip()).isEqualTo("pv-new-1");

            // The stop's two commands, in the owner's shell, finish it: exactly the CronJobs it suspended are resumed,
            // and the record is gone.
            Path kubeconfig = state.resolve("cluster.kubeconfig");
            Run finished = run(Map.of("HOME", state.toString(), "KUBECONFIG", kubeconfig.toString(), "STATE",
                    state.toString(), "PATH", state.resolve("bin") + ":/usr/bin:/bin"), shell, "-c",
                    FINISH_RESUME + "\n" + FINISH_RECORD + "\n");
            assertThat(finished.err()).as(shell).isEmpty();
            assertThat(finished.status()).as(shell).isZero();
            assertThat(cronJobs(state)).as(shell).containsExactly(entry("backup", "false -"),
                    entry("freshness", "false -"), entry("ledger-check", "false -"), entry("radar-check", "true -"));
            assertThat(state.resolve("record")).as(shell).doesNotExist();
            // Finished, the restore's way back is an ordinary one.
            Run back = restore(state, DELETE_CLAIM, "--volume", "pv-old");
            assertThat(back.status()).as(shell).isZero();
            assertThat(back.out().lines()).as(shell).endsWith(
                    "restore: done: the database runs on the volume pv-old again, and app-0 is ready",
                    "restore: the volume pv-new-1 stays: go back to it with deploy/k8s/restore.sh"
                            + " --delete-the-database-claim --volume pv-new-1");
        }

        // Step 6: resuming a CronJob, or removing the record, stopped while app-0 ran: refused again, the same lines.
        for (String step : List.of("resume", "forget")) {
            Path state = temp.resolve("step-6-" + step);
            deployedService(state);
            String dump = state.resolve("dumps/" + DUMP_NAME + ".dump").toString();
            Files.writeString(state.resolve("fail-at"), step);
            Run first = restore(state, DELETE_CLAIM, dump);
            assertThat(first.status()).as(step).isEqualTo(1);
            List<String> stop = new ArrayList<>(List.of("kubectl: " + step + " failed",
                    stopped + "the record of the restore stays on the namespace witnyx, and " + suspended));
            stop.addAll(finishLines("pv-new-1", "pv-old"));
            assertThat(first.err().lines()).as(step).containsExactlyElementsOf(stop);
            Files.delete(state.resolve("fail-at"));
            Run refused = restore(state, DELETE_CLAIM, dump);
            assertThat(refused.status()).as(step).isEqualTo(1);
            assertThat(refused.err()).as(step).isEqualTo("restore: FAILED: " + APP_RUNS_ON + "\n");
        }

        // The owner stops the app on purpose: the restore runs again, and names the volume it released, which holds what
        // the app wrote since; the way back stays the volume from before the first run.
        Path state = temp.resolve("stopped-app");
        deployedService(state);
        String dump = state.resolve("dumps/" + DUMP_NAME + ".dump").toString();
        Files.writeString(state.resolve("fail-at"), "started");
        assertThat(restore(state, DELETE_CLAIM, dump).status()).isEqualTo(1);
        Files.delete(state.resolve("fail-at"));
        Files.writeString(state.resolve("replicas"), "0\n");
        Files.delete(state.resolve("app-0"));
        Run again = restore(state, DELETE_CLAIM, dump);
        assertThat(again.err()).isEmpty();
        assertThat(again.status()).isZero();
        assertThat(again.out().lines()).startsWith("restore: a restore that stopped recorded the volume pv-old, the"
                + " database's before it: it stays as the way back (Retain)").endsWith(
                "restore: done: the database runs on the volume pv-new-2 with " + DUMP_NAME + ".dump restored, and"
                        + " app-0 is ready",
                "restore: the volume pv-old stays: go back to it with deploy/k8s/restore.sh --delete-the-database-claim"
                        + " --volume pv-old",
                "restore: the volume pv-new-1, released by this run, stays too (Retain)");
        assertThat(volumeState(state, "pv-old")).isEqualTo("Retain witnyx-retain Released witnyx/data-db-0");
        assertThat(volumeState(state, "pv-new-1")).isEqualTo("Retain witnyx-retain Released witnyx/data-db-0");
        assertThat(volumeState(state, "pv-new-2")).isEqualTo("Retain witnyx-retain Bound witnyx/data-db-0");
        assertThat(cronJobs(state)).containsExactly(entry("backup", "false -"), entry("freshness", "false -"),
                entry("ledger-check", "false -"), entry("radar-check", "true -"));

        // A record whose volume app-0 still runs on, from a stop before the app was stopped: run again, not refused.
        Path early = temp.resolve("step-2");
        deployedService(early);
        Files.writeString(early.resolve("fail-at"), "suspend");
        Run suspendFailed = restore(early, DELETE_CLAIM, early.resolve("dumps/" + DUMP_NAME + ".dump").toString());
        assertThat(suspendFailed.status()).isEqualTo(1);
        assertThat(suspendFailed.err().lines()).containsExactly("kubectl: suspend failed", stopped + suspended,
                "restore: the volume pv-old stays the way back: run the restore again, or go back to it with"
                        + " deploy/k8s/restore.sh --delete-the-database-claim --volume pv-old");
        Files.delete(early.resolve("fail-at"));
        assertThat(read(early.resolve("app-0"))).isEqualTo("Running");
        Run resumed = restore(early, DELETE_CLAIM, early.resolve("dumps/" + DUMP_NAME + ".dump").toString());
        assertThat(resumed.err()).isEmpty();
        assertThat(resumed.status()).isZero();
        assertThat(resumed.out().lines()).last().isEqualTo("restore: the volume pv-old stays: go back to it with"
                + " deploy/k8s/restore.sh --delete-the-database-claim --volume pv-old");
    }

    @Test
    void loadingImagesStreamsDockerSaveIntoCtrForTheNodesPlatformPinsItAndChecksWhatTheNodeHolds() throws IOException {
        List<String> code = code(script("load-images.sh"));
        assertThat(code).contains("--k3d) docker exec -i \"$_node\" ctr \"$@\" ;;",
                "--ssh) node_ssh \"$_node\" k3s ctr \"$@\" ;;",
                "--ssh) _machine=$(node_ssh \"$1\" uname -m < /dev/null) ;;",
                "is_ipv4 \"$1\" || fail \"not a node's IPv4 address: $1\"",
                "docker save \"$name\" | ctr_on \"$node\" -n k8s.io images import --platform \"$platform\" - > /dev/null",
                "[ \"$built\" = \"$platform\" ] || fail \"$name is $built, and $node runs $platform\"",
                "[ \"$MODE\" = --k3d ] || fail \"$image is a public image: each node pulls it itself, by its digest\"");
        // Plan K3, ruling R8: every image loaded is pinned, after its import, which drops a label set before it.
        List<Integer> order = Stream.of("images import --platform", "images label \"$ref\" io.cri-containerd.pinned=pinned",
                "images ls \"name==$ref\"", "[ \"$digest\" = \"$id\" ] || fail", "*,io.cri-containerd.pinned=pinned,*) ;;",
                "echo \"load-images: $name on $node ($platform): $id, pinned\"").map(part -> indexOf(code, part)).toList();
        assertThat(order).isSorted().doesNotHaveDuplicates();
        assertThat(code).contains(
                "ctr_on \"$node\" -n k8s.io images label \"$ref\" io.cri-containerd.pinned=pinned < /dev/null > /dev/null",
                "[ \"$digest\" = \"$id\" ] || fail \"$node holds $ref as ${digest:-nothing}, not as $id\"",
                "*) fail \"$node holds $ref without the label io.cri-containerd.pinned=pinned: the kubelet may remove it\" ;;");
        assertThat(String.join("\n", code)).doesNotContain("k3d image import");
    }

    @Test
    void everySshToANodeGoesThroughNodeSsh() throws IOException {
        // No script runs ssh itself: only node_ssh, in the library, does.
        Pattern ssh = Pattern.compile("(^|[|;&(`]\\s*)ssh\\s");
        List<Path> scripts = new ArrayList<>();
        SCRIPTS.forEach(name -> scripts.add(K8S.resolve(name)));
        for (Path script : scripts) {
            assertThat(code(read(script))).as("%s", script).noneMatch(line -> ssh.matcher(line).find());
        }
        assertThat(code(read(LIB))).filteredOn(line -> ssh.matcher(line).find()).containsExactly("ssh -F none"
                + " -o BatchMode=yes -o StrictHostKeyChecking=yes"
                + " -o UserKnownHostsFile=\"$HOME/.ssh/witnyx-cluster.known_hosts\" -o GlobalKnownHostsFile=/dev/null"
                + " -o UpdateHostKeys=no -o IdentitiesOnly=yes -o ConnectTimeout=30 -i \"$HOME/.ssh/witnyx-cluster\""
                + " \"root@$_address\" \"$@\"");
    }

    @Test
    void loadingImagesOverSshGoesThroughNodeSshPinsEachImageAndRefusesOneTheNodeHoldsUnpinned(@TempDir Path home)
            throws Exception {
        Path bin = Files.createDirectories(home.resolve("bin"));
        // Docker holds witnyx-ops:t2, built for linux/amd64.
        stub(bin, "docker", """
                case "$*" in
                    "image inspect witnyx-ops:t2") ;;
                    "image inspect --format {{.Id}} witnyx-ops:t2") echo sha256:0123 ;;
                    "image inspect --format {{.Os}}/{{.Architecture}} witnyx-ops:t2") echo linux/amd64 ;;
                    "save witnyx-ops:t2") echo archive ;;
                    *) echo "docker: not expected: $*" >&2; exit 2 ;;
                esac
                """);
        // A node over SSH: records each call, and lists the image with the labels in $LABELS.
        stub(bin, "ssh", """
                printf '%s\\n' "$*" >> "$HOME/calls"
                while [ "$#" -gt 0 ] && [ "${1#root@}" = "$1" ]; do shift; done
                shift
                case "$*" in
                    "uname -m") echo x86_64 ;;
                    "k3s ctr -n k8s.io images import --platform linux/amd64 -") cat > /dev/null ;;
                    "k3s ctr -n k8s.io images label docker.io/library/witnyx-ops:t2 io.cri-containerd.pinned=pinned")
                        echo "$LABELS" ;;
                    "k3s ctr -n k8s.io images ls name==docker.io/library/witnyx-ops:t2")
                        echo "REF TYPE DIGEST SIZE PLATFORMS LABELS"
                        echo "docker.io/library/witnyx-ops:t2 application/vnd.oci.image.index.v1+json sha256:0123" \\
                            "114.3 MiB linux/amd64 $LABELS" ;;
                    *) echo "ssh: not expected: $*" >&2; exit 2 ;;
                esac
                """);
        Files.createDirectories(home.resolve(".ssh"));
        Files.writeString(home.resolve(".ssh/witnyx-cluster"), "a key\n");
        Files.writeString(home.resolve(".ssh/witnyx-cluster.known_hosts"), "");
        Path kubeconfig = Files.writeString(home.resolve("cluster.kubeconfig"), "apiVersion: v1\n");
        Map<String, String> environment = new TreeMap<>(Map.of("HOME", home.toString(),
                "KUBECONFIG", kubeconfig.toString(), "PATH", bin + ":/usr/bin:/bin"));

        environment.put("LABELS", "io.cri-containerd.image=managed,io.cri-containerd.pinned=pinned");
        Run pinned = run(environment, "deploy/k8s/load-images.sh", "--ssh", "192.0.2.10", "--", "witnyx-ops:t2");
        assertThat(pinned.err()).isEmpty();
        assertThat(pinned.status()).isZero();
        assertThat(pinned.out()).isEqualTo("load-images: witnyx-ops:t2 on 192.0.2.10 (linux/amd64): sha256:0123,"
                + " pinned\n");
        String through = NODE_SSH_OPTIONS.replace("HOME", home.toString()) + " root@192.0.2.10 ";
        assertThat(Files.readAllLines(home.resolve("calls"))).containsExactly(through + "uname -m",
                through + "k3s ctr -n k8s.io images import --platform linux/amd64 -",
                through + "k3s ctr -n k8s.io images label docker.io/library/witnyx-ops:t2"
                        + " io.cri-containerd.pinned=pinned",
                through + "k3s ctr -n k8s.io images ls name==docker.io/library/witnyx-ops:t2");

        environment.put("LABELS", "io.cri-containerd.image=managed");
        Run unpinned = run(environment, "deploy/k8s/load-images.sh", "--ssh", "192.0.2.10", "--", "witnyx-ops:t2");
        assertThat(unpinned.status()).isEqualTo(1);
        assertThat(unpinned.out()).isEmpty();
        assertThat(unpinned.err()).isEqualTo("load-images: FAILED: 192.0.2.10 holds docker.io/library/witnyx-ops:t2"
                + " without the label io.cri-containerd.pinned=pinned: the kubelet may remove it\n");

        Run named = run(environment, "deploy/k8s/load-images.sh", "--ssh", "fake-node-1", "--", "witnyx-ops:t2");
        assertThat(named.status()).isEqualTo(1);
        assertThat(named.err()).isEqualTo("load-images: FAILED: not a node's IPv4 address: fake-node-1\n");
    }

    /** The calls a stand-in recorded in STATE, one per line, or none. */
    private static List<String> calls(Path state) throws IOException {
        return Files.exists(state.resolve("calls")) ? Files.readAllLines(state.resolve("calls")) : List.of();
    }

    /** FILES with NAME set to TEXT. */
    private static Map<String, String> with(Map<String, String> files, String name, String text) {
        Map<String, String> all = new TreeMap<>(files);
        all.put(name, text);
        return all;
    }

    /** Writes each of FILES, a path in STATE and its text, making its folders. */
    private static void write(Path state, Map<String, String> files) throws IOException {
        for (Map.Entry<String, String> file : files.entrySet()) {
            Path path = state.resolve(file.getKey());
            Files.createDirectories(path.getParent());
            Files.writeString(path, file.getValue());
        }
    }

    // The read-only check of the cluster (plan K3, rulings R9 and R12): deploy/k8s/cluster-check.sh reads the cluster
    // through kubectl get alone, prints one line per check, and stops at the first failure with one FAILED line.

    private static final Path CLUSTER_CHECK = K8S.resolve("cluster-check.sh");
    /** What each check checks, in the order of its line "cluster-check: WHAT: ok". */
    private static final List<String> CHECKS = List.of(
            "the API server is ready",
            "1 node, the control plane, Ready",
            "every kubelet is v1.36.6+k3s1",
            "the control plane carries no NoSchedule taint",
            "the node's pod range is 10.42.0.0/24",
            "every kubelet keeps 5 log files of 10Mi per container",
            "every kubelet collects images from 85 percent of its disk down to 80",
            "k3s runs with secrets-encryption and the secretbox provider, at the stage start or reencrypt_finished",
            "Traefik runs in kube-system, Ready, without hostNetwork",
            "Traefik takes no PROXY protocol and no forwarded headers, and writes no access log",
            "Traefik's Service is ClusterIP, and its pods take ports 80 and 443 on the node",
            "the CSI driver csi.hetzner.cloud is installed",
            "the class witnyx-retain provisions with csi.hetzner.cloud and Retain");
    /**
     * The kubelet's configuration of a server of k3s v1.36.6+k3s1, as kubectl get --raw printed it on
     * k3d: compact JSON, and on the server beside the configurations of k3s's other components.
     */
    private static final Path CONFIGZ_SERVER = Path.of("src/test/resources/deploy/configz-k3s-v1.36.6-server.json");
    /** cluster-check.sh's reads: the nodes, the control plane, Traefik's pods and Traefik's Service. */
    private static final String NODE_FIELDS = "{range .items[*]}{.metadata.name}{\"|\"}"
            + "{.status.conditions[?(@.type==\"Ready\")].status}{\"|\"}{.status.nodeInfo.kubeletVersion}{\"|\"}"
            + "{.spec.podCIDRs[*]}{\"\\n\"}{end}";
    private static final String CONTROL_FIELDS = "{range .items[*]}{.metadata.name}{\"|\"}"
            + "{.spec.taints[*].effect}{\"|\"}"
            + "{.metadata.annotations.k3s\\.io/encryption-config-hash}{\"|\"}"
            + "{.metadata.annotations.k3s\\.io/node-args}{\"\\n\"}{end}";
    private static final String TRAEFIK_FIELDS = "{range .items[*]}{.metadata.name}{\"|\"}"
            + "{.status.conditions[?(@.type==\"Ready\")].status}{\"|\"}{.spec.hostNetwork}{\"|\"}"
            + "{.spec.containers[?(@.name==\"traefik\")].args}{\"|\"}"
            + "{.spec.containers[?(@.name==\"traefik\")].ports[*].hostPort}{\"\\n\"}{end}";
    private static final String SERVICE_FIELDS = "{.spec.type}";
    /** The one server as cluster-check.sh reads its node: witnyx-master, v1.36.6+k3s1, the pod range 10.42.0.0/24. */
    private static final String MODULE_NODES = "witnyx-master|True|v1.36.6+k3s1|10.42.0.0/24\n";
    /**
     * The module's server's arguments (master_init.sh at v0.1.4) as k3s v1.36.6 writes them into k3s.io/node-args, with
     * the two settings of the secrets-encryption drop-in first, as on k3d; the agent token's argument is left out.
     */
    private static final String MODULE_SERVER_ARGS = "[\"server\",\"--secrets-encryption\",\"true\","
            + "\"--secrets-encryption-provider\",\"secretbox\",\"--node-ip\",\"10.0.1.1\",\"--advertise-address\","
            + "\"10.0.1.1\",\"--tls-san\",\"203.0.113.10\",\"--flannel-iface\",\"enp7s0\",\"--disable-cloud-controller\","
            + "\"--disable\",\"local-storage\",\"--disable\",\"servicelb\",\"--kubelet-arg\","
            + "\"cloud-provider=external\"]";
    /**
     * The server's k3s.io/encryption-config-hash, STAGE-HASH, as k3s v1.36.6 wrote it on k3d: start-... when k3s
     * started with the secretbox setting (witnyx/infra writes it before the first start), reencrypt_finished-... once
     * a rotate-keys has re-encrypted every Secret (the hash here is made up).
     */
    private static final String STAGE_HASH = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
    private static final String FINISHED = "reencrypt_finished-" + STAGE_HASH;
    /** The control plane as cluster-check.sh reads it: its name, its taint's effect, the stage and its arguments. */
    private static final String MODULE_CONTROL = "witnyx-master||" + FINISHED + "|" + MODULE_SERVER_ARGS
            + "\n";
    /** Traefik's arguments from k3s's chart (traefik 40.1.0, Traefik 3.7.15) with the module's HelmChartConfig, on k3d. */
    private static final String TRAEFIK_ARGS = "[\"--entryPoints.metrics.address=:9100/tcp\","
            + "\"--entryPoints.traefik.address=:8080/tcp\",\"--entryPoints.web.address=:8000/tcp\","
            + "\"--entryPoints.websecure.address=:8443/tcp\",\"--api.dashboard=true\",\"--ping=true\","
            + "\"--metrics.prometheus=true\",\"--metrics.prometheus.entrypoint=metrics\",\"--providers.kubernetescrd\","
            + "\"--providers.kubernetescrd.allowEmptyServices=true\",\"--providers.kubernetesingress\","
            + "\"--providers.kubernetesingress.allowEmptyServices=true\","
            + "\"--providers.kubernetesingress.ingressendpoint.publishedservice=kube-system/traefik\","
            + "\"--entryPoints.websecure.http.tls=true\",\"--log.level=INFO\"]";

    /** The module's cluster, as the stand-in kubectl of clusterCheck answers it: each file of its folder and its text. */
    private static Map<String, String> moduleCluster() throws IOException {
        Map<String, String> files = new TreeMap<>();
        files.put("readyz", "ok");
        files.put("nodes", MODULE_NODES);
        files.put("control", MODULE_CONTROL);
        files.put("configz-witnyx-master.json", read(CONFIGZ_SERVER));
        files.put("traefik", "traefik-5fccd89c96-667vw|True||" + TRAEFIK_ARGS + "|80 443\n");
        files.put("service", "ClusterIP");
        files.put("csidriver", "csi.hetzner.cloud");
        files.put("class", "csi.hetzner.cloud|Retain");
        return files;
    }

    /**
     * Runs cluster-check.sh against a stand-in kubectl that answers each read from a file of the folder STATE, written
     * from FILES: "readyz", "nodes", "control", "configz-NODE.json", "traefik", "service", "csidriver" and "class"; a
     * missing "configz-NODE.json" or "service", or a file "readyz-fails", makes that read fail as kubectl does. It
     * records each call in "calls".
     */
    private static Run clusterCheck(Path state, Map<String, String> files, String... arguments) throws Exception {
        write(state, files);
        Path bin = Files.createDirectories(state.resolve("bin"));
        stub(bin, "kubectl", """
                printf '%s\\n' "$*" >> "$STATE/calls"
                case "$*" in
                    "get --raw /readyz")
                        if [ -f "$STATE/readyz-fails" ]; then
                            echo 'Error from server (InternalError): an error on the server ("[-]informer-sync failed")' >&2
                            exit 1
                        fi
                        cat "$STATE/readyz" ;;
                    "get nodes -o jsonpath="*) cat "$STATE/nodes" ;;
                    "get nodes -l node-role.kubernetes.io/control-plane -o jsonpath="*) cat "$STATE/control" ;;
                    "get --raw /api/v1/nodes/"*"/proxy/configz")
                        node=${3#/api/v1/nodes/}
                        node=${node%/proxy/configz}
                        if [ ! -f "$STATE/configz-$node.json" ]; then
                            echo "Error from server (NotFound): nodes \\"$node\\" not found" >&2
                            exit 1
                        fi
                        cat "$STATE/configz-$node.json" ;;
                    "-n kube-system get pods -l app.kubernetes.io/name=traefik -o jsonpath="*) cat "$STATE/traefik" ;;
                    "-n kube-system get service traefik -o jsonpath="*)
                        if [ ! -f "$STATE/service" ]; then
                            echo 'Error from server (NotFound): services "traefik" not found' >&2
                            exit 1
                        fi
                        cat "$STATE/service" ;;
                    "get csidriver csi.hetzner.cloud --ignore-not-found -o jsonpath={.metadata.name}")
                        [ ! -f "$STATE/csidriver" ] || cat "$STATE/csidriver" ;;
                    "get storageclass witnyx-retain --ignore-not-found -o jsonpath={.provisioner}{\\"|\\"}{.reclaimPolicy}")
                        [ ! -f "$STATE/class" ] || cat "$STATE/class" ;;
                    *) echo "kubectl: not expected: $*" >&2; exit 2 ;;
                esac
                """);
        Path kubeconfig = Files.writeString(state.resolve("cluster.kubeconfig"), "apiVersion: v1\n");
        List<String> command = new ArrayList<>(List.of(CLUSTER_CHECK.toString()));
        command.addAll(List.of(arguments));
        return run(Map.of("HOME", state.toString(), "KUBECONFIG", kubeconfig.toString(), "STATE", state.toString(),
                "PATH", bin + ":/usr/bin:/bin"), command.toArray(String[]::new));
    }

    /** The lines "cluster-check: WHAT: ok" of the first COUNT checks. */
    private static List<String> okLines(int count) {
        return CHECKS.subList(0, count).stream().map(check -> "cluster-check: " + check + ": ok").toList();
    }

    @Test
    void theClusterCheckPrintsOneLinePerCheckInOrderAndReadsTheClusterOnlyThroughKubectlGet(@TempDir Path temp)
            throws Exception {
        // Each line is "cluster-check: WHAT: ok", and no WHAT holds ": ", so the runbook can quote and split them.
        assertThat(CHECKS).hasSize(13).allMatch(check -> !check.contains(": ") && !check.contains("\n"));
        Path state = Files.createDirectories(temp.resolve("module"));
        Run run = clusterCheck(state, moduleCluster());
        assertThat(run.err()).isEmpty();
        assertThat(run.status()).isZero();
        assertThat(run.out().lines().toList()).containsExactlyElementsOf(okLines(13));
        // The nodes once, the control plane once, each kubelet's configuration twice (once for each of the two
        // checks), Traefik's pods once, its Service, the CSI driver and the class: every call a get.
        List<String> configz = Stream.of("witnyx-master")
                .map(node -> "get --raw /api/v1/nodes/" + node + "/proxy/configz").toList();
        List<String> calls = new ArrayList<>(List.of("get --raw /readyz", "get nodes -o jsonpath=" + NODE_FIELDS,
                "get nodes -l node-role.kubernetes.io/control-plane -o jsonpath=" + CONTROL_FIELDS));
        calls.addAll(configz);
        calls.addAll(configz);
        calls.addAll(List.of("-n kube-system get pods -l app.kubernetes.io/name=traefik -o jsonpath=" + TRAEFIK_FIELDS,
                "-n kube-system get service traefik -o jsonpath=" + SERVICE_FIELDS,
                "get csidriver csi.hetzner.cloud --ignore-not-found -o jsonpath={.metadata.name}",
                "get storageclass witnyx-retain --ignore-not-found -o jsonpath={.provisioner}{\"|\"}{.reclaimPolicy}"));
        assertThat(calls(state)).containsExactlyElementsOf(calls)
                .allMatch(call -> call.startsWith("get ") || call.startsWith("-n kube-system get "));

        // Before the first deploy, the class may be missing, and its line says so; a class that is there is checked.
        Map<String, String> noClass = moduleCluster();
        noClass.remove("class");
        Run before = clusterCheck(Files.createDirectories(temp.resolve("before")), noClass, "--before-deploy");
        assertThat(before.err()).isEmpty();
        assertThat(before.status()).isZero();
        List<String> lines = new ArrayList<>(okLines(12));
        lines.add("cluster-check: " + CHECKS.getLast() + ": not there before the first deploy");
        assertThat(before.out().lines().toList()).containsExactlyElementsOf(lines);
        Run there = clusterCheck(Files.createDirectories(temp.resolve("there")), moduleCluster(), "--before-deploy");
        assertThat(there.status()).isZero();
        assertThat(there.out().lines().toList()).containsExactlyElementsOf(okLines(13));
        Run wrong = clusterCheck(Files.createDirectories(temp.resolve("wrong")),
                with(moduleCluster(), "class", "csi.hetzner.cloud|Delete"), "--before-deploy");
        assertThat(wrong.status()).isEqualTo(1);
        assertThat(wrong.err()).isEqualTo("cluster-check: FAILED: " + CHECKS.getLast()
                + ": its provisioner is csi.hetzner.cloud and its reclaimPolicy Delete\n");
        Run after = clusterCheck(Files.createDirectories(temp.resolve("after")), noClass);
        assertThat(after.status()).isEqualTo(1);
        assertThat(after.out().lines().toList()).containsExactlyElementsOf(okLines(12));
        assertThat(after.err()).isEqualTo("cluster-check: FAILED: " + CHECKS.getLast()
                + ": there is no StorageClass witnyx-retain (the first deploy makes it)\n");

        // k3s started with the secretbox setting from its first boot (witnyx/infra): the stage start passes.
        Run firstBoot = clusterCheck(Files.createDirectories(temp.resolve("first-boot")), with(moduleCluster(),
                "control", MODULE_CONTROL.replace(FINISHED, "start-" + STAGE_HASH)));
        assertThat(firstBoot.err()).isEmpty();
        assertThat(firstBoot.out().lines().toList()).containsExactlyElementsOf(okLines(13));

        // A setting given again later on k3s's command line, with the same value, changes nothing.
        Run again = clusterCheck(Files.createDirectories(temp.resolve("again")), with(moduleCluster(), "control",
                MODULE_CONTROL.replace("]", ",\"--secrets-encryption\",\"true\"]")));
        assertThat(again.err()).isEmpty();
        assertThat(again.out().lines().toList()).containsExactlyElementsOf(okLines(13));

        // The arguments are checked before anything is read.
        for (List<String> arguments : List.of(List.of("--after-deploy"), List.of("--before-deploy", "--before-deploy"),
                List.of("-h"), List.of(""))) {
            Path refused = Files.createDirectories(temp.resolve("arguments-" + arguments.size() + arguments.getFirst()));
            Run usage = clusterCheck(refused, moduleCluster(), arguments.toArray(String[]::new));
            assertThat(usage.status()).as("%s", arguments).isEqualTo(1);
            assertThat(usage.out()).as("%s", arguments).isEmpty();
            assertThat(usage.err()).as("%s", arguments)
                    .isEqualTo("cluster-check: FAILED: usage: deploy/k8s/cluster-check.sh [--before-deploy]\n");
            assertThat(calls(refused)).as("%s", arguments).isEmpty();
        }
    }

    @Test
    void theClusterCheckStopsAtTheFirstFailureWithOneFixedLineAfterTheLinesOfTheChecksBeforeIt(@TempDir Path temp)
            throws Exception {
        // FILE of the module's cluster set to TEXT (removed when TEXT is null) makes check number CHECK fail, the first
        // to fail, with "cluster-check: FAILED: WHAT: FOUND".
        record Failure(String file, String text, int check, String found) {
        }
        String server = read(CONFIGZ_SERVER);
        String master = "configz-witnyx-master.json";
        String control = "witnyx-master||" + FINISHED + "|";
        String traefik = "traefik-5fccd89c96-667vw|True||";
        String encryption = "\"--secrets-encryption\",\"true\",\"--secrets-encryption-provider\",\"secretbox\",";
        List<Failure> failures = List.of(
                new Failure("readyz-fails", "", 0, "kubectl could not read /readyz"),
                new Failure("readyz", "[+]ping ok", 0, "/readyz did not answer ok"),
                new Failure("nodes", MODULE_NODES.replace("|True|", "|False|"), 1,
                        "the node witnyx-master is not Ready"),
                new Failure("nodes", MODULE_NODES.replace("|True|", "||"), 1, "the node witnyx-master is not Ready"),
                new Failure("nodes", MODULE_NODES.replace("witnyx-master", "Witnyx_master"), 1,
                        "not a node's name: Witnyx_master"),
                new Failure("nodes", MODULE_NODES + "witnyx-cx23-0|True|v1.36.6+k3s1|10.42.1.0/24\n", 1,
                        "the cluster has 2 node(s) and 1 control plane(s)"),
                new Failure("control", "", 1, "the cluster has 1 node(s) and 0 control plane(s)"),
                new Failure("control", control + MODULE_SERVER_ARGS + "\nwitnyx-master-1|||[\"server\"]\n", 1,
                        "the cluster has 1 node(s) and 2 control plane(s)"),
                new Failure("nodes", MODULE_NODES.replace("|v1.36.6+k3s1|", "|v1.36.5+k3s1|"), 2,
                        "the kubelet of witnyx-master is v1.36.5+k3s1"),
                new Failure("control", MODULE_CONTROL.replace("-master||", "-master|NoSchedule|"), 3,
                        "the node witnyx-master carries a NoSchedule taint"),
                new Failure("control", MODULE_CONTROL.replace("-master||", "-master|PreferNoSchedule NoSchedule|"), 3,
                        "the node witnyx-master carries a NoSchedule taint"),
                new Failure("control", MODULE_CONTROL.replace("-master||", "-master|NoExecute NoSchedule|"), 3,
                        "the node witnyx-master carries a NoSchedule taint"),
                new Failure("nodes", MODULE_NODES.replace("10.42.0.0/24", "10.42.1.0/24"), 4,
                        "the node witnyx-master has the pod range 10.42.1.0/24"),
                new Failure("nodes", MODULE_NODES.replace("10.42.0.0/24", "10.42.0.0/16"), 4,
                        "the node witnyx-master has the pod range 10.42.0.0/16"),
                new Failure("nodes", MODULE_NODES.replace("10.42.0.0/24", "10.42.0.0/24 fd00:42::/64"), 4,
                        "the node witnyx-master has the pod range 10.42.0.0/24 fd00:42::/64"),
                new Failure("nodes", MODULE_NODES.replace("|10.42.0.0/24", "|"), 4,
                        "the node witnyx-master has no pod range"),
                new Failure(master, server.replace("\"containerLogMaxSize\":\"10Mi\"", "\"containerLogMaxSize\":\"20Mi\""),
                        5, "the kubelet of witnyx-master has \"containerLogMaxSize\":\"20Mi\""),
                new Failure(master, server.replace("\"containerLogMaxFiles\":5", "\"containerLogMaxFiles\":3"), 5,
                        "the kubelet of witnyx-master has \"containerLogMaxFiles\":3"),
                new Failure(master, server.replace("\"containerLogMaxFiles\":5", "\"containerLogMaxFiles\":50"), 5,
                        "the kubelet of witnyx-master has \"containerLogMaxFiles\":50"),
                new Failure(master, server.replace("\"containerLogMaxFiles\":5,", ""), 5,
                        "the kubelet configuration of witnyx-master does not hold \"containerLogMaxFiles\" once"),
                new Failure(master, server.replace("\"containerLogMaxFiles\":5", "\"containerLogMaxFiles\": 5"), 5,
                        "the kubelet of witnyx-master has \"containerLogMaxFiles\": 5"),
                new Failure(master, server.replace("\"containerLogMaxSize\":\"10Mi\"",
                        "\"containerLogMaxSize\":\"10Mi\",\"containerLogMaxSize\":\"10Mi\""), 5,
                        "the kubelet configuration of witnyx-master does not hold \"containerLogMaxSize\" once"),
                new Failure(master, null, 5, "kubectl could not read the kubelet configuration of witnyx-master"),
                new Failure(master, server.replace("\"imageGCHighThresholdPercent\":85",
                        "\"imageGCHighThresholdPercent\":90"), 6,
                        "the kubelet of witnyx-master has \"imageGCHighThresholdPercent\":90"),
                new Failure(master, server.replace("\"imageGCLowThresholdPercent\":80", "\"imageGCLowThresholdPercent\":70"),
                        6, "the kubelet of witnyx-master has \"imageGCLowThresholdPercent\":70"),
                new Failure("control", control + MODULE_SERVER_ARGS.replace(encryption, "") + "\n", 7,
                        "k3s on the node witnyx-master runs without secrets-encryption and the secretbox provider"),
                new Failure("control", control + MODULE_SERVER_ARGS.replace("secretbox", "aescbc") + "\n", 7,
                        "k3s on the node witnyx-master runs without secrets-encryption and the secretbox provider"),
                new Failure("control", control + MODULE_SERVER_ARGS.replace(",\"true\",", ",\"false\",") + "\n", 7,
                        "k3s on the node witnyx-master runs without secrets-encryption and the secretbox provider"),
                new Failure("control", control + "\n", 7,
                        "k3s on the node witnyx-master runs without secrets-encryption and the secretbox provider"),
                // A later setting on k3s's command line wins over the drop-in's, which k3s writes first.
                new Failure("control", control + MODULE_SERVER_ARGS.replace("]", ",\"--secrets-encryption\",\"false\"]")
                        + "\n", 7,
                        "k3s on the node witnyx-master runs without secrets-encryption and the secretbox provider"),
                new Failure("control", control + MODULE_SERVER_ARGS.replace("]",
                        ",\"--secrets-encryption-provider\",\"aescbc\"]") + "\n", 7,
                        "k3s on the node witnyx-master runs without secrets-encryption and the secretbox provider"),
                new Failure("control", control + MODULE_SERVER_ARGS.replace(encryption, "\"--secrets-encryption-provider\","
                        + "\"secretbox\",").replace("]", ",\"--secrets-encryption\"]") + "\n", 7,
                        "k3s on the node witnyx-master runs without secrets-encryption and the secretbox provider"),
                new Failure("control", MODULE_CONTROL.replace(FINISHED, "reencrypt_active-" + STAGE_HASH), 7,
                        "k3s on the node witnyx-master is at the encryption stage reencrypt_active, not"
                                + " start or reencrypt_finished"),
                new Failure("control", MODULE_CONTROL.replace(FINISHED, ""), 7,
                        "k3s on the node witnyx-master reports no encryption stage"),
                new Failure("control", MODULE_CONTROL.replace(FINISHED, "reencrypt_finished"), 7,
                        "k3s on the node witnyx-master reports no encryption stage"),
                new Failure("control", MODULE_CONTROL.replace(FINISHED, "start-"), 7,
                        "k3s on the node witnyx-master reports the encryption stage start without its hash"),
                new Failure("control", MODULE_CONTROL.replace(FINISHED, "reencrypt_finished-"), 7,
                        "k3s on the node witnyx-master reports the encryption stage reencrypt_finished without its"
                                + " hash"),
                new Failure("control", MODULE_CONTROL.replace(FINISHED, "start"), 7,
                        "k3s on the node witnyx-master reports no encryption stage"),
                new Failure("control", MODULE_CONTROL.replace(FINISHED, "Reencrypt finished-" + STAGE_HASH), 7,
                        "k3s on the node witnyx-master reports no encryption stage"),
                new Failure("traefik", "", 8, "no pod labelled app.kubernetes.io/name=traefik in kube-system"),
                new Failure("traefik", "traefik-5fccd89c96-667vw|True|true|" + TRAEFIK_ARGS + "|80 443\n", 8,
                        "the pod traefik-5fccd89c96-667vw runs with hostNetwork"),
                new Failure("traefik", "traefik-5fccd89c96-667vw|False||" + TRAEFIK_ARGS + "|80 443\n", 8,
                        "the pod traefik-5fccd89c96-667vw is not Ready"),
                new Failure("traefik", traefik + TRAEFIK_ARGS.replace("]",
                        ",\"--entryPoints.web.proxyProtocol.trustedIPs=10.0.0.0/8\"]") + "|80 443\n", 9,
                        "the pod traefik-5fccd89c96-667vw runs with --entryPoints.web.proxyProtocol.trustedIPs=10.0.0.0/8"),
                new Failure("traefik", traefik + TRAEFIK_ARGS.replace("]",
                        ",\"--entryPoints.websecure.forwardedHeaders.insecure\"]") + "|80 443\n", 9,
                        "the pod traefik-5fccd89c96-667vw runs with --entryPoints.websecure.forwardedHeaders.insecure"),
                new Failure("traefik", traefik + TRAEFIK_ARGS.replace("]",
                        ",\"--entryPoints.web.forwardedHeaders.trustedIPs=10.42.0.0/16\"]") + "|80 443\n", 9,
                        "the pod traefik-5fccd89c96-667vw runs with"
                                + " --entryPoints.web.forwardedHeaders.trustedIPs=10.42.0.0/16"),
                new Failure("traefik", traefik + TRAEFIK_ARGS.replace("]", ",\"--accesslog=true\"]") + "|80 443\n", 9,
                        "the pod traefik-5fccd89c96-667vw runs with --accesslog=true"),
                new Failure("traefik", traefik + TRAEFIK_ARGS + "|80 443\n" + "traefik-5fccd89c96-abcde|True||"
                        + TRAEFIK_ARGS.replace("]", ",\"--accesslog=true\"]") + "|80 443\n", 9,
                        "the pod traefik-5fccd89c96-abcde runs with --accesslog=true"),
                new Failure("traefik", traefik + TRAEFIK_ARGS + "|80 443\n" + "traefik-5fccd89c96-abcde|True||"
                        + TRAEFIK_ARGS + "|443\n", 10,
                        "the pod traefik-5fccd89c96-abcde takes the node's ports 443"),
                new Failure("service", "LoadBalancer", 10, "the Service traefik is of type LoadBalancer"),
                new Failure("service", "", 10, "the Service traefik is of type none"),
                new Failure("service", null, 10, "kubectl could not read the Service traefik in kube-system"),
                new Failure("traefik", traefik + TRAEFIK_ARGS + "|\n", 10,
                        "the pod traefik-5fccd89c96-667vw takes the node's ports none"),
                new Failure("traefik", traefik + TRAEFIK_ARGS + "|443\n", 10,
                        "the pod traefik-5fccd89c96-667vw takes the node's ports 443"),
                new Failure("csidriver", null, 11, "there is no CSIDriver csi.hetzner.cloud"),
                new Failure("class", null, 12, "there is no StorageClass witnyx-retain (the first deploy makes it)"),
                new Failure("class", "csi.hetzner.cloud|Delete", 12,
                        "its provisioner is csi.hetzner.cloud and its reclaimPolicy Delete"),
                new Failure("class", "rancher.io/local-path|Retain", 12,
                        "its provisioner is rancher.io/local-path and its reclaimPolicy Retain"));
        int i = 0;
        for (Failure failure : failures) {
            Map<String, String> files = moduleCluster();
            if (failure.text() == null) {
                files.remove(failure.file());
            } else {
                files.put(failure.file(), failure.text());
            }
            Path state = Files.createDirectories(temp.resolve("failure-" + i++));
            Run run = clusterCheck(state, files);
            String line = "cluster-check: FAILED: " + CHECKS.get(failure.check()) + ": " + failure.found();
            assertThat(run.status()).as(line).isEqualTo(1);
            assertThat(run.out().lines().toList()).as(line).containsExactlyElementsOf(okLines(failure.check()));
            // The FAILED line is the script's only line on standard error, after kubectl's own error if it had one.
            assertThat(run.err().lines().toList()).as(line).last().isEqualTo(line);
            assertThat(run.err().lines().filter(err -> err.startsWith("cluster-check:")).toList()).as(line).hasSize(1);
            assertThat(calls(state)).as(line)
                    .allMatch(call -> call.startsWith("get ") || call.startsWith("-n kube-system get "));
        }
    }

    @Test
    void theClusterCheckRunsNoKubectlVerbButGetReadsRawOnlyReadyzAndTheKubeletsConfigurationAndWritesNothing()
            throws IOException {
        List<String> code = code(read(CLUSTER_CHECK));
        // Every kubectl call is a get, in a command substitution whose failure stops the script with its check's line.
        Pattern kubectl = Pattern.compile("\\$\\(kubectl\\s+(?:-n\\s+\\S+\\s+)?(\\S+)");
        List<String> reads = code.stream().filter(line -> line.contains("kubectl")).toList();
        assertThat(reads).hasSize(9);
        for (String line : reads) {
            Matcher verb = kubectl.matcher(line);
            assertThat(verb.find()).as(line).isTrue();
            assertThat(verb.group(1)).as(line).isEqualTo("get");
            assertThat(verb.find()).as("one kubectl a line: %s", line).isFalse();
            assertThat(line.replace("$(kubectl ", "").replace("kubectl could not read ", "")).as(line)
                    .doesNotContain("kubectl");
            assertThat(line).as(line).containsPattern("=\\$\\(kubectl .*\\) *\\|\\| fail \"\\$what: kubectl could not read ");
        }
        // get --raw reads only the API server's readiness and each node's kubelet configuration.
        assertThat(reads.stream().filter(line -> line.contains("--raw"))
                .map(line -> line.replaceAll(".*--raw (\\S+)\\).*", "$1")).toList())
                .containsExactly("/readyz", "\"/api/v1/nodes/$name/proxy/configz\"", "\"/api/v1/nodes/$name/proxy/configz\"");
        // Nothing but kubectl get reaches the cluster or a node, and the script writes no file.
        Pattern command = Pattern.compile("(^|[|;&(`]\\s*)(docker|ssh|node_ssh|k3d|helm|curl|wget|terraform|tee|rm|mv"
                + "|cp|mkdir|touch|chmod)\\s");
        assertThat(code).noneMatch(line -> command.matcher(line).find()).noneMatch(line -> line.contains(">"));
        // The lines: one fixed line per check, and the class's line before the first deploy.
        assertThat(code).filteredOn(line -> line.matches("(.*[;|&] *)?(echo|printf) .*"))
                .containsExactly("echo \"cluster-check: $1: ok\"",
                        "echo \"cluster-check: $what: not there before the first deploy\"");
        // The base's proxy believes X-Forwarded-For from the whole pod range; on the one server the node's range is
        // k3s's first, which the lean overlay's proxy believes without its gateway (KubernetesFilesTest).
        assertThat(ProxyTest.POD_RANGE).isEqualTo("10.42.0.0/16");
        assertThat(read(K8S.resolve("base/app.yaml"))).contains("trusted_proxies static " + ProxyTest.POD_RANGE);
        assertThat(code).contains("POD_RANGE=10.42.0.0/24");
    }

    // The local run of ruling R17 (plan K1, Task 7): deploy/k8s/local/run.sh, its Ingress, its SSH container and its
    // settings. It drives the scripts above on a k3d cluster whose kubeconfig and k3d's home stay in the run's own
    // temporary folder, with throwaway secrets and settings that fetch nothing from outside.

    /** A file of the local run's folder, deploy/k8s/local. */
    private static Path local(String name) {
        return K8S.resolve("local").resolve(name);
    }

    @Test
    void theLocalRunPassesShDashN() throws Exception {
        Process process = new ProcessBuilder("sh", "-n", local("run.sh").toString()).redirectErrorStream(true).start();
        String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertThat(process.waitFor(20, TimeUnit.SECONDS)).isTrue();
        assertThat(process.exitValue()).as("sh -n local/run.sh: %s", out).isZero();
    }

    /** The value of NAME=VALUE, a line of the local run's code. */
    private static String localSetting(List<String> code, String name) {
        List<String> found = code.stream().filter(line -> line.startsWith(name + "=")).toList();
        assertThat(found).as(name).hasSize(1);
        return found.getFirst().substring(name.length() + 1);
    }

    @Test
    void theLocalRunCallsK3dOnlyWithItsOwnKubeconfigAndHomeAndKeepsBothInATemporaryFolder() throws IOException {
        String text = read(local("run.sh"));
        assertThat(Files.isExecutable(local("run.sh"))).as("run.sh is executable").isTrue();
        assertThat(text).startsWith("#!/bin/sh\n");
        List<String> code = code(text);
        assertThat(code.subList(0, 2)).containsExactly("set -eu", ". \"$(dirname \"$0\")/../lib.sh\"");
        for (String line : code) {
            assertThat(line).doesNotContain("pipefail").doesNotContain("bash").doesNotContain("--kubeconfig ")
                    .doesNotContain("--kubeconfig=").doesNotContain("kubectl config").doesNotContain(".kube/")
                    .doesNotContain("kubeconfig write").doesNotContain("kubeconfig merge")
                    .doesNotContain("k3d image import").doesNotContainPattern("set -[a-z]*x")
                    .doesNotContainPattern("apply .*-k\\b");
        }

        // k3d itself runs on one line only, the wrapper's, with the run's kubeconfig and home: "k3d cluster delete"
        // rewrites the file KUBECONFIG names, and without it the default kubeconfig.
        Pattern k3d = Pattern.compile("(?<![\\w$.{/-])k3d(?![\\w.-])");
        assertThat(code.stream().filter(line -> k3d.matcher(line).find()).toList()).containsExactlyInAnyOrder(
                "for tool in k3d kubectl docker git java mvn pnpm openssl ssh-keygen curl shasum nc pgrep; do",
                "HOME=\"$WORK/home\" DOCKER_HOST=\"$DOCKER_ENDPOINT\" KUBECONFIG=\"$WORK/kubeconfig\" k3d \"$@\"");
        List<String> wrapped = code.stream().filter(line -> line.matches(".*\\bk3d_ .*")).toList();
        assertThat(wrapped).hasSize(3).allMatch(line -> line.contains("k3d_ cluster create \"$CLUSTER\" ")
                || line.contains("k3d_ kubeconfig get \"$CLUSTER\" > \"$WORK/kubeconfig\"")
                || line.contains("k3d_ cluster delete \"$CLUSTER\" "));
        String create = code.get(indexOf(code, "k3d_ cluster create"));
        assertThat(create).contains(" --kubeconfig-update-default=false --kubeconfig-switch-context=false ")
                .contains("--image \"$K3S_IMAGE\"").contains("--api-port \"127.0.0.1:$API_PORT\"")
                .contains("-p \"127.0.0.1:$HTTP_PORT:80@loadbalancer\"").startsWith("in_background k3d_ ");
        assertThat(code).contains("CLUSTER=witnyx-local", "K3S_IMAGE=rancher/k3s:v1.36.6-k3s1");

        // The kubeconfig is a file of the run's temporary folder, set before k3d makes the cluster and checked
        // before any kubectl.
        List<Integer> order = Stream.of("TEMP=${TMPDIR:-/tmp}", "WORK=$(mktemp -d \"$TEMP/witnyx-local.XXXXXX\")",
                "export KUBECONFIG=\"$WORK/kubeconfig\"", "MADE=1", "k3d_ cluster create",
                "k3d_ kubeconfig get \"$CLUSTER\" > \"$WORK/kubeconfig\"", "require_kubeconfig")
                .map(part -> indexOf(code, part)).toList();
        assertThat(order).isSorted().doesNotHaveDuplicates();
        int checked = indexOf(code, "require_kubeconfig");
        for (int i = 0; i < code.size(); i++) {
            if (code.get(i).matches(".*(^|[^\\w-])kubectl .*") && !code.get(i).startsWith("for tool in ")) {
                assertThat(i).as("kubectl only after require_kubeconfig: %s", code.get(i)).isGreaterThan(checked);
            }
        }
        // A run that is refused because the cluster or the container exists never deletes them.
        assertThat(indexOf(code, "fail \"the cluster $CLUSTER exists")).isLessThan(indexOf(code, "MADE=1"));
        assertThat(indexOf(code, "fail \"the container $STORE exists")).isLessThan(indexOf(code, "MADE=1"));
    }

    @Test
    void theLocalRunDrivesTheOperatingScriptsWithArm64ImagesAndChecksSpecSectionTenInOrder() throws IOException {
        List<String> code = code(read(local("run.sh")));
        assertThat(code).contains(
                "in_background env IMAGE_PLATFORM=linux/arm64 IMAGE_TAG=\"witnyx-cloud:$CLOUD_TAG\""
                        + " \"$ROOT/deploy/build-image.sh\""
                        + " >> \"$LOG\" 2>&1",
                "in_background env IMAGE_PLATFORM=linux/arm64 \"$K8S/build-images.sh\""
                        + " > \"$WORK/images\" 2>> \"$LOG\"",
                "in_background \"$K8S/load-images.sh\" --k3d \"$CLUSTER\" $PRIVATE $PUBLIC >> \"$LOG\" 2>&1",
                "in_background \"$K8S/load-images.sh\" --k3d \"$CLUSTER\" \"witnyx-cloud:$SECOND_TAG\" >> \"$LOG\" 2>&1",
                "in_background \"$K8S/secrets.sh\" \"$WORK/secrets.env\" \"$WORK/config\" \"$WORK/store/id_ed25519\""
                        + " \"$WORK/store/known_hosts\" >> \"$LOG\" 2>&1",
                "cp \"$HERE/application.yml\" \"$WORK/config/application.yml\"",
                "kubectl -n \"$NS\" apply -f \"$HERE/ingress.yaml\" >> \"$LOG\"",
                "kubectl -n \"$NS\" create job backup-local --from=cronjob/backup >> \"$LOG\"",
                "unset WITNYX_NAMESPACE WITNYX_DRILL_NAMESPACE");
        assertThat(String.join("\n", code)).contains("in_background \"$K8S/deploy.sh\" local \"$1\" \"$OPS_TAG\""
                + " > \"$WORK/deploy.out\" 2>&1")
                .contains("in_background \"$K8S/admin.sh\" \"$@\" > \"$_out\" 2>> \"$LOG\"")
                .contains("in_background \"$K8S/restore-drill.sh\" \"$WORK/restore/db/$NAME.dump\""
                        + " \"$WORK/restore/db/$NAME.counts\" \"$WORK/restore/artefacts\" > \"$WORK/drill.out\" 2>&1");

        // The two public images exactly as the base pins them, so the node never pulls one.
        assertThat(code).contains("PUBLIC=$(grep -h -o -E '(postgres|caddy):[^ \"]+@sha256:[0-9a-f]{64}'"
                + " \"$K8S\"/base/*.yaml | sort -u)");

        List<String> checks = List.of("the cluster", "the SSH container", "the images", "the images on the node",
                "the throwaway secrets", "first start", "the web app and its sign-in through port-forward",
                "an upload with the CLI through port-forward", "the proxy's 404 and 413 through Traefik",
                "the network policies", "the metadata service", "an upgrade and a rollback", "an admin command",
                "a backup to the SSH container", "the restore drill", "memory", "no outside host");
        List<Integer> order = checks.stream().map(check -> indexOf(code, "CHECK=\"" + check + "\"")).toList();
        assertThat(order).isSorted().doesNotHaveDuplicates();
        assertThat(code.stream().filter(line -> line.startsWith("CHECK=\"")).count()).isEqualTo(checks.size() + 1);
        assertThat(code).contains("fail() {", "echo \"local: FAILED: $CHECK: $1\" >&9",
                "echo \"local: ok: $CHECK${1:+: $1}\"");
    }

    @Test
    void theLocalRunMakesTheMetadataAddressAnswerThroughTheNodeAndSeesItRefusedToAPodWithTheAppsLabels()
            throws IOException {
        List<String> code = code(read(local("run.sh")));
        // Plan K3, ruling R7. Nothing answers at 169.254.169.254 on k3d: the SSH container takes the address and the
        // node sends it there, so a pod's connection leaves through the node, as on Hetzner through its gateway. A pod
        // of a namespace without policies shows that something answers; the app-labelled pod carries app-0's labels.
        Map<String, Object> app = documents(read(K8S.resolve("base/app.yaml"))).stream()
                .filter(document -> "StatefulSet".equals(document.get("kind"))).findFirst().orElseThrow();
        String labels = map(app, "spec", "template", "metadata", "labels").entrySet().stream()
                .map(label -> label.getKey() + ": " + label.getValue()).collect(Collectors.joining(", "));
        assertThat(labels).isEqualTo("app.kubernetes.io/part-of: witnyx, app.kubernetes.io/component: app");
        List<Integer> order = Stream.of("CHECK=\"the network policies\"", "probe() {", "CHECK=\"the metadata service\"",
                "docker exec --privileged \"$STORE\" ip address add 169.254.169.254/32 dev eth0 >> \"$LOG\"",
                "docker exec \"k3d-$CLUSTER-server-0\" ip route add 169.254.169.254/32 via \"$STORE_IP\" >> \"$LOG\"",
                "API=$(kubectl -n default get service kubernetes -o jsonpath='{.spec.clusterIP}')",
                "probe default local-probe-open \"\" 169.254.169.254:2222",
                "probe \"$NS\" local-probe-app \"" + labels + "\" \"169.254.169.254:2222 $STORE_IP:2222 $API:443\"",
                "each_try local-probe-open 169.254.169.254:2222 reached || fail ",
                "each_try local-probe-app 169.254.169.254:2222 refused || fail ",
                "for target in \"$STORE_IP:2222\" \"$API:443\"; do",
                "each_try local-probe-app \"$target\" reached || fail ", "CHECK=\"an upgrade and a rollback\"")
                .map(part -> indexOf(code, part)).toList();
        assertThat(order).isSorted().doesNotHaveDuplicates();
        // Each try must end as expected, all five of them; the probe waits for k3s's policy controller first.
        assertThat(code).contains("[ \"$(echo \"$_codes\" | wc -w | tr -d ' ')\" -eq 5 ] || return 1",
                "7 | 28) [ \"$3\" = refused ] || return 1 ;;", "*) [ \"$3\" = reached ] || return 1 ;;", "sleep 2;",
                "for target in $4; do", "} | kubectl -n \"$1\" apply -f - >> \"$LOG\"");
    }

    @Test
    void theLocalRunsSecretsComeFromOpensslIntoItsFolderAndTheUploadKeyGoesOnlyToTheCli() throws IOException {
        List<String> code = code(read(local("run.sh")));
        assertThat(code.stream().filter(line -> line.contains("$(openssl rand")).toList()).containsExactly(
                "printf 'DB_OWNER_PASSWORD=%s\\n' \"$(openssl rand -hex 32)\"",
                "printf 'DB_APP_PASSWORD=%s\\n' \"$(openssl rand -hex 32)\"",
                "printf 'WITNYX_OIDC_CLIENT_SECRET=%s\\n' \"$(openssl rand -hex 32)\"");
        assertThat(code.get(indexOf(code, "printf 'BACKUP_PORT=2222\\n'") + 1)).isEqualTo("} > \"$WORK/secrets.env\"");
        assertThat(code.stream().filter(line -> line.contains("secrets.env")).count()).isEqualTo(2);
        assertThat(code.stream().filter(line -> line.contains("key.out")).toList()).containsExactly(
                "admin \"$WORK/key.out\" key-create \"$TENANT\" \"$SERVICE\"",
                "WITNYX_API_KEY=$(awk '$1 == \"key\" {print $2}' \"$WORK/key.out\")",
                "rm -f \"$WORK/key.out\"");
        // The CLI sends the key only to the port-forward on loopback (plan U's rule for --api-url).
        assertThat(code).contains("APP=http://127.0.0.1:$FORWARD_PORT",
                "exec java -jar \"$CLI\" upload --sbom sbom.json --env local-run --require-upload --no-agent"
                        + " --cache-dir \"$WORK/cli-cache\" --api-url \"$APP\"",
                "kubectl -n \"$NS\" port-forward --address 127.0.0.1 pod/app-0 \"$FORWARD_PORT:8080\" >> \"$LOG\" 2>&1 &");
        for (String line : code) {
            assertThat(line).doesNotContainPattern("(echo|cat|printf) .*\\$WITNYX_API_KEY")
                    .doesNotContainPattern("cat .*(secrets\\.env|key\\.out|id_ed25519\")");
        }
    }

    @Test
    void theLocalRunCleansUpOnFailureAndOnASignalAsDownDoesAndRunsEveryLongStepInTheBackground() throws IOException {
        List<String> code = code(read(local("run.sh")));
        assertThat(code).contains("trap finish EXIT", "trap 'stop HUP 129' HUP", "trap 'stop INT 130' INT",
                "trap 'stop TERM 143' TERM", "teardown \"$WORK\"", "if [ \"$#\" -eq 1 ] && [ \"$1\" = down ]; then",
                "docker rm -f -v \"$STORE\" > /dev/null 2>&1 || :", "rm -rf \"$1\"", ": > \"$WORK/$MARK\"",
                "[ ! -f \"$folder/$MARK\" ] || rm -rf \"$folder\"");
        String teardown = String.join("\n", code.subList(indexOf(code, "teardown() {"), indexOf(code, "stop() {")));
        assertThat(teardown).contains("k3d_ cluster delete \"$CLUSTER\"").contains("docker rm -f -v \"$STORE\"")
                .contains("docker image rm \"$STORE\"").endsWith("rm -rf \"$1\"\n}");
        // The SSH container is the pinned PostgreSQL image, which declares a volume: Docker gives the container an
        // anonymous volume there, which only "docker rm -v" removes with it (plan K3, Task 7). No line removes the
        // container without it.
        assertThat(read(local("sshd.Dockerfile"))).contains("\nFROM " + POSTGRES_IMAGE + "\n");
        assertThat(code.stream().filter(line -> line.contains("docker rm ")).toList())
                .containsExactly("docker rm -f -v \"$STORE\" > /dev/null 2>&1 || :");
        // W73: the SSH container leaves the cluster's Docker network before k3d deletes the cluster, so k3d can delete
        // the network too, and whatever network is left goes after the cluster.
        List<String> steps = code.subList(indexOf(code, "teardown() {"), indexOf(code, "stop() {"));
        List<Integer> order = Stream.of("docker rm -f -v \"$STORE\"", "k3d_ cluster delete \"$CLUSTER\"",
                "docker network rm \"k3d-$CLUSTER\"").map(part -> indexOf(steps, part)).toList();
        assertThat(order).isSorted().doesNotHaveDuplicates();
        // sh takes a trap only after a command in the foreground has ended: each long step runs in the background,
        // and the signal's handler stops it and everything it started.
        for (String line : code) {
            if (line.matches(".*\"\\$K8S/[a-z-]+\\.sh\".*") || line.contains("/deploy/build-image.sh\"")
                    || line.contains("k3d_ cluster create") || line.matches(".*\\bmvn -.*") || line.contains("rollout status")
                    || line.contains("docker buildx")) {
                assertThat(line).as("a long step runs in the background").contains("in_background ");
            }
        }
        assertThat(code).contains("\"$@\" &", "CHILD=$!", "stop_tree \"$CHILD\"", "kill -TERM \"$1\" 2> /dev/null || :");
    }

    @Test
    void theLocalSettingsFetchNothingFromOutsideAndNameOnlyAProviderThatCannotExist() throws IOException {
        List<String> code = code(read(local("run.sh")));
        String port = localSetting(code, "FORWARD_PORT");
        Map<String, Object> settings = new Yaml().load(read(local("application.yml")));
        assertThat(settings).containsOnlyKeys("witnyx");
        assertThat(map(settings, "witnyx")).containsOnlyKeys("archiver", "ledger", "web");
        assertThat(map(settings, "witnyx", "archiver")).containsOnly(entry("enabled", false));
        assertThat(map(settings, "witnyx", "ledger")).containsOnly(entry("enabled", false));
        Map<String, Object> web = map(settings, "witnyx", "web");
        assertThat(web).containsOnlyKeys("enabled", "base-url", "oidc").containsEntry("enabled", true)
                .containsEntry("base-url", "http://localhost:" + port);
        Map<String, Object> oidc = map(web, "oidc");
        assertThat(oidc).containsOnlyKeys("issuer", "authorization-uri", "token-uri", "jwk-set-uri", "client-id")
                .containsEntry("client-id", "witnyx-local");
        oidc.forEach((key, value) -> {
            if (!key.equals("client-id")) {
                assertThat((String) value).as(key).matches("https://login\\.example\\.invalid(/.*)?");
            }
        });

        // What stays on is harmless by its defaults: no timestamp provider, alerts and the summary off.
        Map<String, Object> defaults = new Yaml().load(read(Path.of("src/main/resources/application.yml")));
        assertThat(at(defaults, "witnyx", "anchor", "providers")).isEqualTo(List.of());
        assertThat(at(defaults, "witnyx", "alerts", "enabled")).isEqualTo(false);
        assertThat(at(defaults, "witnyx", "summary", "enabled")).isEqualTo(false);
        assertThat(at(defaults, "witnyx", "archiver", "run-on-start")).isEqualTo(true);
        assertThat(code).contains("grep -q \"$job: disabled by configuration\" \"$WORK/app.log\" || fail \"the app's $job is not off\"",
                "kubectl -n kube-system logs \"$COREDNS\" > \"$WORK/dns.log\"");
        assertThat(read(local("run.sh"))).contains("  log.override: |\n    log\n");
    }

    @Test
    void theLocalSshContainerIsThePinnedPostgresImageWithSshdAndRsyncAndOnlyTheRunsKeys() throws IOException {
        List<String> dockerfile = code(read(local("sshd.Dockerfile")));
        assertThat(dockerfile.getFirst()).isEqualTo("FROM " + POSTGRES_IMAGE);
        assertThat(dockerfile).noneMatch(line -> line.startsWith("COPY") || line.startsWith("ADD"))
                .contains("ENTRYPOINT []");
        List<String> packages = dockerfile.stream().filter(line -> line.contains("apk add")).toList();
        assertThat(packages).hasSize(1);
        assertThat(packages.getFirst()).startsWith("RUN apk add --no-cache openssh-server rsync && ");
        String command = dockerfile.getLast();
        assertThat(command).startsWith("CMD [\"/bin/sh\", \"-c\", ").contains(" -p 2222 ")
                .contains("-h /etc/ssh/local/ssh_host_ed25519_key")
                .contains("-o AuthorizedKeysFile=/etc/ssh/local/authorized_keys").contains("-o AllowUsers=backup")
                .contains("-o PasswordAuthentication=no").contains("-o KbdInteractiveAuthentication=no")
                .contains("-o PermitRootLogin=no")
                .contains("chown root:root /etc/ssh/local/ssh_host_ed25519_key /etc/ssh/local/authorized_keys");

        List<String> code = code(read(local("run.sh")));
        assertThat(code).contains("STORE=witnyx-local-store",
                "in_background docker buildx build -q -t \"$STORE\" -f \"$HERE/sshd.Dockerfile\" --load \"$WORK/store/context\""
                        + " >> \"$LOG\" 2>&1",
                "docker create --name \"$STORE\" --network \"k3d-$CLUSTER\" \"$STORE\" >> \"$LOG\"",
                "docker cp \"$WORK/store/keys/.\" \"$STORE:/etc/ssh/local/\" >> \"$LOG\"",
                "mv \"$WORK/store/keys/ssh_host_ed25519_key.pub\" \"$WORK/store/host.pub\"",
                "printf '[%s]:2222 %s\\n' \"$STORE_IP\" \"$(cut -d ' ' -f 1,2 \"$WORK/store/host.pub\")\" > \"$WORK/store/known_hosts\"",
                "printf 'BACKUP_DESTINATION=backup@%s\\n' \"$STORE_IP\"", "printf 'BACKUP_PORT=2222\\n'");
    }

    @Test
    void theLocalRunWritesItsFailureToItsOwnStandardErrorAndCountsEveryOneOffPodsMemory() throws IOException {
        List<String> code = code(read(local("run.sh")));
        // A trap runs inside the redirections of the step it interrupts, so a failure's lines go to a copy of the
        // script's standard error made before any step.
        int saved = indexOf(code, "exec 9>&2");
        assertThat(saved).isLessThan(indexOf(code, "in_background k3d_ cluster create"));
        assertThat(code.subList(saved + 1, code.size())).noneMatch(line -> line.contains(">&2"));
        assertThat(code).contains("echo \"local: FAILED: $CHECK: $1\" >&9",
                "[ -n \"$FAILED\" ] || echo \"local: FAILED: $CHECK${SIGNAL:+: stopped by $SIGNAL}\" >&9",
                "tail -n 25 \"$LOG\" >&9");
        // Ruling R18: the one-off pods' requests come from their templates, so the verdict follows them.
        assertThat(code).contains("CX23_MIB=3584", "MIGRATE_MIB=$(first_request \"$K8S/jobs/migrate.yaml\")",
                "ADMIN_MIB=$(first_request \"$K8S/jobs/admin.yaml\")");
        assertThat(String.join("\n", code)).contains("[ $((STEADY + MIGRATE_MIB)) -le \"$CX23_MIB\" ]"
                + " && [ $((STEADY + BACKUP_MIB)) -le \"$CX23_MIB\" ] && [ $((STEADY + ADMIN_MIB)) -le \"$CX23_MIB\" ]");
        for (String template : List.of("jobs/migrate.yaml", "jobs/admin.yaml")) {
            List<String> lines = read(K8S.resolve(template)).lines().map(String::strip).toList();
            assertThat(lines.get(lines.indexOf("requests:") + 1)).as(template).matches("memory: [0-9]+(Mi|Gi)");
        }
    }

    @Test
    void theLocalAndTheLeanIngressAreTheOnlyOnesAndTheLocalSendsOnlyAppLocalhostToTheProxy() throws IOException {
        List<String> ingresses = new ArrayList<>();
        try (Stream<Path> files = Files.walk(K8S)) {
            for (Path file : files.filter(path -> path.toString().endsWith(".yaml")).sorted().toList()) {
                for (Map<String, Object> document : documents(read(file))) {
                    if ("Ingress".equals(document.get("kind"))) {
                        ingresses.add(file.toString());
                    }
                }
            }
        }
        assertThat(ingresses).containsExactly(local("ingress.yaml").toString(),
                K8S.resolve("overlays/lean/ingress.yaml").toString());
        Map<String, Object> ingress = documents(read(local("ingress.yaml"))).getFirst();
        assertThat(map(ingress, "metadata")).containsOnlyKeys("name", "labels")
                .containsEntry("labels", Map.of("app.kubernetes.io/part-of", "witnyx"));
        Map<String, Object> spec = map(ingress, "spec");
        assertThat(spec).containsOnlyKeys("ingressClassName", "rules").containsEntry("ingressClassName", "traefik");
        Map<String, Object> backend = Map.of("service", Map.of("name", "app", "port", Map.of("name", "http")));
        assertThat(maps(spec, "rules")).containsExactly(Map.of("host", "app.localhost", "http",
                Map.of("paths", List.of(Map.of("path", "/", "pathType", "Prefix", "backend", backend)))));
        // The port named http is the proxy's 8081, the app pod's only port on a Service.
        Map<String, Object> service = documents(read(K8S.resolve("base/app.yaml"))).stream()
                .filter(document -> "Service".equals(document.get("kind"))).findFirst().orElseThrow();
        assertThat(maps(service, "spec", "ports"))
                .containsExactly(Map.of("name", "http", "port", 8081, "targetPort", "http"));
        // No file of the local run names a decided host (Global Constraints, Hosts).
        try (Stream<Path> files = Files.walk(K8S.resolve("local"))) {
            for (Path file : files.filter(Files::isRegularFile).toList()) {
                assertThat(read(file)).as(file.toString()).doesNotContainPattern("witnyx\\.(dev|com)");
            }
        }
    }

    /** The owner's guide to the cluster: plan K1's steps; its step 12 says where the cluster comes from. */
    private static final Path RUNBOOK = Path.of("docs/ops/k8s-runbook.md");
    /** Every script the owner runs, with the prefix of the lines it prints. */
    private static final Map<String, String> PRINTERS = new TreeMap<>(Map.ofEntries(
            Map.entry("deploy/build-image.sh", "build-image"), Map.entry("deploy/k8s/build-images.sh", "build-images"),
            Map.entry("deploy/k8s/load-images.sh", "load-images"), Map.entry("deploy/k8s/secrets.sh", "secrets"),
            Map.entry("deploy/k8s/deploy.sh", "deploy"), Map.entry("deploy/k8s/admin.sh", "admin"),
            Map.entry("deploy/k8s/restore-drill.sh", "restore-drill"), Map.entry("deploy/k8s/cluster-check.sh", "cluster-check"),
            Map.entry("deploy/k8s/restore.sh", "restore"), Map.entry("deploy/k8s/ops/backup.sh", "backup"),
            Map.entry("deploy/k8s/ops/freshness.sh", "freshness"), Map.entry("deploy/k8s/ops/ledger-check.sh", "ledger"),
            Map.entry("deploy/k8s/ops/radar-check.sh", "radar"), Map.entry("deploy/k8s/local/run.sh", "local"),
            Map.entry("deploy/smoke-test.sh", "smoke")));
    /** The restore drill's check lines, which carry no prefix. */
    private static final List<String> DRILL_LINES = List.of("chains check out", "row-level security is on",
            "definer functions belong to witnyx_definer", "artefacts check out");
    /** The variables the runbook may set for a script on its command line, each read by that script or the library. */
    private static final List<String> SCRIPT_SETTINGS = List.of("IMAGE_TAG", "IMAGE_PLATFORM",
            "ADMIN_EXPORT_TO", "WITNYX_NAMESPACE", "WITNYX_DRILL_NAMESPACE");
    /** What a quoted line's placeholders, such as <node> or a closing " ...", become before it is matched. */
    private static final String PLACEHOLDER = "<>";

    private record Block(String kind, String body) {
    }

    /** The fenced blocks of a Markdown text, each with its kind ("bash", "text", ...). */
    private static List<Block> blocks(String markdown) {
        return Pattern.compile("(?s)```(\\w*)\\n(.*?)```").matcher(markdown).results()
                .map(block -> new Block(block.group(1), block.group(2))).toList();
    }

    /** The lines of the runbook's bash blocks, each line continued with a backslash joined to the next. */
    private static List<String> bashLines(String markdown) {
        return blocks(markdown).stream().filter(block -> block.kind().equals("bash"))
                .flatMap(block -> Stream.of(block.body().replace("\\\n", " ").split("\n"))).toList();
    }

    /** The inline code spans of the runbook's text outside its blocks. */
    private static List<String> spans(String markdown) {
        String prose = Pattern.compile("(?s)```\\w*\\n.*?```").matcher(markdown).replaceAll("");
        return Pattern.compile("`([^`\\n]+)`").matcher(prose).results().map(span -> span.group(1)).toList();
    }

    /** Where the expansion that starts at text[start], a dollar sign, ends. */
    private static int expansionEnd(String text, int start) {
        char next = start + 1 < text.length() ? text.charAt(start + 1) : ' ';
        if (next == '(') {
            return parenthesesEnd(text, start + 1);
        }
        if (next == '{') {
            return text.indexOf('}', start) + 1;
        }
        Matcher name = Pattern.compile("[A-Za-z_][A-Za-z_0-9]*|[0-9?#@*$!-]").matcher(text).region(start + 1,
                text.length());
        return name.lookingAt() ? name.end() : start + 1;
    }

    /** Where the parenthesised command that opens at text[open] ends, quotes and nested parentheses included. */
    private static int parenthesesEnd(String text, int open) {
        int depth = 0;
        int i = open;
        while (true) {
            char c = text.charAt(i);
            if (c == '"') {
                i = shellString(text, i, new StringBuilder(), Map.of(), Integer.MAX_VALUE);
                continue;
            }
            if (c == '\'') {
                i = text.indexOf('\'', i + 1);
            } else if (c == '\\') {
                i++;
            } else if (c == '(') {
                depth++;
            } else if (c == ')' && --depth == 0) {
                return i + 1;
            }
            i++;
        }
    }

    /**
     * Reads the double-quoted shell string that starts at text[start] into REGEX: its literal text quoted, a variable
     * that the script sets only to fixed texts as those texts, and every other expansion as ".+", a value. Returns
     * where the string ends.
     */
    private static int shellString(String text, int start, StringBuilder regex, Map<String, List<String>> assigned,
            int depth) {
        StringBuilder literal = new StringBuilder();
        int i = start + 1;
        while (text.charAt(i) != '"') {
            char c = text.charAt(i);
            if (c == '\\') {
                literal.append(text.charAt(i + 1));
                i += 2;
            } else if (c == '$' && i + 1 < text.length() && text.charAt(i + 1) != '"') {
                int end = expansionEnd(text, i);
                if (end == i + 1) {
                    literal.append(c);
                    i++;
                    continue;
                }
                quote(literal, regex);
                regex.append(variable(text.substring(i, end), assigned, depth));
                i = end;
            } else {
                literal.append(c);
                i++;
            }
        }
        quote(literal, regex);
        return i + 1;
    }

    /** Appends LITERAL to REGEX, quoted, if it holds anything, and empties it. */
    private static void quote(StringBuilder literal, StringBuilder regex) {
        if (!literal.isEmpty()) {
            regex.append(Pattern.quote(literal.toString()));
            literal.setLength(0);
        }
    }

    /**
     * An expansion as a regular expression: the fixed texts of a variable the script sets only to fixed texts, else
     * ".+", a value.
     */
    private static String variable(String expansion, Map<String, List<String>> assigned, int depth) {
        List<String> values = assigned.get(expansion.substring(1));
        if (values == null || depth > 3) {
            return ".+";
        }
        List<String> alternatives = new ArrayList<>();
        for (String value : values) {
            StringBuilder regex = new StringBuilder();
            if (value.startsWith("\"")) {
                shellString(value, 0, regex, assigned, depth + 1);
            } else if (value.startsWith("'")) {
                regex.append(Pattern.quote(value.substring(1, value.length() - 1)));
            } else {
                shellString("\"" + value + "\"", 0, regex, assigned, depth + 1);
            }
            if (regex.toString().contains(".+")) {
                return ".+";
            }
            alternatives.add(regex.toString());
        }
        // A quoted line's placeholder stands for any of them.
        alternatives.add(Pattern.quote(PLACEHOLDER));
        return "(?:" + String.join("|", alternatives) + ")";
    }

    /**
     * The variables a script sets only to fixed text, each with its values as written: every assignment of the name is
     * a line of its own whose value is one double-quoted string, one single-quoted string or one word, and no loop or
     * read sets it. Empty assignments, which start a variable, are left out.
     */
    private static Map<String, List<String>> assignments(String text) {
        Map<String, List<String>> values = new TreeMap<>();
        java.util.Set<String> computed = new java.util.TreeSet<>();
        for (String line : code(text)) {
            Matcher assignment = Pattern.compile("([A-Za-z_][A-Za-z_0-9]*)=(.*)").matcher(line);
            if (!assignment.matches()) {
                continue;
            }
            String value = assignment.group(2);
            boolean quoted = value.matches("\"([^\"\\\\]|\\\\.)*\"") || value.matches("'[^']*'");
            boolean word = value.matches("[^\\s\"'`();|&<>]*");
            if (value.contains("$(") || value.contains("`") || !(quoted || word)) {
                computed.add(assignment.group(1));
            } else if (!value.isEmpty()) {
                values.computeIfAbsent(assignment.group(1), name -> new ArrayList<>()).add(value);
            }
        }
        Matcher loopOrRead = Pattern.compile("\\bfor ([A-Za-z_][A-Za-z_0-9]*)\\b|\\bread\\b[^\\n;|]*")
                .matcher(String.join("\n", code(text)));
        while (loopOrRead.find()) {
            if (loopOrRead.group(1) != null) {
                computed.add(loopOrRead.group(1));
            } else {
                Pattern.compile("[A-Za-z_][A-Za-z_0-9]*").matcher(loopOrRead.group()).results()
                        .forEach(name -> computed.add(name.group()));
            }
        }
        computed.forEach(values::remove);
        return values;
    }

    /** The lines a script prints, as regular expressions, and the forms of its helpers' lines around their argument. */
    private record Printed(List<String> lines, List<String> forms) {
    }

    /**
     * The lines SCRIPT prints, as regular expressions: each echo, and each call of the helpers that print a fixed line
     * around their argument (fail, and the script's own ok, refuse or migrations_failed). A helper's own line around
     * its argument ($1) is a form, which only a quoted line with a placeholder may match. A line that starts with a
     * value is data, not a fixed line, and is left out.
     */
    private static Printed printed(String script) throws IOException {
        String prefix = PRINTERS.get(script);
        String text = read(Path.of(script)).replace("\\\n", " ");
        List<MatchResult> helpers = Pattern.compile("(?ms)^(fail|ok|refuse|migrations_failed)\\(\\) \\{\\n.*?^}\\n")
                .matcher(text).results().toList();
        Map<String, List<String>> assigned = assignments(text);
        List<String> lines = new ArrayList<>();
        List<String> forms = new ArrayList<>();
        Matcher call = Pattern.compile("(?<![\\w-])(echo|fail|ok|refuse|migrations_failed) +\"").matcher(text);
        while (call.find()) {
            StringBuilder message = new StringBuilder();
            int end = shellString(text, call.end() - 1, message, assigned, 0);
            Matcher more = Pattern.compile(" +\"").matcher(text);
            while (call.group(1).equals("echo") && more.region(end, text.length()).lookingAt()) {
                message.append(" ");
                end = shellString(text, more.end() - 1, message, assigned, 0);
            }
            String line = switch (call.group(1)) {
                case "echo" -> message.toString();
                case "ok" -> prefix.equals("local") ? Pattern.quote("local: ok: ") + ".+: " + message
                        : Pattern.quote(prefix + ": ") + message + Pattern.quote(": ok");
                case "migrations_failed" ->
                        Pattern.quote(prefix + ": FAILED: ") + message + Pattern.quote("; the app was not changed");
                default -> prefix.equals("local") ? Pattern.quote("local: FAILED: ") + ".+: " + message
                        : Pattern.quote(prefix + ": FAILED: ") + message;
            };
            int at = call.start();
            boolean form = text.substring(call.end() - 1, end).matches("(?s).*\\$\\{?[1-9@*].*")
                    && helpers.stream().anyMatch(helper -> helper.start() <= at && at < helper.end());
            if (!line.startsWith(".+")) {
                (form ? forms : lines).add(line);
            }
        }
        return new Printed(lines, forms);
    }

    /**
     * Every line the scripts print, and the forms of their helpers' lines: with the library's failures for each script
     * that sources it, and for the runbook's node_ssh.
     */
    private static Printed printedLines() throws IOException {
        List<String> lines = new ArrayList<>();
        List<String> forms = new ArrayList<>();
        List<String> sourcing = new ArrayList<>(List.of("node_ssh"));
        for (String script : PRINTERS.keySet()) {
            Printed printed = printed(script);
            lines.addAll(printed.lines());
            forms.addAll(printed.forms());
            if (read(Path.of(script)).contains("/lib.sh\"\n") && !script.endsWith("/run.sh")) {
                sourcing.add(PRINTERS.get(script));
            }
        }
        String library = read(LIB).replace("\\\n", " ");
        Map<String, List<String>> assigned = assignments(library);
        Matcher fail = Pattern.compile("(?<![\\w-])fail +\"").matcher(library);
        while (fail.find()) {
            StringBuilder message = new StringBuilder();
            shellString(library, fail.end() - 1, message, assigned, 0);
            lines.add("(?:" + String.join("|", sourcing) + ")" + Pattern.quote(": FAILED: ") + message);
        }
        // build-images.sh prints its image's name and tag with printf.
        Pattern.compile("(?m)^OPS=(witnyx-[a-z]+):").matcher(read(K8S.resolve("build-images.sh")))
                .results().forEach(image -> lines.add(Pattern.quote(image.group(1) + ":") + ".+"));
        return new Printed(lines, forms);
    }

    /** A script's usage line without "usage: ", as the script prints it; a script that takes nothing has none. */
    private static String usage(String script) throws IOException {
        Matcher usage = Pattern.compile("\"usage: (" + Pattern.quote(script) + "[^\"]*)\"").matcher(read(Path.of(script)));
        return usage.find() ? usage.group(1) : script;
    }

    private record Token(String kind, String text, List<Token> inner) {
    }

    /** The words of a usage line: literal words, PLACEHOLDER, PLACEHOLDER... (one or more) and [optional words]. */
    private static List<Token> tokens(String text) {
        List<Token> tokens = new ArrayList<>();
        Matcher token = Pattern.compile("\\[([^]]*)]|(\\S+)").matcher(text);
        while (token.find()) {
            String word = token.group(2);
            if (token.group(1) != null) {
                tokens.add(new Token("optional", token.group(1), tokens(token.group(1))));
            } else if (word.matches("[A-Z][A-Z0-9_-]*\\.\\.\\.")) {
                tokens.add(new Token("many", word, List.of()));
            } else if (word.matches("[A-Z][A-Z0-9_-]*")) {
                tokens.add(new Token("one", word, List.of()));
            } else {
                tokens.add(new Token("literal", word, List.of()));
            }
        }
        return tokens;
    }

    /** A shell word of a command: its text without quotes, and whether an unquoted expansion may make it several. */
    private record Word(String text, boolean several) {
    }

    /** The words of the command in LINE from FROM up to its end: a pipe, a list, a redirection or a closing parenthesis. */
    private static List<Word> words(String line, int from) {
        List<Word> words = new ArrayList<>();
        int i = from;
        while (true) {
            while (i < line.length() && line.charAt(i) == ' ') {
                i++;
            }
            if (i >= line.length() || "|&;<>)".indexOf(line.charAt(i)) >= 0) {
                return words;
            }
            StringBuilder text = new StringBuilder();
            boolean several = false;
            while (i < line.length() && " |&;<>)".indexOf(line.charAt(i)) < 0) {
                char c = line.charAt(i);
                if (c == '\'') {
                    int close = line.indexOf('\'', i + 1);
                    text.append(line, i + 1, close);
                    i = close + 1;
                } else if (c == '"') {
                    int end = shellString(line, i, new StringBuilder(), Map.of(), Integer.MAX_VALUE);
                    text.append(line, i + 1, end - 1);
                    i = end;
                } else if (c == '$') {
                    int end = expansionEnd(line, i);
                    several = true;
                    text.append(line, i, end);
                    i = end;
                } else if (c == '\\') {
                    text.append(line.charAt(i + 1));
                    i += 2;
                } else {
                    text.append(c);
                    i++;
                }
            }
            words.add(new Word(text.toString(), several));
        }
    }

    /** Whether WORDS from W on are what the usage's TOKENS from P on take. */
    private static boolean takes(List<Token> tokens, int p, List<Word> words, int w) {
        if (p == tokens.size()) {
            return w == words.size();
        }
        Token token = tokens.get(p);
        return switch (token.kind()) {
            case "literal" -> w < words.size() && !words.get(w).several() && words.get(w).text().equals(token.text())
                    && takes(tokens, p + 1, words, w + 1);
            case "one" -> w < words.size() && takes(tokens, p + 1, words, w + 1);
            case "many" -> java.util.stream.IntStream.rangeClosed(w + 1, words.size())
                    .anyMatch(next -> takes(tokens, p + 1, words, next));
            default -> {
                List<Token> with = new ArrayList<>(token.inner());
                with.addAll(tokens.subList(p + 1, tokens.size()));
                yield takes(with, 0, words, w) || takes(tokens, p + 1, words, w);
            }
        };
    }

    /**
     * The scripts under ROOT, each a file whose name ends in .sh, sorted, but those in a folder whose name starts with a
     * dot. Tools keep their own files in such folders, which git ignores, such as the .terraform folder that
     * terraform init fills with the modules it downloads, scripts included. No file of the repository is in one.
     */
    private static List<String> scriptsUnder(Path root) throws IOException {
        try (Stream<Path> files = Files.walk(root)) {
            return files.filter(file -> file.getFileName().toString().endsWith(".sh"))
                    .filter(file -> Stream.iterate(root.relativize(file).getParent(), folder -> folder != null,
                            Path::getParent).noneMatch(folder -> folder.getFileName().toString().startsWith(".")))
                    .map(Path::toString).sorted().toList();
        }
    }

    @Test
    void theRunbookQuotesOnlyLinesTheScriptsPrint(@TempDir Path temp) throws IOException {
        // Every script the owner runs is one whose lines are read here; a tool's own folder holds none of them.
        assertThat(scriptsUnder(Path.of("deploy")).stream()
                .filter(file -> !file.equals(LIB.toString()) && !file.startsWith("deploy/db-init/")))
                .containsExactlyElementsOf(PRINTERS.keySet());
        Path deploy = temp.resolve("deploy");
        Path module = Files.createDirectories(deploy.resolve("cluster/.terraform/modules/k3s"));
        Files.writeString(module.resolve("cleanup.sh"), "");
        Files.writeString(Files.createDirectories(deploy.resolve("k8s")).resolve("deploy.sh"), "");
        assertThat(scriptsUnder(deploy)).containsExactly(deploy.resolve("k8s/deploy.sh").toString());
        String runbook = read(RUNBOOK);
        List<String> problems = new ArrayList<>();

        // Each quoted line that starts with a script's prefix, each of the drill's lines and every line of a text block
        // is a line a script prints, with <...> for each value.
        Printed printed = printedLines();
        List<Pattern> lines = printed.lines().stream().map(Pattern::compile).toList();
        List<Pattern> forms = printed.forms().stream().map(Pattern::compile).toList();
        List<String> prefixes = new ArrayList<>(List.of("counts match: ", "witnyx-ops:", "node_ssh: "));
        PRINTERS.values().forEach(prefix -> prefixes.add(prefix + ": "));
        List<String> textLines = blocks(runbook).stream().filter(block -> block.kind().equals("text"))
                .flatMap(block -> block.body().lines()).filter(line -> !line.matches("<[^>]*>")).toList();
        List<String> quoted = new ArrayList<>(spans(runbook));
        quoted.addAll(textLines);
        int checked = 0;
        for (String line : quoted) {
            if (!(prefixes.stream().anyMatch(line::startsWith) || DRILL_LINES.contains(line) || textLines.contains(line))
                    || line.matches("witnyx-ops:?")) {
                continue;
            }
            String sample = line.replaceAll("<[^>]+>", PLACEHOLDER).replace(" ...", " " + PLACEHOLDER);
            // A line with a placeholder may also show a helper's form, such as local: ok: <step>: <what it found>.
            if (lines.stream().noneMatch(regex -> regex.matcher(sample).matches())
                    && !(line.contains("<") && forms.stream().anyMatch(regex -> regex.matcher(sample).matches()))) {
                problems.add("no script prints: " + line);
            }
            checked++;
        }
        assertThat(problems).isEmpty();
        assertThat(checked).as("quoted lines checked").isGreaterThan(60);
        // cluster-check.sh's thirteen lines, in a text block of their own, in order.
        String checks = CHECKS.stream().map(check -> "cluster-check: " + check + ": ok\n").collect(Collectors.joining());
        assertThat(blocks(runbook)).contains(new Block("text", checks));

        // The local run's table names exactly the steps run.sh sets, but its two non-steps.
        java.util.Set<String> steps = new java.util.TreeSet<>();
        Pattern.compile("(?m)^CHECK=\"([^\"$]+)\"$").matcher(read(local("run.sh"))).results()
                .forEach(step -> steps.add(step.group(1)));
        steps.removeAll(List.of("the arguments", "down"));
        String table = runbook.substring(runbook.indexOf("| Step | What it proves |"));
        table = table.substring(0, table.indexOf("\n\n"));
        java.util.Set<String> named = new java.util.TreeSet<>();
        table.lines().skip(2).forEach(row -> Pattern.compile("`([^`]+)`").matcher(row.split("\\|")[1]).results()
                .forEach(name -> named.add(name.group(1))));
        assertThat(named).isEqualTo(steps);
    }

    @Test
    void theRunbookCallsEachScriptAsItsUsageLineSaysAndEveryKubectlLineKeepsTheRules() throws IOException {
        String runbook = read(RUNBOOK);
        java.util.Set<String> usages = new java.util.TreeSet<>();
        for (String script : PRINTERS.keySet()) {
            usages.add(usage(script));
        }
        List<String> lines = new ArrayList<>(bashLines(runbook));
        spans(runbook).stream().filter(span -> span.startsWith("deploy/") || span.startsWith("ADMIN_EXPORT_TO=")
                || span.startsWith("IMAGE_PLATFORM=")).filter(span -> span.contains(" ") && !usages.contains(span))
                .forEach(lines::add);
        List<String> overlays;
        try (Stream<Path> folders = Files.list(K8S.resolve("overlays"))) {
            overlays = folders.map(folder -> folder.getFileName().toString()).toList();
        }
        List<String> wrong = new ArrayList<>();
        Map<String, Integer> calls = new TreeMap<>();
        Pattern call = Pattern.compile("(?<![\\w./-])((?:[A-Z_]+=\\S+ )*)(deploy/[a-z0-9/-]+\\.sh)(?![\\w.-])");
        for (String line : lines) {
            Matcher found = call.matcher(line);
            while (found.find()) {
                String script = found.group(2);
                if (script.equals(LIB.toString())) {
                    continue; // sourced by the runbook's node_ssh, never run (the next test)
                }
                if (!PRINTERS.containsKey(script)) {
                    wrong.add("an unknown script: " + line);
                    continue;
                }
                String usage = usage(script);
                List<Word> words = words(line, found.end());
                String rest = usage.substring(script.length()).strip();
                boolean taken = Stream.of(rest.split(" \\| ")).anyMatch(form -> takes(tokens(form), 0, words, 0));
                if (!taken || (script.equals("deploy/k8s/deploy.sh") && !overlays.contains(words.getFirst().text()))) {
                    wrong.add("arguments that " + usage + " does not take: " + line);
                }
                for (String assignment : found.group(1).split(" ")) {
                    String name = assignment.split("=", 2)[0];
                    if (!name.isEmpty() && (!SCRIPT_SETTINGS.contains(name) || !(read(Path.of(script)).contains(name)
                            || read(LIB).contains(name)))) {
                        wrong.add(name + " is not read by " + script + ": " + line);
                    }
                }
                calls.merge(script + (words.isEmpty() ? "" : " " + words.getFirst().text()), 1, Integer::sum);
            }
        }
        // kubectl: never the forbidden forms, never a Secret's values, and a namespace or one of the cluster's own kinds.
        // The namespace's own annotation is the one change to the namespace: removing a stopped restore's record.
        Pattern clusterScoped = Pattern.compile("kubectl (?:get|describe|top|patch) (?:nodes?|pv|--raw)\\b.*"
                + "|kubectl annotate namespace witnyx witnyx-restore-volume-");
        int kubectlCalls = 0;
        for (String line : Stream.concat(bashLines(runbook).stream(),
                spans(runbook).stream().filter(span -> span.startsWith("kubectl -n "))).toList()) {
            // kubectl where a command starts: a line, a pipe, a list, a command substitution, a loop's condition.
            for (MatchResult kubectl : Pattern.compile("(?:^|[|;&(]|\\b(?:until|while|if|then|do)\\b)\\s*(kubectl\\b[^|&;]*)")
                    .matcher(line).results().toList()) {
                String command = kubectl.group(1).strip();
                kubectlCalls++;
                if (command.matches(".*(apply -k|kustomize build|--kubeconfig|kubectl config"
                        + "| (get|describe|edit) secrets?\\b|/secrets?\\b).*")) {
                    wrong.add("a forbidden kubectl call: " + line);
                }
                if (!command.contains(" -n ") && !clusterScoped.matcher(command).matches()) {
                    wrong.add("a kubectl call without a namespace: " + line);
                }
            }
        }
        assertThat(wrong).isEmpty();
        assertThat(kubectlCalls).as("kubectl calls read").isGreaterThan(30);
        // The runbook loads onto the server and deploys with the lean overlay.
        assertThat(calls).containsKeys("deploy/k8s/load-images.sh --ssh", "deploy/k8s/deploy.sh lean");
    }

    /** Step 12.2's three lists (ruling R13): what an agent may run on the real cluster, with the owner's word, or never. */
    private static final List<String> AGENT_READS = List.of("deploy/k8s/cluster-check.sh");
    private static final List<String> AGENT_APPROVED = List.of("deploy/k8s/admin.sh", "deploy/k8s/deploy.sh",
            "deploy/k8s/load-images.sh");
    private static final List<String> AGENT_NEVER = List.of("deploy/k8s/restore-drill.sh", "deploy/k8s/restore.sh",
            "deploy/k8s/secrets.sh");

    /**
     * The scripts that TEXT names in its one line holding LABEL, from LABEL up to the next of LABELS on that line, and
     * that part of the line.
     */
    private static Map.Entry<java.util.Set<String>, String> listAfter(String text, String label, List<String> labels) {
        List<String> lines = text.lines().filter(line -> line.contains(label)).toList();
        assertThat(lines).as(label).hasSize(1);
        String rest = lines.getFirst().substring(lines.getFirst().indexOf(label) + label.length());
        int end = labels.stream().filter(other -> !other.equals(label)).mapToInt(rest::indexOf).filter(at -> at >= 0)
                .min().orElse(rest.length());
        String list = rest.substring(0, end);
        java.util.Set<String> scripts = Pattern.compile("deploy/[a-z0-9/-]+\\.sh").matcher(list).results()
                .map(MatchResult::group).collect(Collectors.toCollection(java.util.TreeSet::new));
        return entry(scripts, list);
    }

    @Test
    void whatAnAgentMayRunOnTheClusterIsThreeListsAndEveryScriptThatReachesAClusterIsInExactlyOne() throws IOException {
        // The scripts that reach a cluster through KUBECONFIG: all of them but the library and the local run, which makes
        // a k3d cluster of its own. Each is in exactly one list.
        List<String> reaching = new ArrayList<>();
        for (String script : scriptsUnder(Path.of("deploy"))) {
            if (code(read(Path.of(script))).contains("require_kubeconfig") && !script.endsWith("/run.sh")) {
                reaching.add(script);
            }
        }
        List<String> all = new ArrayList<>(AGENT_READS);
        all.addAll(AGENT_APPROVED);
        all.addAll(AGENT_NEVER);
        assertThat(all).doesNotHaveDuplicates();
        assertThat(reaching).containsExactlyInAnyOrderElementsOf(all);
        // A read changes nothing: the reads' scripts run kubectl get alone.
        Pattern verb = Pattern.compile("(?:^|[$(|;&]\\s*)kubectl\\s+(?:-n\\s+\\S+\\s+)?([a-z-]+)");
        for (String script : AGENT_READS) {
            assertThat(code(read(Path.of(script))).stream().flatMap(line -> verb.matcher(line).results())
                    .map(found -> found.group(1)).distinct().toList()).as(script).containsExactly("get");
        }

        // The runbook's step 12.2 and AGENTS.md name the same three lists.
        String runbook = read(RUNBOOK);
        String step = runbook.substring(runbook.indexOf("### 12.2 "), runbook.indexOf("\n## Never"));
        String agents = read(Path.of("AGENTS.md"));
        for (Map.Entry<String, String> text : Map.of("the runbook's step 12.2", step, "AGENTS.md", agents).entrySet()) {
            String owner = text.getKey().equals("AGENTS.md") ? "the owner" : "you";
            List<String> labels = List.of("Reads an agent may run on the real cluster:",
                    "Changes an agent may run only when " + owner + " approved that very command:", "Never by an agent:");
            Map.Entry<java.util.Set<String>, String> reads = listAfter(text.getValue(), labels.get(0), labels);
            Map.Entry<java.util.Set<String>, String> approved = listAfter(text.getValue(), labels.get(1), labels);
            Map.Entry<java.util.Set<String>, String> never = listAfter(text.getValue(), labels.get(2), labels);
            assertThat(reads.getKey()).as(text.getKey()).containsExactlyInAnyOrderElementsOf(AGENT_READS);
            assertThat(approved.getKey()).as(text.getKey()).containsExactlyInAnyOrderElementsOf(AGENT_APPROVED);
            assertThat(never.getKey()).as(text.getKey()).containsExactlyInAnyOrderElementsOf(AGENT_NEVER);
            assertThat(reads.getValue()).as(text.getKey()).contains("`kubectl get`", "`kubectl describe`",
                    "`kubectl top`", "`kubectl logs`", "of anything but a Secret");
            assertThat(never.getValue()).as(text.getKey()).contains("`terraform plan`", "`apply`", "`destroy`",
                    "`import`", "`hcloud`", "`kubectl delete`", "`kubectl patch`",
                    "`kubectl exec`", "`kubectl edit`", "`kubectl apply`", "`crictl`", "`ctr`", "the Hetzner token",
                    "`deploy/k8s/secrets.env`", "a Secret", "the Terraform state", "the k3s tokens");
        }
    }

    @Test
    void theClusterCheckWantsTheK3sVersionTheLocalRunProves() throws IOException {
        // The server's own pin is witnyx/infra's (spec section 5.3), whose tests check it against this one (plan M2).
        String version = code(read(CLUSTER_CHECK)).stream().filter(line -> line.startsWith("K3S_VERSION="))
                .findFirst().orElseThrow().substring("K3S_VERSION=".length());
        assertThat(version).matches("v[0-9]+\\.[0-9]+\\.[0-9]+\\+k3s[0-9]+");
        assertThat(code(read(local("run.sh")))).contains("K3S_IMAGE=rancher/k3s:" + version.replace('+', '-'));
        assertThat(CHECKS).contains("every kubelet is " + version);
    }
}
