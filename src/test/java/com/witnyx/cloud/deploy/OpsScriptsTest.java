package com.witnyx.cloud.deploy;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The ops image of plan K1 (rulings R8 and R13): the runbooks' nightly backup and three daily checks, ported to run in
 * a CronJob. Each script keeps its runbook's script line for line, except the lines ruling R8 replaces: the commands
 * that ran through Docker on the host now reach the database over the network as its owner, the backup's destination
 * and key come from the Secret backup-target, the checks' settings come from the environment with the runbooks'
 * defaults, and the ledger and radar checks read the app's log through the Kubernetes API. The image adds only rsync,
 * the SSH client and curl to the database's pinned image. This test reads the files and runs no container; Task 2 of
 * the plan runs the scripts for real.
 */
class OpsScriptsTest {

    private static final Path OPS = Path.of("deploy/k8s/ops");
    private static final List<String> SCRIPTS =
            List.of("backup.sh", "freshness.sh", "ledger-check.sh", "radar-check.sh");
    /** The database's image, pinned by its index digest (plan K1, Global Constraints). */
    private static final String POSTGRES_IMAGE =
            "postgres:18-alpine@sha256:b6972e1115a4ff8eba5d7f7d19184926d1e16d7d1136ae1e1a7ebf286da0f015";
    /** How every script reaches the database (ruling R8): over the network, as the owner, PGPASSWORD from db-owner. */
    private static final String PSQL =
            "psql -h \"${PGHOST:-db}\" -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c ";
    private static final String SERVICE_ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount";
    /** The app's log through the Kubernetes API (ruling R13): the token on curl's standard input, the mounted CA. */
    private static final String LOG_READ = "printf 'Authorization: Bearer %s\\n' \"$(cat \"$SA/token\")\""
            + " | curl --fail --silent --show-error --cacert \"$SA/ca.crt\" -H @-"
            + " \"https://kubernetes.default.svc/api/v1/namespaces/$(cat \"$SA/namespace\")"
            + "/pods/app-0/log?container=app&sinceSeconds=";

    private static String read(Path path) throws IOException {
        return Files.readString(path, StandardCharsets.UTF_8);
    }

    private static String script(String name) throws IOException {
        return read(OPS.resolve(name));
    }

    /**
     * The lines of the script that the runbook writes to /opt/witnyx/NAME on the host: its here-document. The
     * radar check's port is named radar-check.sh; on the host it was c3-check.sh.
     */
    private static List<String> runbookScript(String runbook, String name) throws IOException {
        List<String> lines = read(Path.of(runbook)).lines().toList();
        String host = name.equals("radar-check.sh") ? "c3-check.sh" : name;
        String start = "ssh root@SERVER 'cat > /opt/witnyx/" + host + " && chmod 700 /opt/witnyx/" + host
                + "' <<'EOF'";
        assertThat(lines).as("%s writes %s once", runbook, name).containsOnlyOnce(start);
        int first = lines.indexOf(start) + 1;
        int end = first + lines.subList(first, lines.size()).indexOf("EOF");
        assertThat(end).as("the end of %s in %s", name, runbook).isGreaterThan(first);
        return lines.subList(first, end);
    }

    /**
     * Whether ruling R8 replaces this line of a runbook's script: it runs Docker or names the host's folder
     * /opt/witnyx (the radar check's two log reads among them), it is one of the backup's two destination lines,
     * or it sets a check's setting, which now comes from the environment.
     */
    private static boolean replacedByThePort(String line) {
        return line.contains("docker") || line.contains("/opt/witnyx")
                || line.matches("(DEST|DEST_SSH|SOURCES|ANCHORS_EXPECTED|DAILY_SOURCES|ALERTS|MAX_ATTEMPTS|PRODUCTION)"
                        + "=.*");
    }

    /** The lines of a script that are not comments. */
    private static List<String> code(String script) {
        return script.lines().filter(line -> !line.strip().startsWith("#")).toList();
    }

    @Test
    void theBackupCountsWithExactlyTheC2RunbooksQuery() throws IOException {
        List<String> query = script("backup.sh").lines().filter(line -> line.startsWith("COUNTS=")).toList();
        List<String> runbook = runbookScript("docs/ops/c2-runbook.md", "backup.sh").stream()
                .filter(line -> line.startsWith("COUNTS=")).toList();

        assertThat(runbook).hasSize(1);
        assertThat(query).containsExactlyElementsOf(runbook);
    }

    @Test
    void eachScriptKeepsEveryLineOfItsRunbookScriptThatRulingR8DoesNotReplace() throws IOException {
        assertKeepsTheRunbooksLines("docs/ops/c2-runbook.md", "backup.sh", 6);
        assertKeepsTheRunbooksLines("docs/ops/c1-runbook.md", "freshness.sh", 4);
        assertKeepsTheRunbooksLines("docs/ops/c2-runbook.md", "ledger-check.sh", 4);
        assertKeepsTheRunbooksLines("docs/ops/c3-runbook.md", "radar-check.sh", 7);
    }

    /** The runbook's lines that the port keeps are in the port word for word and in the same order. */
    private static void assertKeepsTheRunbooksLines(String runbook, String name, int replaced) throws IOException {
        List<String> original = runbookScript(runbook, name);
        List<String> port = script(name).lines().toList();

        assertThat(original.stream().filter(OpsScriptsTest::replacedByThePort).toList())
                .as("the lines of %s's %s that ruling R8 replaces", runbook, name).hasSize(replaced)
                .noneMatch(port::contains);
        int next = 0;
        for (String line : original.stream().filter(line -> !replacedByThePort(line)).toList()) {
            int found = port.subList(next, port.size()).indexOf(line);
            assertThat(found).as("%s keeps, after its line %d, the runbook's line: %s", name, next, line)
                    .isNotNegative();
            next += found + 1;
        }
    }

    @Test
    void eachScriptKeepsEveryFailedLineOfItsRunbookScript() throws IOException {
        assertKeepsTheRunbooksFailedLines("docs/ops/c2-runbook.md", "backup.sh", 1);
        assertKeepsTheRunbooksFailedLines("docs/ops/c1-runbook.md", "freshness.sh", 4);
        assertKeepsTheRunbooksFailedLines("docs/ops/c2-runbook.md", "ledger-check.sh", 8);
        assertKeepsTheRunbooksFailedLines("docs/ops/c3-runbook.md", "radar-check.sh", 14);
    }

    private static void assertKeepsTheRunbooksFailedLines(String runbook, String name, int count) throws IOException {
        List<String> failed = runbookScript(runbook, name).stream()
                .filter(line -> line.contains(": FAILED: ")).toList();

        assertThat(failed).as("the FAILED lines of %s's %s", runbook, name).hasSize(count);
        assertThat(script(name).lines().toList()).as(name).containsAll(failed);
    }

    @Test
    void eachCheckRunsTheSqlOfItsRunbookScriptWordForWord() throws IOException {
        assertRunsTheRunbooksSql("docs/ops/c1-runbook.md", "freshness.sh", 2);
        assertRunsTheRunbooksSql("docs/ops/c2-runbook.md", "ledger-check.sh", 4);
        assertRunsTheRunbooksSql("docs/ops/c3-runbook.md", "radar-check.sh", 8);
    }

    /** Every line of the runbook's script that runs a query is in the port unchanged, and the port runs no other. */
    private static void assertRunsTheRunbooksSql(String runbook, String name, int count) throws IOException {
        List<String> queries = runbookScript(runbook, name).stream().filter(line -> line.contains("sql \"")).toList();

        assertThat(queries).as("the queries of %s's %s", runbook, name).hasSize(count);
        assertThat(script(name).lines().filter(line -> line.contains("sql \"")).toList()).as(name)
                .containsExactlyElementsOf(queries);
    }

    @Test
    void theScriptsReachTheDatabaseOverTheNetworkAsTheOwnerAndNeverHandleItsPassword() throws IOException {
        assertThat(script("backup.sh"))
                .contains("counts() {\n    " + PSQL + "\"$COUNTS\"\n}\n")
                .contains("\n    pg_dump -h \"${PGHOST:-db}\" -U witnyx_owner -d witnyx -Fc"
                        + " > \"$OUT.dump\"\n");
        assertThat(script("freshness.sh")).contains("sql() {\n    " + PSQL + "\"$1\"\n}\n");
        assertThat(script("ledger-check.sh")).contains("sql() {\n    " + PSQL + "\"$1\"\n}\n");
        assertThat(script("radar-check.sh")).contains("sql() {\n    " + PSQL + "\"$1\"\n}\n");
        for (String name : SCRIPTS) {
            // libpq reads PGPASSWORD itself: no line but the header's comment names it, so none can print it.
            assertThat(code(script(name))).as(name).noneMatch(line -> line.contains("PGPASSWORD"))
                    .noneMatch(line -> line.contains("psql") && !line.contains(PSQL))
                    .noneMatch(line -> line.contains("--password") || line.matches(".*\\s-W(\\s.*)?"));
        }
    }

    @Test
    void theChecksTakeTheirSettingsFromTheEnvironmentWithTheRunbooksDefaults() throws IOException {
        assertSettingFromTheEnvironment("docs/ops/c1-runbook.md", "freshness.sh", "SOURCES");
        assertSettingFromTheEnvironment("docs/ops/c1-runbook.md", "freshness.sh", "ANCHORS_EXPECTED");
        assertSettingFromTheEnvironment("docs/ops/c2-runbook.md", "ledger-check.sh", "DAILY_SOURCES");
        assertSettingFromTheEnvironment("docs/ops/c3-runbook.md", "radar-check.sh", "ALERTS");
        assertSettingFromTheEnvironment("docs/ops/c3-runbook.md", "radar-check.sh", "MAX_ATTEMPTS");
        assertSettingFromTheEnvironment("docs/ops/c3-runbook.md", "radar-check.sh", "PRODUCTION");
        assertThat(script("freshness.sh")).contains("\nSOURCES=${SOURCES:-\"enisa-kev cisa-kev\"}\n")
                .contains("\nANCHORS_EXPECTED=${ANCHORS_EXPECTED:-no}\n");
        assertThat(script("ledger-check.sh")).contains("\nDAILY_SOURCES=${DAILY_SOURCES:-\"kev-history\"}\n");
        assertThat(script("radar-check.sh")).contains("\nALERTS=${ALERTS:-off}\n")
                .contains("\nMAX_ATTEMPTS=${MAX_ATTEMPTS:-24}\n")
                .contains("\nPRODUCTION=${PRODUCTION:-\"'production'\"}\n");
    }

    /** The runbook's {@code NAME=value} becomes {@code NAME=${NAME:-value}}: the environment's value, else the same. */
    private static void assertSettingFromTheEnvironment(String runbook, String name, String setting)
            throws IOException {
        List<String> assignments = runbookScript(runbook, name).stream()
                .filter(line -> line.startsWith(setting + "=")).toList();
        assertThat(assignments).as("%s's %s sets %s", runbook, name, setting).hasSize(1);
        String value = assignments.getFirst().substring(setting.length() + 1);

        assertThat(script(name).lines().filter(line -> line.startsWith(setting + "=")).toList())
                .containsExactly(setting + "=${" + setting + ":-" + value + "}");
    }

    @Test
    void theBackupSendsWithTheMountedKeyAndOnlyToTheStorageWhoseHostKeyItHolds() throws IOException {
        String backup = script("backup.sh");

        assertThat(backup).contains("\nDEST=$BACKUP_DESTINATION\n")
                .contains("\nDEST_SSH=\"ssh -p $BACKUP_PORT -i /etc/witnyx-backup/id_ed25519"
                        + " -o UserKnownHostsFile=/etc/witnyx-backup/known_hosts -o StrictHostKeyChecking=yes\"\n")
                .contains("\nrsync -a -e \"$DEST_SSH\" \"$OUT.dump\" \"$OUT.counts\" \"$DEST:witnyx/db/\"\n")
                .contains("\nrsync -a --ignore-existing -e \"$DEST_SSH\" /artefacts/sha256/"
                        + " \"$DEST:witnyx/artefacts/sha256/\"\n")
                .contains("\nOUT=/var/backups/witnyx/witnyx-$STAMP\n")
                .contains("\nfind /var/backups/witnyx -name 'witnyx-*' -mmin +10020 -delete\n")
                .doesNotContain("accept-new").doesNotContain("StrictHostKeyChecking=no");
        // Both values are checked before they reach the command line, and neither is printed.
        assertThat(backup)
                .contains("\n    *) echo \"backup: FAILED: BACKUP_DESTINATION must be the storage's user@host\";"
                        + " exit 1 ;;\n")
                .contains("\n    \"\" | *[!0-9]*) echo \"backup: FAILED: BACKUP_PORT must be the storage's SSH port\";"
                        + " exit 1 ;;\n");
        assertThat(code(backup)).noneMatch(line -> line.contains("echo") && line.contains("$BACKUP_"));
    }

    @Test
    void theLedgerCheckReadsTheAppsLogThroughTheKubernetesApiWithTheTokenOffTheProcessList() throws IOException {
        String check = script("ledger-check.sh");

        assertThat(check).contains("\nSA=" + SERVICE_ACCOUNT + "\n")
                .contains("\nlog=$(" + LOG_READ + "86400\") \\\n"
                        + "    || { echo \"ledger: FAILED: cannot read the app's log through the Kubernetes API\";"
                        + " exit 1; }\n")
                .contains("\n    || { echo \"ledger: FAILED: no service account token in $SA, so the app's log"
                        + " cannot be read\"; exit 1; }\n")
                .doesNotContain("-H \"Authorization").doesNotContain("--insecure").doesNotContain(" -k ");

        // The same ERROR lines as the runbook's step 5, now from the API's answer.
        Matcher runbookGrep = Pattern.compile("grep -E '([^']+)'").matcher(String.join("\n",
                runbookScript("docs/ops/c2-runbook.md", "ledger-check.sh")));
        assertThat(runbookGrep.find()).isTrue();
        assertThat(check).contains("\nerrors=$(printf '%s\\n' \"$log\" | grep -E '" + runbookGrep.group(1)
                + "' || true)\n");
    }

    @Test
    void theRadarCheckReadsTheAppsLogOfTwoHoursAndOfADayAsTheLedgerCheckDoes() throws IOException {
        String check = script("radar-check.sh");

        assertThat(check).contains("\nSA=" + SERVICE_ACCOUNT + "\n")
                .contains("\napp_log() {\n    " + LOG_READ + "$1\"\n}\n")
                .contains("\n    || { echo \"radar: FAILED: no service account token in $SA, so the app's log"
                        + " cannot be read\"; exit 1; }\n")
                .contains("\nlog=$(app_log 7200) || { echo \"radar: FAILED: cannot read the app's log through the"
                        + " Kubernetes API\"; exit 1; }\n")
                .contains("\nlogs=$(app_log 86400) || { echo \"radar: FAILED: cannot read the app's log through the"
                        + " Kubernetes API\"; exit 1; }\n")
                .doesNotContain("-H \"Authorization").doesNotContain("--insecure").doesNotContain(" -k ");
        assertThat(Pattern.compile("app_log ").matcher(check).results().count()).isEqualTo(2);

        // Step 2 counts the runbook's summary lines in the two hours' log; step 6 reads the day's log as it did.
        Matcher runbookSummary = Pattern.compile("(?m)--since 2h .* \\| (grep -c -E '[^']+' \\|\\| true)\\)$")
                .matcher(String.join("\n", runbookScript("docs/ops/c3-runbook.md", "radar-check.sh")));
        assertThat(runbookSummary.find()).isTrue();
        assertThat(check).contains("\nran=$(printf '%s\\n' \"$log\" | " + runbookSummary.group(1) + ")\n");
    }

    @Test
    void everyScriptIsAnExecutablePosixScriptThatNamesNeitherDockerNorCompose() throws IOException {
        for (String name : SCRIPTS) {
            String script = script(name);
            assertThat(Files.isExecutable(OPS.resolve(name))).as("%s is executable", name).isTrue();
            assertThat(script).as(name).startsWith("#!/bin/sh\n").contains("\nset -eu\n")
                    .doesNotContainIgnoringCase("docker").doesNotContainIgnoringCase("compose")
                    .doesNotContain("bash").doesNotContain("/opt/witnyx").doesNotContain("pipefail");
        }
    }

    @Test
    void theOpsImageAddsOnlyRsyncTheSshClientAndCurlToTheDatabasesPinnedImageAndStartsNothing() throws IOException {
        List<String> composeImages = read(Path.of("compose.yaml")).lines().map(String::strip)
                .filter(line -> line.startsWith("image: postgres:")).toList();
        assertThat(composeImages).containsExactly("image: " + POSTGRES_IMAGE);

        List<String> instructions = code(read(OPS.resolve("Dockerfile"))).stream().filter(line -> !line.isBlank())
                .toList();
        assertThat(instructions).containsExactly(
                "FROM " + POSTGRES_IMAGE,
                "RUN apk add --no-cache rsync openssh-client curl",
                "COPY --chmod=0555 backup.sh freshness.sh ledger-check.sh radar-check.sh /usr/local/bin/",
                "USER 70:70",
                "ENTRYPOINT []",
                "CMD [\"/bin/sh\", \"-c\", \"echo 'witnyx-ops: FAILED: no command; run /usr/local/bin/backup.sh,"
                        + " freshness.sh, ledger-check.sh or radar-check.sh' >&2; exit 1\"]");
    }
}
