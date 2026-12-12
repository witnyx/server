package com.witnyx.cloud;

import org.junit.jupiter.api.Test;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.FileSystemResource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What the repository shows once it is public (plan M9d): the server sends nothing to a Witnyx host, and what it
 * names itself is its own repository. Files are read relative to the repository root, as
 * {@code DeploymentFilesTest} does.
 */
class PublicTreeTest {

    /** The SHA-256 of witnyx/witnyx's LICENSE, the Apache License 2.0's text: the server's LICENSE is the same file. */
    private static final String LICENSE_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30";

    /** The one Witnyx address in shipped code: the report's schema identifier, never requested. */
    private static final String REPORT_SCHEMA = "https://witnyx.dev/schemas/report/v1.json";

    /**
     * Words of the hosted service's business plan and of the private research repository. Its business sections moved
     * there before this repository became public (plan M9d), so no tracked file names one. The euro sign is a number,
     * as {@code SourceHygieneTest} asks.
     */
    static final List<String> BUSINESS_WORDS = List.of("witnyx/research", "research/0", "program/plans",
            "program/specs", "Paddle", "AtlasOne", "Nexusphere", Character.toString(0x20AC) + "149",
            Character.toString(0x20AC) + "349", "closed source", "Closed source", "CTO call", "kill check", "gmx.com",
            "trademark search", "IP check");

    /**
     * The files that keep their words: the history, which names the archived source; this test, which lists them; and
     * the demo's recorded upstream advisories, which are never edited.
     */
    private static final List<String> KEEP_THEIR_WORDS = List.of("docs/HISTORY.md",
            "src/test/java/com/witnyx/cloud/PublicTreeTest.java", "src/main/resources/demo/feeds/bodies/");

    /** The banner each runbook carries right after its title, for its plan. */
    private static String historyBanner(String plan) {
        return "> History: this runbook is how the hosted service at witnyx.dev was planned to run (plan " + plan
                + "). It is not the guide for your own server: see [docs/self-host.md](../self-host.md). Its commands,"
                + " names and counts are as of that plan; the code and its tests are the reference.";
    }

    @Test
    void theServerSendsNothingToAWitnyxHost() throws IOException {
        for (Path root : List.of(Path.of("src/main"), Path.of("web/src"))) {
            try (Stream<Path> files = Files.walk(root)) {
                for (Path file : files.filter(Files::isRegularFile)
                        .filter(path -> !path.startsWith("web/src/test")).toList()) {
                    String text;
                    try {
                        text = Files.readString(file, StandardCharsets.UTF_8);
                    } catch (java.nio.charset.CharacterCodingException binary) {
                        continue;
                    }
                    assertThat(text.replace(REPORT_SCHEMA, "")).as(file.toString()).doesNotContain("witnyx.dev");
                }
            }
        }
    }

    @Test
    void theArchiverNamesTheServerAndItsRepository() throws IOException {
        PropertySource<?> shipped = new YamlPropertySourceLoader()
                .load("main", new FileSystemResource("src/main/resources/application.yml")).get(0);

        assertThat(shipped.getProperty("witnyx.archiver.user-agent"))
                .isEqualTo("witnyx-server (+https://github.com/witnyx/server)");
    }

    /**
     * The repository is Apache-2.0 (plan M9d): LICENSE is witnyx/witnyx's, byte for byte, and pom.xml names the server,
     * which the SBOM shows, with no word of closed source. The jar's file name stays (Decision 8).
     */
    @Test
    void theLicenceIsApache2AndThePomNamesTheServer() throws IOException, NoSuchAlgorithmException {
        byte[] licence = Files.readAllBytes(Path.of("LICENSE"));
        assertThat(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(licence)))
                .isEqualTo(LICENSE_SHA256);

        String pom = Files.readString(Path.of("pom.xml"), StandardCharsets.UTF_8);
        assertThat(pom).contains("<artifactId>witnyx-server</artifactId>")
                .contains("<name>witnyx-server</name>")
                .contains("<description>Witnyx server: an append-only record of deploys, what was known about their"
                        + " components, and when</description>")
                .contains("<finalName>witnyx-cloud</finalName>")
                .doesNotContainIgnoringCase("closed source");
    }

    @Test
    void noFileLinksPrivateResearchOrNamesBusinessTerms() throws IOException, InterruptedException {
        List<String> found = new ArrayList<>();
        for (String path : trackedFiles()) {
            Path file = Path.of(path);
            if (KEEP_THEIR_WORDS.stream().anyMatch(path::startsWith) || Files.isSymbolicLink(file)
                    || !Files.isRegularFile(file)) {
                continue;
            }
            byte[] bytes = Files.readAllBytes(file);
            if (new String(Arrays.copyOf(bytes, Math.min(bytes.length, 8192)), StandardCharsets.ISO_8859_1)
                    .indexOf(0) >= 0) {
                continue;
            }
            String text = new String(bytes, StandardCharsets.UTF_8);
            for (String word : BUSINESS_WORDS) {
                if (text.contains(word)) {
                    found.add(path + ": " + word);
                }
            }
        }
        assertThat(found).as("moved to the private research repository (plan M9d), or reworded").isEmpty();
    }

    @Test
    void everyRunbookSaysItIsHistory() throws IOException {
        List<Path> runbooks;
        try (Stream<Path> files = Files.list(Path.of("docs", "ops"))) {
            runbooks = files.filter(file -> file.getFileName().toString().endsWith("-runbook.md")).sorted().toList();
        }
        assertThat(runbooks).extracting(file -> file.getFileName().toString()).contains("c1-runbook.md",
                "c5b2-runbook.md", "k8s-runbook.md", "sign-up-runbook.md");
        Pattern title = Pattern.compile("# Runbook: .+ \\(plan (\\w+)\\)");
        for (Path runbook : runbooks) {
            List<String> lines = Files.readAllLines(runbook, StandardCharsets.UTF_8);
            Matcher plan = title.matcher(lines.getFirst());
            assertThat(plan.matches()).as("%s: the title names its plan", runbook).isTrue();
            assertThat(lines.subList(1, 3)).as("%s: the banner right after the title", runbook)
                    .containsExactly("", historyBanner(plan.group(1)));
        }
        assertThat(Files.readString(Path.of("docs", "ops", "README.md"), StandardCharsets.UTF_8))
                .contains("not supported for self-hosting").contains("](../self-host.md)");
        assertThat(Files.readString(Path.of("deploy", "k8s", "README.md"), StandardCharsets.UTF_8))
                .contains("How witnyx.dev planned to run it; not supported for self-hosting.")
                .contains("](../../docs/ops/k8s-runbook.md)");
    }

    /** SECURITY.md sends a report to private reporting, and says what the project does not answer for. */
    @Test
    void securityPolicyNamesPrivateReportingAndTheScope() throws IOException {
        String policy = Files.readString(Path.of("SECURITY.md"), StandardCharsets.UTF_8);

        assertThat(policy).contains("Report a vulnerability").contains("security@witnyx.dev")
                .contains("https://github.com/witnyx/server/security/advisories/new")
                .contains("instance run by someone else");
        assertThat(policy).as("no promised response time").doesNotContainPattern("\\d+ (day|hour|working)");
    }

    /** CONTRIBUTING.md asks for an issue first and tests, and promises no response time. */
    @Test
    void contributingPromisesNoResponseTime() throws IOException {
        String contributing = Files.readString(Path.of("CONTRIBUTING.md"), StandardCharsets.UTF_8);

        assertThat(contributing).contains("AGENTS.md").contains("SECURITY.md");
        assertThat(contributing).doesNotContainPattern("\\d ?(day|hour)");
    }

    /**
     * Dependabot watches every kind of file that names a version, weekly, with the web app's 14-day cooldown, and
     * leaves PostgreSQL's major versions to the owner: one needs every server's data upgraded.
     */
    @Test
    void dependabotWatchesEveryEcosystem() throws IOException {
        PropertySource<?> config = new YamlPropertySourceLoader()
                .load("dependabot", new FileSystemResource(".github/dependabot.yml")).get(0);
        assertThat(config.getProperty("version")).isEqualTo(2);
        List<String> ecosystems = List.of("maven", "github-actions", "docker", "docker-compose", "npm");
        for (int i = 0; i < ecosystems.size(); i++) {
            String at = "updates[" + i + "].";
            String ecosystem = ecosystems.get(i);
            assertThat(config.getProperty(at + "package-ecosystem")).as(at).isEqualTo(ecosystem);
            assertThat(config.getProperty(at + "directory")).as(ecosystem + " directory")
                    .isEqualTo(ecosystem.equals("npm") ? "/web" : "/");
            assertThat(config.getProperty(at + "schedule.interval")).as(ecosystem + " interval").isEqualTo("weekly");
            assertThat(config.getProperty(at + "open-pull-requests-limit")).as(ecosystem + " limit").isEqualTo(3);
            assertThat(String.valueOf(config.getProperty(at + "commit-message.prefix"))).as(ecosystem + " prefix")
                    .isIn("build", "ci");
        }
        assertThat(config.getProperty("updates[4].cooldown.default-days")).isEqualTo(14);
        assertThat(config.getProperty("updates[5].package-ecosystem")).as("no other ecosystem").isNull();
        assertThat(config.getProperty("updates[3].ignore[0].dependency-name")).isEqualTo("postgres");
        assertThat(config.getProperty("updates[3].ignore[0].update-types[0]")).isEqualTo("version-update:semver-major");
        assertThat(config.getProperty("updates[3].ignore[0].update-types[1]")).as("only the major versions").isNull();
        assertThat(config.getProperty("updates[3].ignore[1].dependency-name")).as("nothing else ignored").isNull();
    }

    /** The one issue form asks for the version and the log lines, and blank issues are off. */
    @Test
    void theIssueFormAsksForTheVersionAndTheLogs() throws IOException {
        PropertySource<?> form = new YamlPropertySourceLoader()
                .load("bug", new FileSystemResource(".github/ISSUE_TEMPLATE/bug.yml")).get(0);
        List<String> required = new ArrayList<>();
        for (int i = 0; form.getProperty("body[" + i + "].type") != null; i++) {
            if (Boolean.TRUE.equals(form.getProperty("body[" + i + "].validations.required"))) {
                required.add(String.valueOf(form.getProperty("body[" + i + "].id")));
            }
        }
        assertThat(required).contains("version", "logs");
        assertThat(String.valueOf(form.getProperty("body[3].attributes.description")))
                .contains("Remove keys, tokens and passwords");

        PropertySource<?> config = new YamlPropertySourceLoader()
                .load("config", new FileSystemResource(".github/ISSUE_TEMPLATE/config.yml")).get(0);
        assertThat(config.getProperty("blank_issues_enabled")).isEqualTo(false);
        assertThat(config.getProperty("contact_links[0].url"))
                .isEqualTo("https://github.com/witnyx/server/security/advisories/new");
    }

    private static List<String> trackedFiles() throws IOException, InterruptedException {
        Process git = new ProcessBuilder("git", "ls-files", "-z")
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        byte[] out = git.getInputStream().readAllBytes();
        assertThat(git.waitFor()).as("git ls-files").isZero();
        List<String> tracked = Arrays.stream(new String(out, StandardCharsets.UTF_8).split(Character.toString(0)))
                .filter(path -> !path.isEmpty()).toList();
        // A folder whose files are not added yet, as on Launch C day between the archive and the commit, lists none.
        assertThat(tracked).as("the tracked files").contains("README.md", "LICENSE");
        return tracked;
    }
}
