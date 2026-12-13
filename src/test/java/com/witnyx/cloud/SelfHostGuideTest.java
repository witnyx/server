package com.witnyx.cloud;

import com.witnyx.cloud.alert.AlertProperties;
import com.witnyx.cloud.alert.MailSettingsCheck;
import com.witnyx.cloud.anchor.AnchorProperties;
import com.witnyx.cloud.web.WebProperties;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.ClassPathResource;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.witnyx.cloud.DocumentChecks.assertTheCodeWritesEach;
import static com.witnyx.cloud.DocumentChecks.quotedLines;
import static com.witnyx.cloud.DocumentChecks.read;
import static com.witnyx.cloud.DocumentChecks.section;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The self-host guide, {@code docs/self-host.md}, and the README (plan M9d, Task 7): the guide explains exactly the
 * settings Compose requires and every one {@code deploy/env.example} has, quotes only log lines the code writes,
 * backs up every table the migrations create, says what 0.2.0 lacks and which addresses an upload takes, and gives
 * the trust-store lines that were tried, and settings snippets that make a file the app reads; no public file makes
 * a claim or names the hosted service's host.
 */
class SelfHostGuideTest {

    private static final String GUIDE = "docs/self-host.md";

    /** Decision 5's five lines, as a fresh install logs them at start (the NVD line with the shipped PT6.5S). */
    private static final List<String> START_LINES = List.of(
            "web: off (witnyx.web.enabled is false); every address but the upload, the acknowledge links and the "
                    + "health check answers 404",
            "alerts: off (witnyx.alerts.enabled is false); no alert email goes out",
            "anchor: no primary timestamp provider configured",
            "ledger: no GitHub token (WITNYX_GITHUB_TOKEN); the history imports stay under GitHub's 60 requests an "
                    + "hour and take days",
            "ledger: no NVD API key (WITNYX_NVD_API_KEY); NVD is asked once every 6.5 seconds");

    @Test
    void theRequiredSettingsAreTheOnesComposeRequires() throws IOException {
        Set<String> required = new TreeSet<>();
        Pattern.compile("\\$\\{([A-Z][A-Z0-9_]*):\\?").matcher(read("compose.yaml")).results()
                .forEach(result -> required.add(result.group(1)));
        assertThat(required).hasSize(5);

        Set<String> listed = new TreeSet<>();
        Pattern.compile("(?m)^\\| `([A-Z][A-Z0-9_]*)` \\|")
                .matcher(section(read(GUIDE), "### Required", "### Optional")).results()
                .forEach(result -> listed.add(result.group(1)));
        assertThat(listed).isEqualTo(required);
    }

    @Test
    void everySettingOfTheEnvExampleIsExplained() throws IOException {
        List<String> names = new ArrayList<>(Pattern.compile("(?m)^([A-Z][A-Z0-9_]*)=")
                .matcher(read("deploy/env.example")).results().map(result -> result.group(1)).toList());
        assertThat(names).hasSizeGreaterThanOrEqualTo(14).contains("APP_VERSION", "COMPOSE_PROFILES");
        names.add("WITNYX_IMAGE");

        String settings = section(read(GUIDE), "## The settings", "## ");
        assertThat(names).allSatisfy(name -> assertThat(settings).contains("`" + name + "`"));
    }

    @Test
    void bothNewSettingsAreNamedWithTheirFile() throws IOException {
        assertThat(section(read(GUIDE), "## The settings", "## ")).contains("`witnyx.web.operator-contact`")
                .contains("`witnyx.signup.notify-to`").contains("`deploy/config/application.yml`");
    }

    /**
     * The guide's list of log lines holds Decision 5's five, the two lines of each advisory version GitHub's history
     * lacks, and the line of an advisory listing that stopped; each is one that the code writes.
     */
    @Test
    void everyLogLineTheGuideQuotesIsOneTheCodeWrites() throws IOException {
        List<String> lines = quotedLines(section(read(GUIDE), "## The log lines you will see", "## "));
        assertThat(lines).hasSizeGreaterThanOrEqualTo(9).containsAll(START_LINES)
                .contains("ledger: ghsa-history item <item> attempt 1 of <n> failed (<reason>)")
                .contains("ledger: ghsa-history item <item> failed after 1 attempt(s) (<reason>)")
                .contains("ledger: ghsa-history stopped listing (<reason>); the next run resumes");

        assertTheCodeWritesEach(lines);
    }

    @Test
    void theGuideSaysWhat020Lacks() throws IOException {
        assertThat(section(read(GUIDE), "## Known limits in 0.2.0", "## ")).contains("tenant deletion")
                .contains("per-address limits").contains("one app instance")
                .contains("stays until the database is dropped").contains("your own limits in front");
    }

    /** The lines Task 7 Step 4 tried with the JAR, the native binary and the image, against a private CA. */
    @Test
    void theGuideGivesTheTestedTrustStoreLines() throws IOException {
        assertThat(section(read(GUIDE), "## Your own CA", "## ")).contains("keytool -importcert")
                .contains("-Djavax.net.ssl.trustStore=").contains("-Djavax.net.ssl.trustStorePassword=");
    }

    /** Each counts query of the guide's backup and restore drill counts exactly the tables the migrations create. */
    @Test
    void theBackupCountsTheTablesTheMigrationsCreate() throws IOException {
        Set<String> created = new TreeSet<>();
        try (var migrations = Files.newDirectoryStream(Path.of("src/main/resources/db/migration"), "V*.sql")) {
            for (Path migration : migrations) {
                Pattern.compile("(?mi)^\\s*CREATE TABLE\\s+(?:IF NOT EXISTS\\s+)?(\\w+)")
                        .matcher(Files.readString(migration, StandardCharsets.UTF_8)).results()
                        .forEach(result -> created.add(result.group(1)));
            }
        }
        assertThat(created).hasSize(21);

        List<String> queries = read(GUIDE).lines().filter(line -> line.startsWith("COUNTS=\"SELECT")).toList();
        assertThat(queries).as("the guide's counts queries").hasSizeGreaterThanOrEqualTo(2);
        for (String query : queries) {
            Set<String> counted = new TreeSet<>();
            Pattern.compile("count\\(\\*\\) FROM (\\w+)").matcher(query).results()
                    .forEach(result -> counted.add(result.group(1)));
            assertThat(counted).as("the tables a counts query of the guide counts").isEqualTo(created);
        }
    }

    /**
     * No public-facing file (the guide, the README, SECURITY.md, CONTRIBUTING.md and each release's notes) claims
     * compliance or a guarantee, or names the hosted service's address, {@code app.witnyx.dev}. "certificate" in its
     * TLS sense is the one word of the family certif… allowed (plan M9a's rule).
     */
    @Test
    void thePublicFilesMakeNoClaimAndNameNoAppHost() throws IOException {
        List<String> files = new ArrayList<>(List.of(GUIDE, "README.md", "SECURITY.md", "CONTRIBUTING.md"));
        try (var notes = Files.newDirectoryStream(Path.of("docs/releases"), "*.md")) {
            notes.forEach(note -> files.add(note.toString()));
        }
        assertThat(files).contains("docs/releases/0.1.0.md");
        Pattern claim = Pattern.compile("certif(?!icate)|complian|comply");
        for (String file : files) {
            String text = read(file).toLowerCase(Locale.ROOT);
            Matcher found = claim.matcher(text);
            assertThat(found.find()).as("%s: a claim word (certif… but certificate, complian…, comply)", file)
                    .isFalse();
            assertThat(text).as(file).doesNotContain("guarantee").doesNotContain("app.witnyx.dev")
                    .doesNotContain("<img").doesNotContain("<script");
        }
    }

    /**
     * The guide's settings snippets (Timestamps, Sign-in, Alert emails), each put where the guide says, make one
     * settings file that the app loads (Spring refuses a key given twice) and reads as the guide means: a snippet that
     * starts indented goes under the example's one {@code witnyx:} line, in place of the commented block of its first
     * key; one that starts at the line's start is a top-level block, in place of the example's commented one. The
     * file is read on top of the built-in application.yml, with the secrets deploy/.env gives, and bound as the app
     * binds it: the provider, the web app (with its own check) and alerts with their mail check.
     */
    @Test
    void theSettingsSnippetsPutWhereTheGuideSaysMakeOneFileTheAppReads() throws IOException {
        String guide = read(GUIDE);
        List<String> sections = List.of(section(guide, "## Timestamps", "## "),
                section(guide, "## Sign-in and the web app (optional)", "## "),
                section(guide, "## Alert emails (optional)", "## "));
        List<String> snippets = new ArrayList<>();
        sections.forEach(text -> snippets.addAll(yamlBlocks(text)));

        String example = read("deploy/config/application.yml.example");
        Map<String, Object> committed = new Yaml().load(example);
        List<String> lines = new ArrayList<>(example.lines().toList());
        for (String snippet : snippets) {
            List<String> block = snippet.lines().toList();
            String first = block.getFirst();
            String key = first.strip().replaceFirst(":.*", "");
            String indent = first.substring(0, first.length() - first.stripLeading().length());
            assertThat(indent).as("the indentation of the snippet %s", key).isIn("", "  ");
            if (indent.isEmpty()) {
                assertThat(committed.keySet()).as("a snippet that starts a second top-level %s:", key)
                        .doesNotContain(key);
            }
            int commented = lines.indexOf(indent + "# " + key + ":");
            assertThat(commented).as("the example's commented %s block, at the snippet's indentation", key)
                    .isNotNegative();
            lines.addAll(commented, block);
        }
        assertThat(snippets).as("the anchor, web, alerts and spring blocks").hasSize(4);

        List<PropertySource<?>> settings;
        try {
            settings = new YamlPropertySourceLoader().load("deploy/config/application.yml",
                    new ByteArrayResource(String.join("\n", lines).concat("\n").getBytes(StandardCharsets.UTF_8)));
        } catch (RuntimeException refused) {
            throw new AssertionError("the settings file with the guide's snippets does not load: " + refused, refused);
        }
        StandardEnvironment environment = new StandardEnvironment();
        MutablePropertySources sources = environment.getPropertySources();
        sources.remove(StandardEnvironment.SYSTEM_PROPERTIES_PROPERTY_SOURCE_NAME);
        sources.remove(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME);
        sources.addLast(new MapPropertySource("deploy/.env", Map.of(
                "WITNYX_ACK_KEY", Base64.getEncoder().encodeToString(new byte[32]),
                "WITNYX_SMTP_PASSWORD", "from-env",
                "WITNYX_OIDC_CLIENT_SECRET", "from-env")));
        settings.forEach(sources::addLast);
        new YamlPropertySourceLoader().load("application.yml", new ClassPathResource("application.yml"))
                .forEach(sources::addLast);
        Binder binder = Binder.get(environment);

        AnchorProperties anchor = binder.bind("witnyx.anchor", AnchorProperties.class).get();
        assertThat(anchor.providers()).singleElement().satisfies(provider -> {
            assertThat(provider.isPrimary()).isTrue();
            assertThat(provider.name()).isEqualTo("my-tsa");
            assertThat(provider.trustPem()).isEqualTo(Path.of("/etc/witnyx/my-tsa.pem"));
        });

        WebProperties web = binder.bind("witnyx.web", WebProperties.class).get();
        assertThat(web.enabled()).isTrue();
        web.check();
        assertThat(web.operatorContact()).isEqualTo("witnyx@example.com");
        assertThat(web.oidc().clientSecret()).isEqualTo("from-env");

        AlertProperties alerts = binder.bind("witnyx.alerts", AlertProperties.class).get();
        assertThat(alerts.enabled()).isTrue();
        new MailSettingsCheck(alerts, environment);
        assertThat(environment.getProperty("spring.mail.host")).isEqualTo("smtp.example.com");
        assertThat(environment.getProperty("spring.mail.username")).isEqualTo("witnyx-alerts@example.com");
        assertThat(sections).as("each section says where its blocks go").allSatisfy(text -> assertThat(text)
                .contains("`witnyx:` line"));
    }

    /** The {@code yaml} code blocks of a Markdown text, without the indentation of their fence. */
    private static List<String> yamlBlocks(String markdown) {
        List<String> blocks = new ArrayList<>();
        StringBuilder block = null;
        int fence = 0;
        for (String line : markdown.lines().toList()) {
            if (block == null && line.strip().equals("```yaml")) {
                block = new StringBuilder();
                fence = line.indexOf('`');
            } else if (block != null && line.strip().equals("```")) {
                blocks.add(block.toString());
                block = null;
            } else if (block != null) {
                int cut = Math.min(fence, line.length() - line.stripLeading().length());
                block.append(line.substring(cut)).append('\n');
            }
        }
        return blocks;
    }

    /** Plan M9a's rules for the address, which the tool enforces. */
    @Test
    void theGuideSaysWhichAddressesUploadTakes() throws IOException {
        assertThat(section(read(GUIDE), "## Send each deploy", "## ")).contains("65535")
                .contains("root of its address").contains("https");
    }

    /** The CI steps live on the tool's "Your own server" page (plan M9a, PR 2), not on the command's reference. */
    @Test
    void theGuideLinksTheCiStepsOnYourOwnServer() throws IOException {
        assertThat(section(read(GUIDE), "## Send each deploy", "## "))
                .contains("<https://docs.witnyx.dev/cloud/>")
                .doesNotContain("docs.witnyx.dev/reference/commands/upload");
    }

    @Test
    void theReadmeHasItsThreeSectionsAndTheDemoCommand() throws IOException {
        String readme = read("README.md");
        assertThat(readme).contains("\n## What it does\n").contains("\n## Try it\n").contains("\n## Run it\n")
                .contains("](docs/self-host.md)");
        assertThat(readme.lines()).contains("docker compose -f compose.demo.yaml up");
    }

    /**
     * Every link to a heading of the guide finds it, under GitHub's anchor for the heading: the guide's own links,
     * and those of every tracked Markdown file, such as the release notes' link to "Known limits in 0.2.0". A link
     * into the guide of another release's tag, such as 0.1.0's notes' link to its own "Known limits in 0.1.0", points
     * at the guide that tag holds, not at this one, and is left out.
     */
    @Test
    void everyLinkIntoTheGuideFindsItsHeading() throws IOException, InterruptedException {
        String guide = read(GUIDE);
        Set<String> anchors = anchors(guide);
        assertThat(anchors).contains("known-limits-in-020");
        assertThat(anchors).as("a comment in a code block is no heading")
                .noneMatch(anchor -> anchor.startsWith("off-this-server"));

        List<String> links = new ArrayList<>();
        List<String> otherReleases = new ArrayList<>();
        Pattern.compile("\\]\\(#([^)\\s]+)\\)").matcher(guide).results().forEach(result -> links.add(result.group(1)));
        for (String file : trackedMarkdown()) {
            Pattern.compile("(?:/blob/([^/)\\s]+)/docs/)?self-host\\.md#([^)\\s]+)").matcher(read(file)).results()
                    .forEach(result -> {
                        String tag = result.group(1);
                        boolean otherRelease = tag != null && tag.matches("v[0-9]+\\.[0-9]+\\.[0-9]+")
                                && !tag.equals("v0.2.0");
                        (otherRelease ? otherReleases : links).add(file + " -> " + result.group(2));
                    });
        }
        assertThat(otherReleases).contains("docs/releases/0.1.0.md -> known-limits-in-010");
        assertThat(links).anyMatch(link -> link.startsWith("docs/releases/0.2.0.md -> "));
        assertThat(links).allSatisfy(link -> assertThat(anchors).contains(link.replaceFirst("^.* -> ", "")));
    }

    /**
     * The anchors GitHub gives the headings of {@code markdown}: lines outside code blocks that start with one to six
     * {@code #} and a space, the second of the same anchor with {@code -1}, the third with {@code -2}.
     */
    private static Set<String> anchors(String markdown) {
        Set<String> anchors = new TreeSet<>();
        Map<String, Integer> seen = new HashMap<>();
        boolean inCode = false;
        for (String line : markdown.lines().toList()) {
            if (line.strip().startsWith("```") || line.strip().startsWith("~~~")) {
                inCode = !inCode;
            } else if (!inCode && line.matches("#{1,6} .+")) {
                String anchor = anchor(line);
                int before = seen.merge(anchor, 1, Integer::sum) - 1;
                anchors.add(before == 0 ? anchor : anchor + "-" + before);
            }
        }
        return anchors;
    }

    /** GitHub's anchor for a heading: lower case, no punctuation but hyphens and underscores, spaces as hyphens. */
    private static String anchor(String heading) {
        return heading.replaceFirst("^#+ ", "").toLowerCase(Locale.ROOT).replaceAll("[^\\p{L}\\p{N} _-]", "")
                .replace(' ', '-');
    }

    private static List<String> trackedMarkdown() throws IOException, InterruptedException {
        Process git = new ProcessBuilder("git", "ls-files", "-z", "--", "*.md")
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        byte[] out = git.getInputStream().readAllBytes();
        assertThat(git.waitFor()).as("git ls-files").isZero();
        return Arrays.stream(new String(out, StandardCharsets.UTF_8).split(Character.toString(0)))
                .filter(path -> !path.isEmpty()).toList();
    }
}
