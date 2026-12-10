package com.witnyx.cloud;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Plan K2, ruling R9: the service's code, its web app and the runbooks of plans C1 to C5B2 name the public addresses
 * on witnyx.dev, never witnyx.com, whose names only redirect (Cloudflare rules, not this repository). Mail is on
 * witnyx.dev too; a name right after an {@code @} is still allowed, wherever it is. No file of these paths needs an
 * exception of its own. Outside them, witnyx.com stays only in the specs and in the tests' own inputs, such as the
 * report with an old identifier that {@code ReportCheckTest} refuses.
 */
class PublicAddressesTest {

    /** The old domain, in any case, as a whole name or the end of one, but not right after an {@code @}. */
    static final Pattern OLD_DOMAIN = Pattern.compile("(?i)(?<!@)\\bwitnyx\\.com\\b");

    @Test
    void theOldDomainIsFoundInAnyCaseAndInAnyHostButNotInAnEmailAddress() {
        for (String text : List.of("https://witnyx.com/schemas/report/v1.json", "`app.witnyx.com`",
                "(+https://Witnyx.COM)", "    website-url: https://witnyx.com\n")) {
            assertThat(OLD_DOMAIN.matcher(text).find()).as(text).isTrue();
        }
        for (String text : List.of("someone@witnyx.com", "https://witnyx.dev", "app.witnyx.dev",
                "witnyx.community")) {
            assertThat(OLD_DOMAIN.matcher(text).find()).as(text).isFalse();
        }
    }

    @Test
    void noMainFileWebSourceOrServiceRunbookNamesTheOldDomainOutsideAnEmailAddress() throws IOException {
        List<Path> files = guarded();
        assertThat(files).contains(Path.of("src", "main", "java", "com", "witnyx", "cloud", "ingest",
                        "ReportCheck.java"), Path.of("src", "main", "resources", "application.yml"),
                Path.of("web", "src", "main.tsx"), Path.of("web", "index.html"),
                Path.of("docs", "ops", "c1-runbook.md"), Path.of("docs", "ops", "c5b1-runbook.md"),
                Path.of("docs", "ops", "c5b2-runbook.md"))
                .doesNotContain(Path.of("docs", "ops", "k8s-runbook.md"));
        List<String> found = new ArrayList<>();
        for (Path file : files) {
            List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            for (int i = 0; i < lines.size(); i++) {
                if (OLD_DOMAIN.matcher(lines.get(i)).find()) {
                    found.add(file + ":" + (i + 1));
                }
            }
        }
        assertThat(found).as("name the new address (plan K2), or keep the old domain in an email address only")
                .isEmpty();
    }

    /** {@code src/main}, the web app's sources and page, and the runbooks {@code docs/ops/c*.md}. */
    private static List<Path> guarded() throws IOException {
        List<Path> files = new ArrayList<>();
        for (Path root : List.of(Path.of("src", "main"), Path.of("web", "src"))) {
            try (Stream<Path> walk = Files.walk(root)) {
                walk.filter(Files::isRegularFile).sorted().forEach(files::add);
            }
        }
        files.add(Path.of("web", "index.html"));
        try (Stream<Path> runbooks = Files.list(Path.of("docs", "ops"))) {
            runbooks.filter(file -> file.getFileName().toString().matches("c.*\\.md")).sorted().forEach(files::add);
        }
        return files;
    }
}
