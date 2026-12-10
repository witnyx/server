package com.witnyx.cloud;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Witnyx had another name until 2026-12-01, when this repository started as a clean import (spec D2). This test fails
 * when that name comes back in any tracked file or path outside what {@code old-name-allowlist.txt} at the repository
 * root keeps. Spec D4 lets it keep one file, {@code docs/HISTORY.md}. The file's rules, shared with the rename script:
 * <ul>
 *   <li>a path glob ({@code *} matches any characters, {@code /} included; {@code ?} matches one): the file keeps
 *       its text and its path;</li>
 *   <li>{@code token: TEXT}: that exact text is allowed wherever it appears;</li>
 *   <li>any line that holds the marker {@code old-name: keep}.</li>
 * </ul>
 * This class spells the old name in two halves, so it is no exception itself.
 */
class OldNameTest {

    /** Surefire runs the tests in the repository root. */
    private static final Path ROOT = Path.of(".");
    private static final Path ALLOWLIST = ROOT.resolve("old-name-allowlist.txt");
    private static final String MARKER = "old-name: keep";
    private static final String HALF_ONE = "release";
    private static final String HALF_TWO = "loom";
    /** Any spelling: any case, and a space, an underscore or a hyphen between the halves. */
    private static final Pattern OLD = Pattern.compile("(?i)" + HALF_ONE + "[ _-]?" + HALF_TWO);
    private static final List<String> BINARY = List.of(".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".woff",
            ".woff2", ".ttf", ".otf", ".jar", ".zip", ".gz", ".tgz");

    record Allowlist(List<Pattern> globs, List<String> tokens) {

        static Allowlist parse(List<String> lines) {
            List<Pattern> globs = new ArrayList<>();
            List<String> tokens = new ArrayList<>();
            for (String raw : lines) {
                int hash = raw.indexOf('#');
                String line = (hash < 0 ? raw : raw.substring(0, hash)).strip();
                if (line.startsWith("token:")) {
                    tokens.add(line.substring("token:".length()).strip());
                } else if (!line.isEmpty()) {
                    assertThat(line).as("only * and ? are wildcards").doesNotContain("[", "]");
                    globs.add(glob(line));
                }
            }
            return new Allowlist(List.copyOf(globs), List.copyOf(tokens));
        }

        boolean keepsFile(String path) {
            return globs.stream().anyMatch(glob -> glob.matcher(path).matches());
        }

        boolean offends(String line) {
            if (line.contains(MARKER)) {
                return false;
            }
            String rest = line;
            for (String token : tokens) {
                rest = rest.replace(token, "");
            }
            return OLD.matcher(rest).find();
        }

        private static Pattern glob(String glob) {
            StringBuilder regex = new StringBuilder();
            for (char c : glob.toCharArray()) {
                switch (c) {
                    case '*' -> regex.append(".*");
                    case '?' -> regex.append('.');
                    default -> regex.append(Pattern.quote(String.valueOf(c)));
                }
            }
            return Pattern.compile(regex.toString());
        }
    }

    @Test
    void theRuleFindsEverySpellingAndKeepsOnlyWhatTheAllowlistNames() {
        String lower = HALF_ONE + HALF_TWO;
        Allowlist allowlist = Allowlist.parse(List.of(
                "# a comment",
                "docs/HISTORY.md   # the one file spec D4 allows",
                "token: " + lower + "_kept"));

        assertThat(allowlist.offends("the " + lower + " CLI")).isTrue();
        assertThat(allowlist.offends("Release" + "Loom report")).isTrue();
        assertThat(allowlist.offends("RELEASE" + "LOOM_API_KEY")).isTrue();
        assertThat(allowlist.offends("com." + lower + ".core")).isTrue();
        assertThat(allowlist.offends("Release " + "Loom, " + "release-" + "loom, " + "release_" + "loom"))
                .isTrue();
        assertThat(allowlist.offends("SELECT " + lower + "_current_tenant();")).isTrue();
        assertThat(allowlist.offends("a " + lower + "_kept token")).isFalse();
        assertThat(allowlist.offends(lower + ".dev // " + MARKER)).isFalse();
        assertThat(allowlist.offends("Witnyx, witnyx.dev, com.witnyx, WITNYX_API_KEY, witnyx_definer")).isFalse();

        assertThat(allowlist.keepsFile("docs/HISTORY.md")).isTrue();
        assertThat(allowlist.keepsFile("docs/HISTORY.md.bak")).isFalse();
        assertThat(allowlist.keepsFile("docs/plans/2026-11-14-plan-1-core-exploited-check.md")).isFalse();
        assertThat(allowlist.keepsFile("README.md")).isFalse();
    }

    @Test
    void noTrackedFileOrPathHoldsTheOldNameOutsideTheAllowlist() throws IOException, InterruptedException {
        assumeTrue(Files.exists(ROOT.resolve(".git")), "runs in a git checkout");
        Allowlist allowlist = Allowlist.parse(Files.readAllLines(ALLOWLIST, StandardCharsets.UTF_8));
        List<String> found = new ArrayList<>();
        for (String path : trackedFiles()) {
            Path file = ROOT.resolve(path);
            if (allowlist.keepsFile(path) || Files.isSymbolicLink(file) || !Files.isRegularFile(file)) {
                continue;
            }
            if (OLD.matcher(path).find()) {
                found.add(path + ": the path");
            }
            if (BINARY.stream().anyMatch(path.toLowerCase(Locale.ROOT)::endsWith)) {
                continue;
            }
            byte[] bytes = Files.readAllBytes(file);
            byte[] head = Arrays.copyOf(bytes, Math.min(bytes.length, 8192));
            if (new String(head, StandardCharsets.ISO_8859_1).indexOf(0) >= 0) {
                continue;
            }
            List<String> lines = new String(bytes, StandardCharsets.UTF_8).lines().toList();
            for (int i = 0; i < lines.size(); i++) {
                if (allowlist.offends(lines.get(i))) {
                    found.add(path + ":" + (i + 1) + ": " + lines.get(i).strip());
                }
            }
        }
        assertThat(found).as("the old product name outside old-name-allowlist.txt (spec D4)").isEmpty();
    }

    private static List<String> trackedFiles() throws IOException, InterruptedException {
        Process git = new ProcessBuilder("git", "-C", ROOT.toString(), "ls-files", "-z")
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        byte[] out = git.getInputStream().readAllBytes();
        assertThat(git.waitFor()).as("git ls-files").isZero();
        return Arrays.stream(new String(out, StandardCharsets.UTF_8).split(Character.toString(0)))
                .filter(path -> !path.isEmpty()).toList();
    }
}
