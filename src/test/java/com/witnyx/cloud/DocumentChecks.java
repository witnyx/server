package com.witnyx.cloud;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What the tests of the documents share (plan M9d): reading a file, a section of a Markdown file, the log lines a
 * section quotes, and the check that the code writes each of them. Files are read relative to the repository root.
 */
final class DocumentChecks {

    private DocumentChecks() {
    }

    static String read(String path) throws IOException {
        return Files.readString(Path.of(path), StandardCharsets.UTF_8);
    }

    /** The text of {@code markdown} from the line that starts with {@code heading} to the next {@code next}. */
    static String section(String markdown, String heading, String next) {
        int start = markdown.indexOf("\n" + heading);
        assertThat(start).as("the heading %s", heading).isNotNegative();
        int end = markdown.indexOf("\n" + next, start + 1);
        assertThat(end).as("the heading after %s", heading).isGreaterThan(start);
        return markdown.substring(start, end);
    }

    /** The log lines a runbook's section quotes: each list item that starts with a code span. */
    static List<String> quotedLines(String quotes) {
        return Pattern.compile("(?m)^- `([^`]+)`").matcher(quotes).results().map(result -> result.group(1)).toList();
    }

    /**
     * Each line matches a format of {@code src/main} whose fixed text is the line's, where the runbook writes
     * {@code <...>} and the format {@code {}} for a value. A format with little fixed text cannot stand in for a
     * longer line.
     */
    static void assertTheCodeWritesEach(List<String> lines) throws IOException {
        List<String> formats = sourceStrings();
        for (String line : lines) {
            String written = line.replaceAll("<[^>]+>", "{}");
            int fixed = written.replace("{}", "").length();
            assertThat(formats).as("a format in src/main that writes the runbook's line: %s", line)
                    .anyMatch(format -> format.replace("{}", "").length() * 10 >= fixed * 6
                            && written.matches(Arrays.stream(format.split("\\{\\}", -1)).map(Pattern::quote)
                                    .collect(Collectors.joining(".+?"))));
        }
    }

    /**
     * Every string literal of {@code src/main/java}, with literals joined by {@code +} (across lines too) taken as
     * one, as a log format is written.
     */
    static List<String> sourceStrings() throws IOException {
        Pattern joint = Pattern.compile("\"\\s*\\+\\s*\"");
        Pattern literal = Pattern.compile("\"((?:[^\"\\\\\\n]|\\\\.)*)\"");
        List<String> strings = new ArrayList<>();
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path file : files.filter(path -> path.toString().endsWith(".java")).toList()) {
                String source = joint.matcher(Files.readString(file, StandardCharsets.UTF_8)).replaceAll("");
                literal.matcher(source).results().forEach(result -> strings.add(result.group(1)));
            }
        }
        return strings;
    }
}
