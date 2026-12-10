package com.witnyx.cloud;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Invisible characters change how code reads without being seen ("Trojan Source"). Agent tools can turn a
 * backslash-u escape into the raw character, so Java sources write code points as numbers instead. The web app's
 * text files (plan C5A) are held to the same rule, generated ones included, and its sources never use a way of
 * turning text into markup or code: outside text is shown only as React text. Characters are read as code points,
 * so one beyond the first 65,536, such as a Unicode tag character, is caught too (plan C5A, R7).
 */
class SourceHygieneTest {

    /** The web app's text files, by extension. */
    private static final Set<String> WEB_EXTENSIONS =
            Set.of("ts", "tsx", "js", "mjs", "css", "json", "html", "yaml", "md");

    /** Installed packages, the build's output and the route generator's scratch folder are not the web app's own. */
    private static final Set<String> WEB_SKIPPED = Set.of("node_modules", "dist", ".tanstack");

    /**
     * The HTML sinks and code evaluation of plan C5A's Global Constraints, as amendment A29 and R8 write them: the
     * ways to write markup, to build code from text ({@code eval}, {@code Function}, a timer given a string) and to
     * parse text as markup. {@code srcdoc} is matched in any case, since React writes it {@code srcDoc}.
     */
    static final Pattern HTML_SINK = Pattern.compile("dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML"
            + "|document\\.write|\\beval\\s*\\(|\\bFunction\\s*\\(|\\bset(?:Timeout|Interval)\\s*\\(\\s*[\"'`]"
            + "|createContextualFragment|parseFromString|(?i:srcdoc)");

    @Test
    void javaSourcesContainNoInvisibleCharacters() throws IOException {
        List<String> problems = new ArrayList<>();
        try (Stream<Path> files = Files.walk(Path.of("src"))) {
            for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
                problems.addAll(invisibleCharacters(file));
            }
        }
        assertThat(problems).as("write these characters as numeric code points").isEmpty();
    }

    @Test
    void webFilesContainNoInvisibleCharacters() throws IOException {
        List<Path> files = webFiles(Path.of("web"));
        assertThat(files).contains(Path.of("web", "package.json"), Path.of("web", "pnpm-lock.yaml"),
                Path.of("web", "src", "routeTree.gen.ts"), Path.of("web", "src", "api", "schema.d.ts"));
        List<String> problems = new ArrayList<>();
        for (Path file : files) {
            problems.addAll(invisibleCharacters(file));
        }
        assertThat(problems).as("write these characters as escapes, or leave them out").isEmpty();
    }

    @Test
    void webSourcesNeverTurnTextIntoMarkupOrCode() throws IOException {
        List<Path> files = webFiles(Path.of("web", "src"));
        assertThat(files).contains(Path.of("web", "src", "main.tsx"));
        List<String> problems = new ArrayList<>();
        for (Path file : files) {
            List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            for (int i = 0; i < lines.size(); i++) {
                if (HTML_SINK.matcher(lines.get(i)).find()) {
                    problems.add(file + ":" + (i + 1));
                }
            }
        }
        assertThat(problems).as("outside text is shown only as React text, and no code is built from text").isEmpty();
    }

    @Test
    void recognisesInvisibleCharacters() {
        assertThat(isInvisible(0x202E)).isTrue();
        assertThat(isInvisible(0x00A0)).isTrue();
        assertThat(isInvisible(0xFEFF)).isTrue();
        assertThat(isInvisible(0x3000)).isTrue();
        assertThat(isInvisible(0x001B)).isTrue();
        assertThat(isInvisible(0xE0001)).as("LANGUAGE TAG").isTrue();
        assertThat(isInvisible(0xE0041)).as("TAG LATIN CAPITAL LETTER A").isTrue();
        assertThat(isInvisible(0xE007F)).as("CANCEL TAG").isTrue();
        assertThat(isInvisible(0x1D173)).as("MUSICAL SYMBOL BEGIN BEAM").isTrue();
        assertThat(isInvisible('\t')).isFalse();
        assertThat(isInvisible(' ')).isFalse();
        assertThat(isInvisible(0x2192)).isFalse();
        assertThat(isInvisible(0x1F600)).as("an emoji, beyond the first 65,536 but visible").isFalse();
    }

    /** R7: a tag character hidden in a line is found, by its code point, not as two halves of a surrogate pair. */
    @Test
    void findsATagCharacterInAFile(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("tag.ts");
        Files.writeString(file, "const a = 1;\nconst b = \"x" + Character.toString(0xE0041) + Character.toString(0xE007F)
                + "\";\n", StandardCharsets.UTF_8);

        assertThat(invisibleCharacters(file)).containsExactly(file + ":2: U+E0041", file + ":2: U+E007F");
    }

    @Test
    void recognisesHtmlSinksAndCodeEvaluation() {
        assertThat(List.of(
                "<p dangerouslySetInnerHTML={{ __html: name }} />",
                "element.innerHTML = name;",
                "const text = element.outerHTML;",
                "element.insertAdjacentHTML(\"beforeend\", name);",
                "document.write(name);",
                "eval(code);",
                "eval (code);",
                "const f = new Function(\"return 1\");",
                "const g = Function(\"return 1\")();",
                "setTimeout(\"tick()\", 10);",
                "setInterval('tick()', 10);",
                "setTimeout( `tick()`, 10);",
                "const part = range.createContextualFragment(name);",
                "const page = new DOMParser().parseFromString(name, \"text/html\");",
                "<iframe srcDoc={name} />",
                "frame.srcdoc = name;"))
                .allMatch(line -> HTML_SINK.matcher(line).find());
        assertThat(List.of(
                "element.textContent = name;",
                "evaluate(code);",
                "const value = retrieval(code);",
                "class Renewal extends Functional {}",
                "const f = new Functional();",
                "const g = function (x) { return x; };",
                "if (isFunction(value)) {}",
                "setTimeout(() => setCopied(false), 2000);",
                "const id = setInterval(tick, 10);",
                "documentation.writer = name;"))
                .noneMatch(line -> HTML_SINK.matcher(line).find());
    }

    @Test
    void webFilesAreTheTextFilesOutsideInstalledAndBuiltFolders(@TempDir Path web) throws IOException {
        for (String name : List.of("package.json", "pnpm-lock.yaml", "index.html", "src/main.tsx", "src/a.ts",
                "src/styles.css", "scripts/check.mjs", "README.md", "src/logo.png", "notes.txt",
                "node_modules/react/index.js", "dist/index.html", "dist/assets/index.js", ".tanstack/tmp/a.ts")) {
            Path file = web.resolve(name);
            Files.createDirectories(file.getParent());
            Files.writeString(file, "x");
        }

        assertThat(webFiles(web)).map(file -> web.relativize(file).toString().replace('\\', '/'))
                .containsExactlyInAnyOrder("package.json", "pnpm-lock.yaml", "index.html", "src/main.tsx", "src/a.ts",
                        "src/styles.css", "scripts/check.mjs", "README.md");
        assertThat(webFiles(web.resolve("absent"))).isEmpty();
    }

    /** Control (except tab), format, line/paragraph separators, and any space other than the ASCII space. */
    static boolean isInvisible(int c) {
        int type = Character.getType(c);
        return (type == Character.CONTROL && c != '\t')
                || type == Character.FORMAT
                || type == Character.LINE_SEPARATOR
                || type == Character.PARAGRAPH_SEPARATOR
                || (type == Character.SPACE_SEPARATOR && c != ' ');
    }

    private static List<String> invisibleCharacters(Path file) throws IOException {
        List<String> problems = new ArrayList<>();
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
            int number = i + 1;
            lines.get(i).codePoints().filter(SourceHygieneTest::isInvisible)
                    .forEach(c -> problems.add(file + ":" + number + ": U+" + String.format("%04X", c)));
        }
        return problems;
    }

    /** The web app's text files under {@code root}, outside {@link #WEB_SKIPPED}; none when the folder is absent. */
    static List<Path> webFiles(Path root) throws IOException {
        List<Path> files = new ArrayList<>();
        if (!Files.isDirectory(root)) {
            return files;
        }
        Files.walkFileTree(root, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attributes) {
                return WEB_SKIPPED.contains(String.valueOf(dir.getFileName()))
                        ? FileVisitResult.SKIP_SUBTREE
                        : FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) {
                String name = file.getFileName().toString();
                int dot = name.lastIndexOf('.');
                if (dot > 0 && WEB_EXTENSIONS.contains(name.substring(dot + 1))) {
                    files.add(file);
                }
                return FileVisitResult.CONTINUE;
            }
        });
        return files;
    }
}
