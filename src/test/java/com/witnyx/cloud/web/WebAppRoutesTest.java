package com.witnyx.cloud.web;

import com.witnyx.cloud.DatabaseTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Serving the web app (plan C5A, ruling 20 and amendment A21), from a temporary folder of this class's own that each
 * test fills as it needs: the routes, the page, the hashed files and their cache headers, and {@code 404} without a
 * web build. Never {@code src/test/resources/static/index.html}: it would hide the real web build from the
 * end-to-end tests.
 */
class WebAppRoutesTest extends DatabaseTest {

    private static final Path APP = folder();
    private static final String INDEX = "<!doctype html><title>Routes</title><script src=\"/assets/app-9f8e7d.js\">"
            + "</script>";

    @LocalServerPort
    int port;

    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @DynamicPropertySource
    static void webOnProperties(DynamicPropertyRegistry registry) {
        WebSecurityTest.webOn(registry, APP);
    }

    @BeforeEach
    void buildTheWebApp() throws IOException {
        Files.writeString(APP.resolve("index.html"), INDEX);
        Files.writeString(APP.resolve("robots.txt"), "User-agent: *\nDisallow: /\n");
        Files.createDirectories(APP.resolve("assets"));
        Files.writeString(APP.resolve("assets/app-9f8e7d.js"), "document.title = 'Routes';");
        Files.writeString(APP.resolve("application.yml"), "not: served");
    }

    @AfterEach
    void closeClient() {
        http.close();
    }

    /** A reload or a shared link of one of the web app's own routes gets the page. */
    @ParameterizedTest
    @ValueSource(strings = {"/services/2b0c7f3e-0d4a-4d36-9a3e-3d6f1f2c9b10", "/services/abc/keys",
            "/findings/7c1d", "/findings/abc/def", "/services/application.yml", "/findings/robots.txt"})
    void theWebAppsRoutesAnswerWithItsPage(String path) throws Exception {
        HttpResponse<String> response = send("GET", path);

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo(INDEX);
        assertThat(response.headers().firstValue("Content-Type")).hasValueSatisfying(
                type -> assertThat(type).startsWith("text/html"));
        assertThat(response.headers().allValues("Cache-Control")).containsExactly("no-cache");
        HttpResponse<String> head = send("HEAD", path);
        assertThat(head.statusCode()).isEqualTo(200);
        assertThat(head.body()).isEmpty();
    }

    @Test
    void theRootAndTheFilesAtTheTopAreRevalidatedOnEveryUse() throws Exception {
        HttpResponse<String> root = send("GET", "/");
        HttpResponse<String> index = send("GET", "/index.html");
        HttpResponse<String> robots = send("GET", "/robots.txt");

        assertThat(root.statusCode()).isEqualTo(200);
        assertThat(root.body()).isEqualTo(INDEX);
        assertThat(index.body()).isEqualTo(INDEX);
        assertThat(robots.body()).isEqualTo("User-agent: *\nDisallow: /\n");
        for (HttpResponse<String> response : List.of(root, index, robots)) {
            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(response.headers().allValues("Cache-Control")).containsExactly("no-cache");
        }
    }

    @Test
    void theHashedFilesAreCachedByEveryoneForAYear() throws Exception {
        HttpResponse<String> response = send("GET", "/assets/app-9f8e7d.js");

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("document.title = 'Routes';");
        assertThat(response.headers().firstValue("Content-Type")).hasValueSatisfying(
                type -> assertThat(type).startsWith("text/javascript"));
        assertThat(response.headers().allValues("Cache-Control")).hasSize(1);
        assertThat(Arrays.stream(response.headers().firstValue("Cache-Control").orElseThrow().split(","))
                .map(String::trim)).containsExactlyInAnyOrder("public", "max-age=31536000", "immutable");
        assertThat(send("GET", "/assets/app-000000.js").statusCode()).isEqualTo(404);
    }

    /** No web build: no page, so the routes and the root are 404 rather than an empty answer. */
    @Test
    void withoutIndexHtmlTheRoutesAndTheRootAre404() throws Exception {
        Files.delete(APP.resolve("index.html"));

        for (String path : new String[] {"/services/abc", "/findings/abc", "/", "/index.html"}) {
            assertThat(send("GET", path).statusCode()).as(path).isEqualTo(404);
        }
        assertThat(send("GET", "/robots.txt").statusCode()).isEqualTo(200);
    }

    private HttpResponse<String> send(String method, String path) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .method(method, HttpRequest.BodyPublishers.noBody())
                .build();
        return http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private static Path folder() {
        try {
            return Files.createTempDirectory("witnyx-web-app-routes-test");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
