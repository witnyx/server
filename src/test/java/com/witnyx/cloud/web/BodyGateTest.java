package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The body gate over real HTTP, with the web on and exports off, their default (plan C5B1, review rulings R2 and R22).
 * Each request declares a body and sends none of it: before the gate, Spring Security's filters asked for a
 * parameter, so Tomcat waited for the whole body before any limit ran. Now the answer comes at once. The acknowledge
 * form still passes; {@code ExportsControllerTest} shows the export form with exports on.
 */
class BodyGateTest extends WebTest {

    private static final String API_ERROR = "{\"error\":{\"code\":\"bad_request\",\"message\":\"this address does not "
            + "take a body of this content type\"}}";
    private static final String FORM = "application/x-www-form-urlencoded";

    @ParameterizedTest
    @ValueSource(strings = {"/api/v1/deploys/x", "/api/v1/services", "/oauth2/authorization/oidc",
            "/login/oauth2/code/oidc", "/ack/x"})
    void aMultipartBodyThatNeverArrivesIsAnsweredAtOnce(String path) throws Exception {
        String answer = answerWithoutBody(path, "multipart/form-data; boundary=b", "Content-Length: " + (10L << 20));

        assertThat(answer).startsWith("HTTP/1.1 415 ").contains("Cache-Control: no-store")
                .endsWith(path.startsWith("/api/v1/") ? API_ERROR : BodyGateFilter.REFUSED_PAGE);
    }

    /** A form body as small as the export form's, which Tomcat would read whole whatever its size limit. */
    @Test
    void aFormBodyThatNeverArrivesIsAnsweredAtOnce() throws Exception {
        String answer = answerWithoutBody("/api/v1/services", FORM, "Content-Length: 1000");

        assertThat(answer).startsWith("HTTP/1.1 415 ").endsWith(API_ERROR);
    }

    /**
     * While exports are off, the export address takes no form body (review ruling R22), so an anonymous export form,
     * which the CSRF check would wait for, is answered at once.
     */
    @Test
    void whileExportsAreOffAnAnonymousExportFormThatNeverArrivesIsAnsweredAtOnce() throws Exception {
        String answer = answerWithoutBody("/api/v1/exports", FORM, "Content-Length: 459");

        assertThat(answer).startsWith("HTTP/1.1 415 ").endsWith(API_ERROR);
    }

    /** The acknowledge address takes a form of at most 4 KiB: 5 KiB is {@code 413} at once, with the plain page. */
    @Test
    void aFormOfFiveKiBToTheAcknowledgeAddressIs413AtOnce() throws Exception {
        String answer = answerWithoutBody("/ack/x", FORM, "Content-Length: 5120");

        assertThat(answer).startsWith("HTTP/1.1 413 ").contains("Cache-Control: no-store")
                .endsWith(BodyGateFilter.TOO_LONG_PAGE);
    }

    /** A chunked form declares no length, so it is {@code 413} at once too. */
    @Test
    void aChunkedFormToTheAcknowledgeAddressIs413AtOnce() throws Exception {
        String answer = answerWithoutBody("/ack/x", FORM, "Transfer-Encoding: chunked");

        assertThat(answer).startsWith("HTTP/1.1 413 ").endsWith(BodyGateFilter.TOO_LONG_PAGE);
    }

    /** The acknowledge button sends an empty form, which reaches the link's page. */
    @Test
    void theAcknowledgeFormStillPasses() throws Exception {
        HttpResponse<String> answer = post("/ack/not-a-token", "");

        assertThat(answer.statusCode()).isEqualTo(404);
        assertThat(answer.body()).contains("<h1>Link not valid</h1>");
    }

    private HttpResponse<String> post(String path, String form) throws Exception {
        try (HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()) {
            HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                    .header("Content-Type", FORM)
                    .POST(HttpRequest.BodyPublishers.ofString(form, StandardCharsets.UTF_8))
                    .build();
            return http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        }
    }

    /**
     * Sends only the head of a {@code POST} whose body {@code lengthHeader} announces ({@code Content-Length: n} or
     * {@code Transfer-Encoding: chunked}), and returns the whole answer: its head and as many bytes of body as its
     * {@code Content-Length} says. The body never comes, so a server that tried to read it would wait, and the read
     * here would time out.
     */
    private String answerWithoutBody(String path, String contentType, String lengthHeader) throws IOException {
        try (Socket socket = new Socket(InetAddress.getByName("127.0.0.1"), port)) {
            socket.setSoTimeout(10_000);
            String head = "POST " + path + " HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + port + "\r\n"
                    + "Content-Type: " + contentType + "\r\n"
                    + lengthHeader + "\r\n\r\n";
            OutputStream out = socket.getOutputStream();
            out.write(head.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = socket.getInputStream();
            ByteArrayOutputStream answer = new ByteArrayOutputStream();
            int end;
            while ((end = answer.toString(StandardCharsets.ISO_8859_1).indexOf("\r\n\r\n")) < 0) {
                int next = in.read();
                if (next < 0) {
                    throw new IOException("the server closed the connection before the end of the answer's head");
                }
                answer.write(next);
            }
            String text = answer.toString(StandardCharsets.ISO_8859_1);
            int bodyLength = contentLength(text.substring(0, end));
            byte[] body = in.readNBytes(bodyLength);
            return text + new String(body, StandardCharsets.UTF_8);
        }
    }

    private static int contentLength(String head) {
        return head.lines().filter(line -> line.toLowerCase(Locale.ROOT).startsWith("content-length:"))
                .map(line -> Integer.parseInt(line.substring(line.indexOf(':') + 1).trim()))
                .findFirst().orElseThrow(() -> new IllegalStateException("the answer has no Content-Length"));
    }
}
