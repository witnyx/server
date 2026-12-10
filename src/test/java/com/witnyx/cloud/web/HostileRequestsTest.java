package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ApplicationContext;
import org.springframework.web.filter.FormContentFilter;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Requests anyone can send that the service refuses, and what the refusal costs (plan C5B1, rulings R1 and R12): no
 * filter waits for a form body on a method that takes none, and no WARN line quotes the request's method token or
 * its {@code Content-Type}. Each request goes on a socket of its own, or with a signed-in person's cookies.
 */
@ExtendWith(OutputCaptureExtension.class)
class HostileRequestsTest extends WebTest {

    /** Upper case letters and digits only, so it is a valid method token; unique to this run. */
    private static final String MARKER = "ECHO" + UUID.randomUUID().toString().replace("-", "")
            .toUpperCase(Locale.ROOT);

    /** A body these requests declare and never send: 40 MB. */
    private static final long DECLARED_BODY = 40_000_000L;

    /** How long a request waits for its status line. */
    private static final int ANSWER_WITHIN_MILLIS = 10_000;

    @Autowired
    ApplicationContext context;

    /** Ruling R1: Spring Boot's form content filter is off. No address takes a form on PUT, PATCH or DELETE. */
    @Test
    void noFilterReadsAFormBodyOnPutPatchOrDelete() {
        assertThat(context.containsBean("formContentFilter")).isFalse();
        assertThat(context.getBeansOfType(FormContentFilter.class)).isEmpty();
    }

    /**
     * Ruling R1: a stranger's form body on a method that takes none is never waited for. The request declares 40 MB
     * and sends none of it, and the refusal comes at once. With the form content filter on, the server waited for
     * the whole body and read it into the heap, before any limit, key or session was checked. Any refusal will do:
     * which one depends on what refuses the request first.
     */
    @ParameterizedTest
    @ValueSource(strings = {"PUT", "PATCH", "DELETE"})
    void aFormBodyOnAMethodThatTakesNoneIsNotWaitedFor(String method) throws IOException {
        String statusLine = statusLine(method + " /api/v1/deploys HTTP/1.1\r\n"
                + "Host: localhost\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\n"
                + "Content-Length: " + DECLARED_BODY + "\r\n"
                + "\r\n");

        assertThat(statusLine).matches("HTTP/1\\.1 4\\d\\d");
    }

    /**
     * Ruling R12: Tomcat takes any token as a method. One that no address takes is refused {@code 405}, and Spring
     * MVC's line for it ({@code Request method '...' is not supported}, at WARN) is not written.
     */
    @Test
    void aMethodNoAddressTakesIsRefusedAndNotQuotedInTheLog(CapturedOutput output) throws IOException {
        String statusLine = statusLine(MARKER + " /api/v1/deploys HTTP/1.1\r\n"
                + "Host: localhost\r\n"
                + "\r\n");

        assertThat(statusLine).isEqualTo("HTTP/1.1 405");
        assertThat(output.getAll()).doesNotContainIgnoringCase(MARKER);
    }

    /**
     * Ruling R12: the same resolver's line quotes a {@code Content-Type} that an address does not take. A signed-in
     * person's export with one is refused {@code 400}, and the type is nowhere in the log.
     */
    @Test
    void aContentTypeTheExportDoesNotTakeIsRefusedAndNotQuotedInTheLog(CapturedOutput output) throws Exception {
        WebSession session = signedIn().session();
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/v1/exports"))
                .header("Cookie", WebSecurity.SESSION_COOKIE + "=" + session.cookie(WebSecurity.SESSION_COOKIE)
                        + "; " + WebSecurity.CSRF_COOKIE + "=" + session.cookie(WebSecurity.CSRF_COOKIE))
                .header(WebSecurity.CSRF_HEADER, session.cookie(WebSecurity.CSRF_COOKIE))
                .header("Content-Type", "text/" + MARKER.toLowerCase(Locale.ROOT))
                .POST(HttpRequest.BodyPublishers.ofString("scope=service"))
                .build();

        HttpResponse<String> response;
        try (HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()) {
            response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        }

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(output.getAll()).doesNotContainIgnoringCase(MARKER);
    }

    /**
     * Sends {@code head} on a socket of its own, with no body, and returns the answer's status line without its line
     * end, or a note when none came within {@link #ANSWER_WITHIN_MILLIS}.
     */
    private String statusLine(String head) throws IOException {
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            socket.setSoTimeout(ANSWER_WITHIN_MILLIS);
            OutputStream out = socket.getOutputStream();
            out.write(head.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = socket.getInputStream();
            StringBuilder line = new StringBuilder();
            try {
                for (int read = in.read(); read != -1 && read != '\n'; read = in.read()) {
                    line.append((char) read);
                }
            } catch (SocketTimeoutException e) {
                return "(no answer within " + ANSWER_WITHIN_MILLIS + " ms)";
            }
            return line.toString().strip();
        }
    }
}
