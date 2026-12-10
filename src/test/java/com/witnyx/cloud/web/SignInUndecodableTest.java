package com.witnyx.cloud.web;

import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Plan C5B1, ruling R5: a sign-in address whose query holds a parameter that Tomcat cannot decode. Tomcat's own
 * exception quotes the parameter's name and value, so it must reach Tomcat bare, which answers {@code 400} and logs it
 * only at debug level. Wrapped, it reached Tomcat's error line with a stack trace, and the {@code %0A} before the bad
 * escape let a stranger write a line of their own into the log. Sent over a raw socket, since the JDK's client refuses
 * such an address.
 */
@ExtendWith(OutputCaptureExtension.class)
class SignInUndecodableTest extends WebTest {

    /** A marker, a newline, text dressed as a log line, then an escape that Tomcat cannot decode. */
    private static final String QUERY = "x=MARKER%0A2026-11-19T00:00:00.000Z%20%20INFO%20FORGED%20web%20sign-in%ZZ";

    @ParameterizedTest
    @ValueSource(strings = {SignIn.START + "?" + QUERY, "/login/oauth2/code/oidc?code=c&state=s&" + QUERY})
    void anUndecodableParameterIs400AndNoTextOfTheRequestIsLogged(String target, CapturedOutput output)
            throws IOException {
        int before = output.getAll().length();

        String statusLine = get(target);

        String logged = output.getAll().substring(before);
        assertThat(statusLine).startsWith("HTTP/1.1 400 ");
        assertThat(logged).doesNotContain("ERROR").doesNotContain("MARKER").doesNotContain("FORGED")
                .doesNotContain("\tat ");
    }

    /** {@code GET target} written byte for byte on a new connection; the answer's status line. */
    private String get(String target) throws IOException {
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            socket.setSoTimeout(10_000);
            OutputStream out = socket.getOutputStream();
            out.write(("GET " + target + " HTTP/1.1\r\nHost: localhost:" + port + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            out.flush();
            String answer = new String(socket.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
            return answer.lines().findFirst().orElse("");
        }
    }
}
