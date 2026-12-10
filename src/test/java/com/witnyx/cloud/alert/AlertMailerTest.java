package com.witnyx.cloud.alert;

import com.witnyx.cloud.testing.LoopbackSmtp;
import com.witnyx.cloud.testing.LoopbackSmtp.Stage;
import com.witnyx.cloud.testing.MutableClock;
import jakarta.mail.AuthenticationFailedException;
import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mail.MailAuthenticationException;
import org.springframework.mail.javamail.JavaMailSenderImpl;

import java.io.ByteArrayInputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Properties;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Sending one email to a {@link LoopbackSmtp} and classifying what the server answered (ruling 13). The server's
 * replies carry a marker that a test checks never reaches the log.
 */
@ExtendWith(OutputCaptureExtension.class)
class AlertMailerTest {

    private static final Instant NOW = Instant.parse("2026-11-16T07:15:00Z");
    private static final String FROM = "alerts@witnyx.example";
    private static final String TO = "dana@example.com";
    private static final String SUBJECT = "Witnyx alert: 1 vulnerability finding to acknowledge";
    private static final String TEXT = "First line.\n.A line that starts with a dot.\n\nLast line.\n";
    private static final UUID MESSAGE = UUID.fromString("3f2504e0-4f89-41d3-9a0c-0305e82c3301");

    private final LoopbackSmtp smtp = LoopbackSmtp.start();
    private final MutableClock clock = new MutableClock(NOW);
    private final AlertMailer mailer = new AlertMailer(sender(smtp.port()), clock);

    @AfterEach
    void stopServer() {
        smtp.close();
    }

    /** A sender to the loopback server: plain SMTP, short timeouts. Tests only; production requires TLS. */
    static JavaMailSenderImpl sender(int port) {
        JavaMailSenderImpl sender = new JavaMailSenderImpl();
        sender.setHost("127.0.0.1");
        sender.setPort(port);
        Properties properties = new Properties();
        properties.setProperty("mail.smtp.connectiontimeout", "5000");
        properties.setProperty("mail.smtp.timeout", "5000");
        sender.setJavaMailProperties(properties);
        return sender;
    }

    @Test
    void anAcceptedEmailHasExactlyTheseHeadersAndTheBody() {
        Delivery delivery = mailer.send(FROM, TO, SUBJECT, TEXT, MESSAGE);

        assertThat(delivery).isEqualTo(Delivery.ACCEPTED);
        assertThat(smtp.messages()).hasSize(1);
        LoopbackSmtp.Message message = smtp.messages().getFirst();
        assertThat(message.from()).isEqualTo(FROM);
        assertThat(message.recipients()).containsExactly(TO);
        assertThat(message.headers()).isEqualTo("""
                Date: Mon, 16 Nov 2026 07:15:00 +0000\r
                From: alerts@witnyx.example\r
                To: dana@example.com\r
                Message-ID: <3f2504e0-4f89-41d3-9a0c-0305e82c3301@witnyx.example>\r
                Subject: Witnyx alert: 1 vulnerability finding to acknowledge\r
                MIME-Version: 1.0\r
                Content-Type: text/plain; charset=UTF-8\r
                Content-Transfer-Encoding: 7bit\r
                Auto-Submitted: auto-generated\r
                """);
        assertThat(message.body()).isEqualTo(TEXT.replace("\n", "\r\n"));
    }

    @Test
    void textBeyondAsciiArrivesIntactAsUtf8() throws Exception {
        String text = "Package: pkg:npm/%C3%BCber@1.0.0 (" + (char) 0xFC + "ber, " + (char) 0x65E5 + ")\n";

        assertThat(mailer.send(FROM, TO, SUBJECT, text, MESSAGE)).isEqualTo(Delivery.ACCEPTED);

        byte[] raw = smtp.messages().getFirst().data().getBytes(StandardCharsets.UTF_8);
        MimeMessage received = new MimeMessage(Session.getInstance(new Properties()), new ByteArrayInputStream(raw));
        assertThat(received.getContentType()).isEqualTo("text/plain; charset=UTF-8");
        assertThat(((String) received.getContent()).replace("\r\n", "\n")).isEqualTo(text);
    }

    /** Only a 5xx reply to RCPT that says 5.1.x (the address does not exist or is not valid) is a refusal. */
    @ParameterizedTest
    @CsvSource({"550, 5.1.1 no such user", "553, 5.1.3 bad address syntax", "550, 5.1.10 recipient not found"})
    void aRecipientTheServerSaysDoesNotExistIsRefused(int code, String text) {
        smtp.answer(Stage.RCPT, code, text);

        assertThat(mailer.send(FROM, TO, SUBJECT, TEXT, MESSAGE)).isEqualTo(Delivery.REFUSED);
        assertThat(smtp.messages()).isEmpty();
    }

    /**
     * Every other permanent reply may be about this service's own account (relay denied, sender rejected, policy),
     * so it fails and the attempt limit bounds it. Before the fix the RCPT cases without 5.1.x, DATA 554 and the
     * END_OF_DATA 550 and 552 cases were REFUSED.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
            RCPT        | 550 | no such user
            RCPT        | 554 | 5.7.1 policy refused
            RCPT        | 550 | 5.7.1 relay access denied
            RCPT        | 550 | 5.2.1 mailbox disabled
            RCPT        | 553 | 5.1 incomplete
            RCPT        | 550 | text 5.1.1 later in the reply
            DATA        | 554 | 5.1.1 refused
            DATA        | 554 | 5.7.1 refused
            END_OF_DATA | 550 | 5.1.1 refused
            END_OF_DATA | 552 | 5.3.4 too big
            END_OF_DATA | 554 | Message rejected: Email address is not verified
            """)
    void anyOtherPermanentReplyFails(Stage stage, int code, String text) {
        smtp.answer(stage, code, text);

        assertThat(mailer.send(FROM, TO, SUBJECT, TEXT, MESSAGE)).isEqualTo(Delivery.FAILED);
        assertThat(smtp.messages()).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({"RCPT, 451", "RCPT, 452", "DATA, 451", "END_OF_DATA, 451", "END_OF_DATA, 421",
            "MAIL, 451", "MAIL, 550"})
    void aTemporaryAnswerOrARefusedSenderFails(Stage stage, int code) {
        smtp.answer(stage, code, "4.3.0 try again later");

        assertThat(mailer.send(FROM, TO, SUBJECT, TEXT, MESSAGE)).isEqualTo(Delivery.FAILED);
        assertThat(smtp.messages()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"MAIL", "RCPT", "DATA", "END_OF_DATA"})
    void aDroppedConnectionFails(Stage stage) {
        smtp.drop(stage);

        assertThat(mailer.send(FROM, TO, SUBJECT, TEXT, MESSAGE)).isEqualTo(Delivery.FAILED);
        assertThat(smtp.messages()).isEmpty();
    }

    @Test
    void noServerFails() {
        smtp.close();

        assertThat(mailer.send(FROM, TO, SUBJECT, TEXT, MESSAGE)).isEqualTo(Delivery.FAILED);
    }

    /** The operating system completes the connection, but nobody ever writes the greeting. */
    @Test
    void aServerThatNeverAnswersFailsAfterTheTimeout() throws Exception {
        try (ServerSocket silent = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            JavaMailSenderImpl sender = sender(silent.getLocalPort());
            sender.getJavaMailProperties().setProperty("mail.smtp.timeout", "300");

            assertThat(new AlertMailer(sender, clock).send(FROM, TO, SUBJECT, TEXT, MESSAGE))
                    .isEqualTo(Delivery.FAILED);
        }
    }

    @Test
    void aRefusedLoginFails() {
        JavaMailSenderImpl refusing = new JavaMailSenderImpl() {
            @Override
            protected void doSend(MimeMessage[] messages, Object[] originals) {
                throw new MailAuthenticationException(new AuthenticationFailedException("535 5.7.8 no"));
            }
        };

        assertThat(new AlertMailer(refusing, clock).send(FROM, TO, SUBJECT, TEXT, MESSAGE))
                .isEqualTo(Delivery.FAILED);
    }

    /** No display names, no lists, nothing that the strict parser refuses: such an address can never work. */
    @ParameterizedTest
    @ValueSource(strings = {"Dana<dana@example.com>", "dana@example.com,erik@example.com", "dana@@example.com",
            "dana@example.com>", "(Dana)dana@example.com"})
    void aRecipientAddressThatCannotBeWrittenIsRefusedWithoutSending(String address) {
        assertThat(mailer.send(FROM, address, SUBJECT, TEXT, MESSAGE)).isEqualTo(Delivery.REFUSED);
        assertThat(smtp.messages()).isEmpty();
    }

    /** The sender address is this service's own setting: a later run, after it is fixed, can still succeed. */
    @Test
    void aSenderAddressThatCannotBeWrittenFails() {
        assertThat(mailer.send("Alerts<alerts@witnyx.example>", TO, SUBJECT, TEXT, MESSAGE))
                .isEqualTo(Delivery.FAILED);
        assertThat(smtp.messages()).isEmpty();
    }

    @Test
    void theLogHasTheOutcomeAndClassNamesButNeverTheServersReplyOrTheAddress(CapturedOutput output) {
        String marker = "marker-" + UUID.randomUUID();
        smtp.answer(Stage.RCPT, 550, "5.1.1 <" + TO + "> " + marker);

        assertThat(mailer.send(FROM, TO, SUBJECT, TEXT, MESSAGE)).isEqualTo(Delivery.REFUSED);
        smtp.answer(Stage.END_OF_DATA, 451, "4.7.1 " + marker);
        assertThat(mailer.send(FROM, TO, SUBJECT, TEXT, MESSAGE)).isEqualTo(Delivery.FAILED);

        assertThat(output.getAll())
                .contains("alerts: email " + MESSAGE + " refused (org.springframework.mail.MailSendException < "
                        + "jakarta.mail.SendFailedException < org.eclipse.angus.mail.smtp.SMTPAddressFailedException)")
                .contains("alerts: email " + MESSAGE + " failed (org.springframework.mail.MailSendException < "
                        + "org.eclipse.angus.mail.smtp.SMTPSendFailedException)")
                .doesNotContain(marker)
                .doesNotContain(TO)
                .doesNotContain("5.1.1")
                .doesNotContain("4.7.1");
    }
}
