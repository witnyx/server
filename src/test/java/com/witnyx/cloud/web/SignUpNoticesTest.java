package com.witnyx.cloud.web;

import com.witnyx.cloud.alert.AlertMailer;
import com.witnyx.cloud.alert.AlertProperties;
import com.witnyx.cloud.testing.LoopbackSmtp;
import com.witnyx.cloud.testing.LoopbackSmtp.Stage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mail.javamail.JavaMailSenderImpl;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Properties;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The owner's notice about a sign-up (plan M7, ruling M7-5), against a {@link LoopbackSmtp}: one plain-text email to
 * the address in {@code witnyx.signup.notify-to} with the workspace, the ids and the time and no person's name or address; nothing while
 * alerts are off; and a refused or failed send is logged and never thrown.
 */
@ExtendWith(OutputCaptureExtension.class)
class SignUpNoticesTest {

    private static final Instant AT = Instant.parse("2027-01-20T09:15:00.250Z");
    private static final UUID TENANT = UUID.fromString("0b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e");
    private static final String ACTOR = "user:6f1d2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b";

    private final LoopbackSmtp smtp = LoopbackSmtp.start();

    @AfterEach
    void stopServer() {
        smtp.close();
    }

    private SignUpNotices notices(boolean alertsOn) {
        return notices(alertsOn, "owner@example.com");
    }

    private SignUpNotices notices(boolean alertsOn, String notifyTo) {
        JavaMailSenderImpl sender = new JavaMailSenderImpl();
        sender.setHost("127.0.0.1");
        sender.setPort(smtp.port());
        Properties properties = new Properties();
        properties.setProperty("mail.smtp.connectiontimeout", "5000");
        properties.setProperty("mail.smtp.timeout", "5000");
        sender.setJavaMailProperties(properties);
        AlertProperties alerts = new AlertProperties(alertsOn, alertsOn ? "alerts@witnyx.dev" : "",
                URI.create("https://app.example.com"), alertsOn ? "A".repeat(44) : "",
                Duration.ofDays(30), 24, 50);
        SignUpProperties settings = new SignUpProperties(true, 25, 5, "2027-01-15", "2027-01-16", notifyTo);
        return new SignUpNotices(alerts, settings, new AlertMailer(sender, Clock.fixed(AT, ZoneOffset.UTC)), Runnable::run);
    }

    /** The workspace's name is customer text: its escape character is written out, as TerminalText.safe does. */
    @Test
    void oneEmailToTheOwnerWithTheWorkspaceTheIdsAndTheTimeAndNoPersonalData() {
        notices(true).sendLater(new SignUpNotices.Notice(TENANT, ACTOR, "Acme " + (char) 27 + "[31mAnalytics", AT));

        assertThat(smtp.messages()).singleElement().satisfies(message -> {
            assertThat(message.recipients()).containsExactly("owner@example.com");
            assertThat(message.headers()).contains("Subject: " + SignUpNotices.SUBJECT)
                    .contains("Content-Type: text/plain; charset=UTF-8");
            assertThat(message.body()).isEqualTo("A new workspace signed up for the Witnyx beta.\r\n"
                    + "\r\n"
                    + "Workspace: Acme " + (char) 92 + "u001b[31mAnalytics\r\n"
                    + "Tenant: " + TENANT + "\r\n"
                    + "Person: " + ACTOR + "\r\n"
                    + "Time: 2027-01-20T09:15:00.250Z\r\n"
                    + "\r\n"
                    + "The person's name and email address are not in this message. The sign-up runbook says how to\r\n"
                    + "look them up, and how to change the caps or switch sign-up off.\r\n");
        });
    }

    @Test
    void whileAlertsAreOffNothingIsSentAndOneLineSaysSo(CapturedOutput output) {
        notices(false).sendLater(new SignUpNotices.Notice(TENANT, ACTOR, "Acme", AT));

        assertThat(smtp.messages()).isEmpty();
        assertThat(output)
                .contains("sign-up: no notice was sent to the owner: alerts are off, and only they send mail");
    }

    @Test
    void withNoNotifyToNothingIsSentOrLogged(CapturedOutput output) {
        notices(true, "").sendLater(new SignUpNotices.Notice(TENANT, ACTOR, "Acme", AT));
        notices(false, "").sendLater(new SignUpNotices.Notice(TENANT, ACTOR, "Acme", AT));

        assertThat(smtp.messages()).isEmpty();
        assertThat(output).doesNotContain("sign-up:");
    }

    @Test
    void aRefusedSendIsLoggedAndNeverThrown(CapturedOutput output) {
        smtp.answer(Stage.RCPT, 550, "5.1.1 no such user");

        notices(true).sendLater(new SignUpNotices.Notice(TENANT, ACTOR, "Acme", AT));

        assertThat(output).contains("alerts: email ").contains(" refused (")
                .contains("sign-up: the owner's notice ").contains(" was not accepted (refused)").doesNotContain("Acme");
    }

    @Test
    void theNoticeShowsNoWorkspaceNameInItsText() {
        assertThat(new SignUpNotices.Notice(TENANT, ACTOR, "Acme Analytics", AT).toString())
                .doesNotContain("Acme").contains(TENANT.toString()).contains(ACTOR);
    }

    @Test
    void aNoticeWithoutAWorkspaceNameIsRefusedAtOnce() {
        assertThatThrownBy(() -> new SignUpNotices.Notice(TENANT, ACTOR, null, AT))
                .isInstanceOf(NullPointerException.class);
    }
}
