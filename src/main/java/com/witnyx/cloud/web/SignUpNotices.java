package com.witnyx.cloud.web;

import com.witnyx.cloud.alert.AlertMailer;
import com.witnyx.cloud.alert.AlertProperties;
import com.witnyx.cloud.alert.Delivery;
import com.witnyx.cloud.summary.SummaryText;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.Executor;

/**
 * The owner's email about each sign-up (plan M7, ruling M7-5): one plain-text message to the address in
 * {@code witnyx.signup.notify-to}, with the workspace's name, the tenant's id, the person as {@code user:<uuid>} and
 * the time, and never the person's name or address. While that setting is empty there is no notice and no log line.
 * It goes through {@link AlertMailer}, the one mail path, only while alerts are on (their switch checks the mail
 * settings and gives the sender); otherwise one line says that no notice was sent. It is sent after the sign-up
 * has committed, on a virtual thread of its own, so a slow or failing mail server neither delays the person's answer
 * nor undoes their workspace: a failure is logged by the message's id and class names only.
 */
@Component
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class SignUpNotices {

    /** The subject: fixed text, no customer text. */
    static final String SUBJECT = "Witnyx: a new workspace signed up";

    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    private static final Logger log = LoggerFactory.getLogger(SignUpNotices.class);

    private final AlertProperties alerts;
    private final SignUpProperties signUp;
    private final AlertMailer mailer;
    private final Executor executor;

    @Autowired
    public SignUpNotices(AlertProperties alerts, SignUpProperties signUp, AlertMailer mailer) {
        this(alerts, signUp, mailer, task -> Thread.ofVirtual().name("sign-up-notice").start(task));
    }

    /** For tests: {@code executor} runs each notice. */
    SignUpNotices(AlertProperties alerts, SignUpProperties signUp, AlertMailer mailer, Executor executor) {
        this.alerts = alerts;
        this.signUp = signUp;
        this.mailer = mailer;
        this.executor = executor;
    }

    /** Sends the notice on its own thread; never throws. */
    public void sendLater(Notice notice) {
        Objects.requireNonNull(notice, "notice");
        try {
            executor.execute(() -> send(notice));
        } catch (RuntimeException e) {
            log.error("sign-up: the owner's notice could not be started: {}", e.getClass().getName());
        }
    }

    /** Sends the notice now, outside any transaction; never throws. */
    void send(Notice notice) {
        String notifyTo = signUp.notifyTo();
        if (notifyTo.isEmpty()) {
            return;
        }
        if (!alerts.enabled()) {
            log.warn("sign-up: no notice was sent to the owner: alerts are off, and only they send mail");
            return;
        }
        UUID messageId = UUID.randomUUID();
        try {
            Delivery delivery = mailer.send(alerts.from(), notifyTo, SUBJECT, text(notice), messageId);
            if (delivery == Delivery.ACCEPTED) {
                log.info("sign-up: the owner's notice {} was accepted", messageId);
            } else {
                log.warn("sign-up: the owner's notice {} was not accepted ({})", messageId, delivery.wireName());
            }
        } catch (RuntimeException e) {
            log.error("sign-up: the owner's notice {} failed with {}", messageId, e.getClass().getName());
        }
    }

    /** The message: the workspace's name made safe and cut, the ids and the time; no name and no address. */
    static String text(Notice notice) {
        return "A new workspace signed up for the Witnyx beta.\n"
                + "\n"
                + "Workspace: " + SummaryText.outside(notice.workspaceName()) + "\n"
                + "Tenant: " + notice.tenant() + "\n"
                + "Person: " + notice.actor() + "\n"
                + "Time: " + TIME.format(notice.at()) + "\n"
                + "\n"
                + "The person's name and email address are not in this message. The sign-up runbook says how to\n"
                + "look them up, and how to change the caps or switch sign-up off.\n";
    }

    /**
     * One sign-up.
     *
     * @param tenant        the new tenant
     * @param actor         the person, {@code user:<uuid>}
     * @param workspaceName the workspace's name, customer text
     * @param at            when the workspace was made
     */
    public record Notice(UUID tenant, String actor, String workspaceName, Instant at) {

        public Notice {
            Objects.requireNonNull(tenant, "tenant");
            Objects.requireNonNull(actor, "actor");
            Objects.requireNonNull(workspaceName, "workspaceName");
            Objects.requireNonNull(at, "at");
        }

        /** The ids and the time only: the name is customer text. */
        @Override
        public String toString() {
            return "Notice[tenant=" + tenant + ", actor=" + actor + ", at=" + at + "]";
        }
    }
}
