package com.witnyx.cloud.alert;

import jakarta.mail.MessagingException;
import jakarta.mail.internet.AddressException;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import org.eclipse.angus.mail.smtp.SMTPAddressFailedException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.mail.MailSendException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Sends one alert email over SMTP and says what the server answered (ruling 13). The message is plain text
 * ({@code text/plain; charset=UTF-8}) with a {@code Date} header from the injected clock, a {@code Message-ID} of
 * {@code <message-uuid@sender-domain>} (the domain of the From address, which the message shows anyway, so the ID
 * reveals nothing new) and {@code Auto-Submitted: auto-generated}, so that out-of-office replies are not sent back.
 * The To header holds the address only, never a name.
 *
 * <p>The answer is {@link Delivery#REFUSED} only when the server refused the recipient as not existing: a 5xx reply
 * to {@code RCPT} whose text carries an enhanced status code {@code 5.1.x} (RFC 3463) right after the reply code. It
 * is also {@code REFUSED} for a recipient address that cannot be written in a header, which no later run can change.
 * Everything else that goes wrong is {@link Delivery#FAILED}, to be tried again and bounded by the attempt limit:
 * a 4xx reply, any other 5xx reply (to {@code RCPT} without {@code 5.1.x}, to {@code MAIL}, to {@code DATA} or after
 * the data, to the login), since those can be about this service's own account, a timeout, a dropped or refused
 * connection. The reply comes from Angus Mail's {@link SMTPAddressFailedException}, thrown for {@code RCPT} only.
 *
 * <p>Nothing an SMTP server says reaches a log line: a failure logs the message's ID, the outcome and the class
 * names of the exceptions, never a message, since those hold the server's reply and the recipient's address.
 */
@Component
public class AlertMailer {

    private static final Logger LOG = LoggerFactory.getLogger(AlertMailer.class);
    private static final DateTimeFormatter DATE =
            DateTimeFormatter.ofPattern("EEE, d MMM uuuu HH:mm:ss xx", Locale.ENGLISH).withZone(ZoneOffset.UTC);
    /** How many causes the classification and the log line look at. */
    private static final int MAX_CHAIN = 10;
    /** A reply line: three digits, a space or hyphen, then 5.1.x. */
    private static final Pattern NO_SUCH_ADDRESS = Pattern.compile("(?m)^5\\d\\d[ -]5\\.1\\.\\d{1,3}(?:\\s|$)");

    private final JavaMailSender sender;
    private final Clock clock;

    public AlertMailer(JavaMailSender sender, Clock clock) {
        this.sender = sender;
        this.clock = clock;
    }

    /**
     * Sends the email to one recipient. Never throws for an SMTP, network or address problem: it answers with the
     * outcome and logs one warning when the email was not accepted.
     *
     * @param from      the sender address ({@code witnyx.alerts.from})
     * @param to        the recipient's address
     * @param subject   the subject, ASCII text without line breaks
     * @param text      the plain-text body
     * @param messageId the email's ID, which the {@code alert_sent} entry records
     */
    public Delivery send(String from, String to, String subject, String text, UUID messageId) {
        Objects.requireNonNull(subject, "subject");
        Objects.requireNonNull(text, "text");
        Objects.requireNonNull(messageId, "messageId");
        InternetAddress fromAddress;
        InternetAddress toAddress;
        try {
            fromAddress = address(from);
        } catch (AddressException e) {
            return logged(messageId, Delivery.FAILED, e);
        }
        try {
            toAddress = address(to);
        } catch (AddressException e) {
            return logged(messageId, Delivery.REFUSED, e);
        }
        MimeMessage message = sender.createMimeMessage();
        try {
            message.setHeader("Date", DATE.format(clock.instant()));
            message.setFrom(fromAddress);
            message.setRecipient(MimeMessage.RecipientType.TO, toAddress);
            message.setSubject(subject, "UTF-8");
            message.setHeader("Message-ID", "<" + messageId + "@" + domain(fromAddress) + ">");
            message.setHeader("Auto-Submitted", "auto-generated");
            message.setText(text, "UTF-8");
        } catch (MessagingException e) {
            return logged(messageId, Delivery.FAILED, e);
        }
        try {
            sender.send(message);
            return Delivery.ACCEPTED;
        } catch (RuntimeException e) {
            return logged(messageId, classify(e), e);
        }
    }

    /**
     * {@code REFUSED} only when the server said the recipient's address does not exist or is not valid; {@code FAILED}
     * for anything else, a refused login included.
     */
    private static Delivery classify(RuntimeException failure) {
        for (Throwable cause : chain(failure)) {
            if (refusesRecipient(cause)) {
                return Delivery.REFUSED;
            }
        }
        return Delivery.FAILED;
    }

    /**
     * True for a 5xx reply to {@code RCPT} (Angus Mail throws {@link SMTPAddressFailedException} for that command
     * only) whose text starts, right after the three-digit code, with an enhanced status code of class 5 and subject
     * 1 ({@code 5.1.x}, RFC 3463), as in {@code 550 5.1.1 ...} or {@code 550-5.1.1 ...}. Any other 5xx reply, to
     * {@code RCPT} without that code, to {@code MAIL}, to {@code DATA} or after the data, can be about this
     * service's own account (relay denied, sender not verified), so it is not a refusal. The reply text is outside
     * text: it is matched here and goes nowhere else.
     */
    private static boolean refusesRecipient(Throwable cause) {
        if (cause instanceof SMTPAddressFailedException recipient) {
            int code = recipient.getReturnCode();
            String reply = recipient.getMessage();
            return code >= 500 && code <= 599 && reply != null && NO_SUCH_ADDRESS.matcher(reply).find();
        }
        return false;
    }

    /**
     * The failure and its causes, outermost first, at most {@link #MAX_CHAIN}. A {@link MailSendException} without a
     * cause keeps the failure of the message in its failed-message map, which is followed instead.
     */
    private static List<Throwable> chain(Throwable failure) {
        List<Throwable> chain = new ArrayList<>();
        Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        Throwable current = failure;
        while (current != null && chain.size() < MAX_CHAIN && seen.add(current)) {
            chain.add(current);
            Throwable next = current.getCause();
            if (next == null && current instanceof MailSendException send && !send.getFailedMessages().isEmpty()) {
                next = send.getFailedMessages().values().iterator().next();
            }
            current = next;
        }
        return chain;
    }

    /** One address, as given, without a display name. */
    private static InternetAddress address(String text) throws AddressException {
        if (text == null) {
            throw new AddressException("no address");
        }
        InternetAddress address = new InternetAddress(text, true);
        if (address.getPersonal() != null || !text.equals(address.getAddress())) {
            throw new AddressException("not a plain address");
        }
        return address;
    }

    private static String domain(InternetAddress address) {
        String text = address.getAddress();
        return text.substring(text.lastIndexOf('@') + 1);
    }

    private static Delivery logged(UUID messageId, Delivery delivery, Throwable failure) {
        List<String> names = chain(failure).stream().map(cause -> cause.getClass().getName()).toList();
        LOG.warn("alerts: email {} {} ({})", messageId, delivery.wireName(), String.join(" < ", names));
        return delivery;
    }
}
