package com.witnyx.cloud.dossier;

import java.util.Objects;
import java.util.UUID;

/**
 * One {@code alert_sent} entry that lists the finding: one email to one recipient.
 *
 * @param entry         the {@code alert_sent} entry
 * @param message       the email's id
 * @param recipient     the recipient's actor, {@code user:<uuid>}
 * @param recipientName the recipient's display name while their identity exists (customer text), or null
 * @param reason        why the email listed the finding, such as {@code new} or {@code exploited}
 * @param delivery      the wire name of {@code alert.Delivery} ({@code accepted}, {@code refused} or {@code failed}), never the
 *                      server's reply text
 */
public record AlertRecord(
        EntryRef entry,
        UUID message,
        String recipient,
        String recipientName,
        String reason,
        String delivery) {

    public AlertRecord {
        Objects.requireNonNull(entry, "entry");
        Objects.requireNonNull(message, "message");
        Objects.requireNonNull(recipient, "recipient");
        Objects.requireNonNull(reason, "reason");
        Objects.requireNonNull(delivery, "delivery");
    }
}
