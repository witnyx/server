package com.witnyx.cloud.alert;

import java.time.Instant;
import java.util.UUID;

/**
 * What a signed acknowledge link says (ruling 12): which tenant's finding it is for, which person it was sent to,
 * which email carried it, and when it stops working. The expiry is kept to the second.
 *
 * @param tenant   the tenant
 * @param finding  the finding the link acknowledges
 * @param identity the person the email went to
 * @param message  the {@code alert_sent} email that carried the link
 * @param expires  the first instant at which the link no longer works
 */
public record AckToken(UUID tenant, UUID finding, UUID identity, UUID message, Instant expires) {
}
