package com.witnyx.cloud.alert;

/**
 * What the SMTP server answered to one alert email (ruling 13). It is recorded on the {@code alert_sent} entry and
 * in {@code alert_deliveries}, and decides whether the email is tried again (ruling 10).
 */
public enum Delivery {

    /** The server took the message: a 250 after its data. */
    ACCEPTED("accepted"),
    /** The server refused the recipient or the message for good (a 5xx reply to RCPT or DATA): not tried again. */
    REFUSED("refused"),
    /** Anything else: a 4xx reply, a timeout, no connection, a refused login. Tried again in a later run. */
    FAILED("failed");

    private final String wireName;

    Delivery(String wireName) {
        this.wireName = wireName;
    }

    /** The name in evidence and in {@code alert_deliveries.delivery}. */
    public String wireName() {
        return wireName;
    }
}
