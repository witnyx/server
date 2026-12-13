package com.witnyx.cloud.alert;

/** What pressing the acknowledge button did (ruling 14). Only {@link #ACKNOWLEDGED} records anything. */
public enum AckOutcome {

    /** An {@code alert_acknowledged} entry was appended and the finding marked acknowledged. */
    ACKNOWLEDGED,

    /** The finding was acknowledged before, by this link or another; nothing was recorded. */
    ALREADY_ACKNOWLEDGED,

    /** A later deploy closed the finding: fixed, removed or not applicable; nothing was recorded. */
    CLOSED,

    /** The finding, or the person the link was sent to, no longer exists; nothing was recorded. */
    GONE
}
