package com.witnyx.cloud.ledger;

import java.util.Objects;

/**
 * A stored document the ledger cannot use. Checked, so every parser says what it rejects. The message is the
 * rejection's fixed reason and there is no cause, so nothing from the document travels with it.
 */
public class LedgerRejectedException extends Exception {

    private final Rejection rejection;

    public LedgerRejectedException(Rejection rejection) {
        super(Objects.requireNonNull(rejection, "rejection").reason());
        this.rejection = rejection;
    }

    public Rejection rejection() {
        return rejection;
    }
}
