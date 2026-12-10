package com.witnyx.cloud.dossier;

import java.time.Instant;
import java.util.Objects;

/**
 * A period of 24 hours or more in which no deploy of the service was recorded in one production environment
 * (ruling 10).
 *
 * @param environment the production environment (customer text)
 * @param from        the period's start or the deploy before the gap
 * @param to          the deploy after the gap or the period's end
 */
public record QuietPeriod(String environment, Instant from, Instant to) {

    public QuietPeriod {
        Objects.requireNonNull(environment, "environment");
        from = Dossier.millis(Objects.requireNonNull(from, "from"));
        to = Dossier.millis(Objects.requireNonNull(to, "to"));
    }
}
