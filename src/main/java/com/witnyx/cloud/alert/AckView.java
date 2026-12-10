package com.witnyx.cloud.alert;

import java.util.List;
import java.util.Objects;

/**
 * What the acknowledge page shows of a finding (ruling 14): its service's name, its environment, its vulnerability
 * identifiers and its state. Nothing else: no tenant name, no person, no package URL.
 *
 * @param serviceName  the service's name
 * @param environment  the production environment
 * @param ids          the vulnerability identifiers, sorted, as the finding stores them
 * @param open         false once a deploy fixed the finding or removed its component
 * @param acknowledged true once someone acknowledged it
 */
public record AckView(String serviceName, String environment, List<String> ids, boolean open, boolean acknowledged) {

    public AckView {
        Objects.requireNonNull(serviceName, "serviceName");
        Objects.requireNonNull(environment, "environment");
        ids = List.copyOf(ids);
    }
}
