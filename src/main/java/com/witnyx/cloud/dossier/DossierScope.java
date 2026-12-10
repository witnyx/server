package com.witnyx.cloud.dossier;

import com.witnyx.cloud.feeds.Identifiers;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * What a dossier covers (ruling 1): one service and a period [{@code from}, {@code to}), or one vulnerability,
 * compared case-insensitively by its readers. The members the kind does not use are null. The canonical
 * constructor keeps the same rules as the two factories, so no scope mixes the two kinds.
 *
 * @param kind          which of the two
 * @param service       the service, for {@link Kind#SERVICE}
 * @param vulnerability the identifier, as given, for {@link Kind#VULNERABILITY}
 * @param from          the start of the period, included, for {@link Kind#SERVICE}
 * @param to            the end of the period, excluded, for {@link Kind#SERVICE}
 */
public record DossierScope(Kind kind, UUID service, String vulnerability, Instant from, Instant to) {

    /** The two kinds of scope. */
    public enum Kind {
        SERVICE("service"),
        VULNERABILITY("vulnerability");

        private final String wireName;

        Kind(String wireName) {
            this.wireName = wireName;
        }

        /** The name written into {@code dossier.json}. */
        public String wireName() {
            return wireName;
        }
    }

    public DossierScope {
        Objects.requireNonNull(kind, "kind");
        from = Dossier.millis(from);
        to = Dossier.millis(to);
        if (kind == Kind.SERVICE) {
            Objects.requireNonNull(service, "service");
            Objects.requireNonNull(from, "from");
            Objects.requireNonNull(to, "to");
            if (vulnerability != null) {
                throw new IllegalArgumentException("a service scope has no vulnerability");
            }
            if (!from.isBefore(to)) {
                throw new IllegalArgumentException("from must be before to");
            }
        } else {
            if (vulnerability == null || !Identifiers.OSV_ID.matcher(vulnerability).matches()) {
                throw new IllegalArgumentException("vulnerability must be an identifier");
            }
            if (service != null || from != null || to != null) {
                throw new IllegalArgumentException("a vulnerability scope has no service or period");
            }
        }
    }

    /** One service over [{@code from}, {@code to}); both are cut to milliseconds before they are compared. */
    public static DossierScope service(UUID service, Instant from, Instant to) {
        return new DossierScope(Kind.SERVICE, service, null, from, to);
    }

    /** One vulnerability, by an identifier that matches {@code [A-Za-z][A-Za-z0-9._:-]{1,127}}. */
    public static DossierScope vulnerability(String id) {
        return new DossierScope(Kind.VULNERABILITY, null, id, null, null);
    }
}
