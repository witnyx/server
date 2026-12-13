package com.witnyx.cloud.dossier;

import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * One finding and its whole history, from the tenant chain (ruling 2), never from the {@code findings} table.
 *
 * @param finding         the finding's id
 * @param service         the service's id
 * @param serviceName     the service's name (customer text)
 * @param environment     the production environment (customer text)
 * @param ids             the vulnerability's identifiers as the {@code finding_opened} entry names them
 * @param idsCut          the entry's {@code idsCut}: more identifiers existed than it lists
 * @param component       the component the finding was opened for
 * @param opened          the {@code finding_opened} entry
 * @param exploitedAtOpen the entry's own {@code exploited} flag, shown as "exploited when opened"
 * @param basis           the ledger rows the radar matched
 * @param notAffected     the not-affected decisions recorded for it
 * @param alerts          the {@code alert_sent} entries that list it
 * @param acknowledged    the {@code alert_acknowledged} entry, or null
 * @param closed          the {@code fixed}, {@code removed} or {@code not_applicable} entry, or null while open
 * @param clock           the response clock from those entries (ruling 11)
 * @param knownWhen       today's ledger answer (ruling 7), or null when it shares no identifier with the finding
 */
public record FindingRecord(
        UUID finding,
        UUID service,
        String serviceName,
        String environment,
        List<String> ids,
        boolean idsCut,
        ComponentRef component,
        EntryRef opened,
        boolean exploitedAtOpen,
        List<BasisRef> basis,
        List<NotAffectedRecord> notAffected,
        List<AlertRecord> alerts,
        AckRecord acknowledged,
        CloseRecord closed,
        ClockRecord clock,
        KnownWhenRecord knownWhen) {

    public FindingRecord {
        Objects.requireNonNull(finding, "finding");
        Objects.requireNonNull(service, "service");
        Objects.requireNonNull(serviceName, "serviceName");
        Objects.requireNonNull(environment, "environment");
        ids = List.copyOf(Objects.requireNonNull(ids, "ids"));
        Objects.requireNonNull(component, "component");
        Objects.requireNonNull(opened, "opened");
        basis = List.copyOf(Objects.requireNonNull(basis, "basis"));
        notAffected = List.copyOf(Objects.requireNonNull(notAffected, "notAffected"));
        alerts = List.copyOf(Objects.requireNonNull(alerts, "alerts"));
        Objects.requireNonNull(clock, "clock");
    }

    /** This finding with {@code knownWhen} in place of its own; everything else is the same. */
    public FindingRecord withKnownWhen(KnownWhenRecord knownWhen) {
        return new FindingRecord(finding, service, serviceName, environment, ids, idsCut, component, opened,
                exploitedAtOpen, basis, notAffected, alerts, acknowledged, closed, clock, knownWhen);
    }
}
