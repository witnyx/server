package com.witnyx.cloud.alert;

import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.radar.Finding;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Reads and records acknowledgements for verified acknowledge tokens (rulings 12 and 14). Everything runs in the
 * scope of the token's tenant, so a token signed for one tenant never reaches another tenant's finding: that
 * finding is simply not there. The caller checks the token's signature and expiry first ({@link AckTokens}).
 */
@Service
public class Acknowledgements {

    private final FindingStore findings;
    private final IdentityDirectory identities;
    private final TenantDirectory directory;
    private final EvidenceLog evidence;
    private final TenantScope scope;

    public Acknowledgements(FindingStore findings, IdentityDirectory identities, TenantDirectory directory,
                            EvidenceLog evidence, TenantScope scope) {
        this.findings = findings;
        this.identities = identities;
        this.directory = directory;
        this.evidence = evidence;
        this.scope = scope;
    }

    /**
     * What the confirmation page shows of the token's finding. Empty when the finding or the person no longer
     * exists, as {@link #acknowledge} would answer {@link AckOutcome#GONE}.
     */
    public Optional<AckView> view(AckToken token) {
        Objects.requireNonNull(token, "token");
        UUID tenant = token.tenant();
        return scope.call(tenant, () -> {
            Optional<Finding> found = findings.find(tenant, token.finding());
            if (found.isEmpty() || identities.resolve(tenant, actor(token)).isEmpty()) {
                return Optional.empty();
            }
            Finding finding = found.get();
            return directory.service(tenant, finding.serviceId())
                    .map(service -> new AckView(service.name(), finding.environment(), finding.ids(),
                            finding.open(), finding.acknowledgedSeq() != null));
        });
    }

    /**
     * Records the acknowledgement of the token's finding by the person it was sent to, in one transaction: the
     * finding's row is locked, the person must still exist, then an open finding not yet acknowledged gets an
     * {@code alert_acknowledged} entry (subject {@code finding} and {@code message}, actor {@code user:<identity>})
     * and its acknowledged mark with that entry's seq and time. A finding that is both acknowledged and closed
     * answers {@link AckOutcome#ALREADY_ACKNOWLEDGED}. Two acknowledgements at once take turns on the row lock, so
     * exactly one records.
     */
    public AckOutcome acknowledge(AckToken token) {
        Objects.requireNonNull(token, "token");
        UUID tenant = token.tenant();
        String actor = actor(token);
        return scope.call(tenant, () -> {
            Optional<Finding> locked = findings.lock(tenant, token.finding());
            if (locked.isEmpty() || identities.resolve(tenant, actor).isEmpty()) {
                return AckOutcome.GONE;
            }
            Finding finding = locked.get();
            if (finding.acknowledgedSeq() != null) {
                return AckOutcome.ALREADY_ACKNOWLEDGED;
            }
            if (!finding.open()) {
                return AckOutcome.CLOSED;
            }
            long chain = directory.tenant(tenant).orElseThrow().evidenceChainId();
            Map<String, Object> subject = new LinkedHashMap<>();
            subject.put("finding", finding.id().toString());
            subject.put("message", token.message().toString());
            EvidenceEntry entry = evidence.append(chain, EvidenceType.ALERT_ACKNOWLEDGED, subject, List.of(), actor);
            findings.markAcknowledged(tenant, finding.id(), entry.seq(), actor, entry.recordedAt());
            return AckOutcome.ACKNOWLEDGED;
        });
    }

    /** The token's person as evidence names them; a UUID's text is lowercase, as the actor pattern wants. */
    private static String actor(AckToken token) {
        return "user:" + token.identity();
    }
}
