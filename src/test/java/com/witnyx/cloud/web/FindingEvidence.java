package com.witnyx.cloud.web;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * The later evidence entries of a finding, for the web app's tests (plan C5A, Task 3), with the subjects their
 * writers give them: {@code not_affected_recorded} ({@code Radar}), {@code alert_sent} ({@code AlertDispatcher}),
 * {@code alert_acknowledged} ({@code Acknowledgements}) and {@code fixed} or {@code removed} ({@code Remediation}).
 * Only the entries are written: the {@code findings} and {@code alert_deliveries} projections are left as they are,
 * since the answers under test read these events from the tenant chain. Times come from the injected clock, through
 * {@link EvidenceLog}. Each entry is appended in its tenant's scope, as row-level security asks (plan M9b).
 */
final class FindingEvidence {

    private final EvidenceLog evidence;
    private final TenantDirectory directory;
    private final TenantScope scope;

    FindingEvidence(EvidenceLog evidence, TenantDirectory directory, TenantScope scope) {
        this.evidence = evidence;
        this.directory = directory;
        this.scope = scope;
    }

    /** A deploy's report marked the finding not affected: its decision 0, in a report artefact of its own. */
    EvidenceEntry notAffected(UUID tenant, UUID finding, UUID deploy) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("finding", finding.toString());
        subject.put("deploy", deploy.toString());
        subject.put("reportFinding", 0);
        String report = Sha256.hex(UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8));
        return append(tenant, EvidenceType.NOT_AFFECTED_RECORDED, subject, List.of(new ArtefactRef("report", report)),
                "system");
    }

    /**
     * One alert email to {@code recipient} listing the findings for {@code reason}; its message id.
     *
     * @param delivery {@code accepted}, {@code refused} or {@code failed}
     * @param reason   {@code new} or {@code exploited}
     */
    UUID alert(UUID tenant, String recipient, String delivery, String reason, UUID... findings) {
        UUID message = UUID.randomUUID();
        List<Map<String, Object>> listed = new ArrayList<>();
        for (UUID finding : findings) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("finding", finding.toString());
            item.put("reason", reason);
            listed.add(item);
        }
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("message", message.toString());
        subject.put("recipient", recipient);
        subject.put("delivery", delivery);
        subject.put("findings", listed);
        append(tenant, EvidenceType.ALERT_SENT, subject, List.of(), "system");
        return message;
    }

    /** {@code actor} acknowledged the finding through the link of {@code message}. */
    EvidenceEntry acknowledged(UUID tenant, UUID finding, UUID message, String actor) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("finding", finding.toString());
        subject.put("message", message.toString());
        return append(tenant, EvidenceType.ALERT_ACKNOWLEDGED, subject, List.of(), actor);
    }

    /**
     * {@code deploy}, already in the chain, closed the finding.
     *
     * @param as {@link EvidenceType#FIXED} or {@link EvidenceType#REMOVED}
     */
    EvidenceEntry closed(UUID tenant, UUID finding, UUID deploy, EvidenceType as) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("finding", finding.toString());
        subject.put("deploy", deploy.toString());
        return append(tenant, as, subject, List.of(), "system");
    }

    private EvidenceEntry append(UUID tenant, EvidenceType type, Map<String, Object> subject,
                                 List<ArtefactRef> artefacts, String actor) {
        long chain = directory.tenant(tenant).orElseThrow().evidenceChainId();
        return scope.call(tenant, () -> evidence.append(chain, type, subject, artefacts, actor));
    }
}
