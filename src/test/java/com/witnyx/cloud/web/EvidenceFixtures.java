package com.witnyx.cloud.web;

import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.SbomIntake;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.radar.Finding;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;
import org.jspecify.annotations.Nullable;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.UUID;

/**
 * Real evidence for the web app's tests (plan C5A, amendment A20), written as the service writes it: uploads through
 * {@link DeployRecorder} (the {@code deploy} entry, its {@code upload_gap_reported} entries, the {@code deploys} and
 * {@code deploy_components} rows and the artefacts), and findings as {@code Radar} opens them (a
 * {@code finding_opened} entry and its {@code findings} row, in one scope). {@code TenantHistoryReader} reads them as
 * it reads the service's own. Each service uploads with one key, made at its first upload.
 */
public final class EvidenceFixtures {

    /** The time format of upload metadata and evidence subjects. */
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    private final DeployRecorder recorder;
    private final ApiKeys keys;
    private final EvidenceLog evidence;
    private final FindingStore findings;
    private final TenantDirectory directory;
    private final TenantScope scope;
    private final Map<UUID, ApiKeyPrincipal> keyByService = new HashMap<>();

    public EvidenceFixtures(DeployRecorder recorder, ApiKeys keys, EvidenceLog evidence, FindingStore findings,
                            TenantDirectory directory, TenantScope scope) {
        this.recorder = recorder;
        this.keys = keys;
        this.evidence = evidence;
        this.findings = findings;
        this.directory = directory;
        this.scope = scope;
    }

    /**
     * A CycloneDX 1.6 SBOM with one library per package URL, in order; a null package URL gives a library without
     * one. With no package URL at all, it lists one library without one: an SBOM must list a component.
     */
    public static byte[] sbom(@Nullable String... purls) {
        String[] listed = purls.length == 0 ? new String[] {null} : purls;
        StringBuilder components = new StringBuilder();
        for (int i = 0; i < listed.length; i++) {
            components.append(i == 0 ? "" : ",")
                    .append("{\"type\":\"library\",\"name\":\"component-").append(i)
                    .append("\",\"version\":\"1.0.").append(i).append("\"")
                    .append(listed[i] == null ? "" : ",\"purl\":\"" + listed[i] + "\"")
                    .append("}");
        }
        return ("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:" + UUID.randomUUID()
                + "\",\"version\":1,\"components\":[" + components + "]}").getBytes(StandardCharsets.UTF_8);
    }

    /** The upload key this fixture uses for {@code service}, made the first time. */
    public ApiKeyPrincipal key(UUID tenant, UUID service) {
        return keyByService.computeIfAbsent(service, created -> {
            NewApiKey key = keys.create(tenant, service);
            return new ApiKeyPrincipal(key.id(), key.prefix(), tenant, service);
        });
    }

    /**
     * An upload as the contract receives it: {@code metadata} (upload metadata JSON, version 1), the SBOM and an
     * optional report, recorded at the injected clock's time.
     */
    public DeployReceipt upload(UUID tenant, UUID service, String metadata, byte[] sbom, byte @Nullable [] report) {
        byte[] bytes = metadata.getBytes(StandardCharsets.UTF_8);
        return recorder.record(key(tenant, service), UploadMetadata.parse(bytes), bytes, SbomIntake.read(sbom), sbom,
                report);
    }

    /** A {@code deploy} event to {@code environment}, with no commit, CI time, client or gap. */
    public DeployReceipt deploy(UUID tenant, UUID service, String environment, @Nullable String... purls) {
        return upload(tenant, service, "{\"uploadVersion\":1,\"environment\":\"" + environment
                + "\",\"event\":\"deploy\"}", sbom(purls), null);
    }

    /**
     * A {@code deploy} event to {@code environment} whose metadata reports one earlier failed upload to the same
     * environment: the {@code upload_gap_reported} entry, then the {@code deploy} entry.
     *
     * @param reason one of the contract's reasons: network, timeout, http_status, rate_limited, rejected, other
     */
    public DeployReceipt gap(UUID tenant, UUID service, String environment, String reason, Instant failedAt,
                             @Nullable String... purls) {
        return upload(tenant, service, "{\"uploadVersion\":1,\"environment\":\"" + environment
                + "\",\"event\":\"deploy\",\"gaps\":[{\"failedAt\":\"" + TIME.format(failedAt)
                + "\",\"environment\":\"" + environment + "\",\"event\":\"deploy\",\"reason\":\"" + reason
                + "\"}]}", sbom(purls), null);
    }

    /** As {@link #openFinding(UUID, UUID, String, UUID, int, boolean, List)}, not exploited. */
    public Finding openFinding(UUID tenant, UUID service, String environment, UUID deploy, int position,
                               String... ids) {
        return openFinding(tenant, service, environment, deploy, position, false, List.of(ids));
    }

    /**
     * Opens a finding on the component at {@code position} of {@code deploy}, as {@code Radar} does: the
     * {@code finding_opened} entry (actor {@code system}, no basis) and the {@code findings} row with that entry's
     * seq and time. An exploited finding is marked exploited by {@code cisa-kev} as of the entry's time.
     *
     * @param ids the vulnerability's identifiers, 1 to 50; they are sorted as the radar sorts them
     * @return the finding's row
     */
    public Finding openFinding(UUID tenant, UUID service, String environment, UUID deploy, int position,
                               boolean exploited, List<String> ids) {
        long chain = directory.tenant(tenant).orElseThrow().evidenceChainId();
        List<String> sorted = List.copyOf(new TreeSet<>(ids));
        UUID id = UUID.randomUUID();
        return scope.call(tenant, () -> {
            Map<String, Object> subject = new LinkedHashMap<>();
            subject.put("finding", id.toString());
            subject.put("service", service.toString());
            subject.put("environment", environment);
            subject.put("deploy", deploy.toString());
            subject.put("component", position);
            subject.put("vulnerability", sorted);
            subject.put("idsCut", false);
            subject.put("exploited", exploited);
            subject.put("basis", List.of());
            EvidenceEntry entry = evidence.append(chain, EvidenceType.FINDING_OPENED, subject, List.of(), "system");
            Finding finding = new Finding(id, tenant, service, environment, "fixture:" + deploy + "/" + position,
                    sorted, deploy, position, entry.seq(), entry.recordedAt(),
                    exploited ? entry.recordedAt() : null, exploited ? "cisa-kev" : null,
                    null, null, null, null, null, null, null, null, null);
            findings.insert(finding);
            return finding;
        });
    }
}
