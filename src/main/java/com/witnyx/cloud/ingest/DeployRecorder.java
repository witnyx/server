package com.witnyx.cloud.ingest;

import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.tenant.ServiceInfo;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import org.springframework.jdbc.core.SqlTypeValue;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Records an accepted upload (spec sections 6.1 and 7, ruling 4). In one transaction, scoped to the key's tenant:
 * the three parts are stored as artefacts first (outside the transaction, so no connection is held during the disk
 * writes), then one {@code upload_gap_reported} entry per reported gap in the order
 * sent, then the {@code deploy} entry, all on the tenant's chain with the actor {@code system} (a key is not a
 * person; its prefix is in the subject), then the deploy row and its component rows. Either all of it is recorded
 * or none of it: an artefact stored before a failure stays in the store, unreferenced, which is harmless.
 * <p>
 * Every subject value is fixed vocabulary, an ID, a count or a value that passed the contract's rules, except
 * {@code sbomSpecVersion}, which {@link SbomIntake} keeps only when version-shaped. Component names and versions never go
 * into evidence (ruling 11).
 */
@Service
public class DeployRecorder {

    private static final DateTimeFormatter MILLIS =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    private static final String ACTOR = "system";

    /** One statement, as {@code AnchorService} writes an anchor and its leaves: the deploy row and its components. */
    private static final String INSERT_DEPLOY = """
            WITH deploy AS (
                INSERT INTO deploys
                    (id, tenant_id, service_id, environment, event, commit_sha, reported_at, received_at,
                     sbom_sha256, report_sha256, metadata_sha256, sbom_format, component_count,
                     evidence_chain_id, evidence_seq, api_key_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                RETURNING id, tenant_id),
            components AS (
                INSERT INTO deploy_components (deploy_id, tenant_id, position, purl, name, version)
                SELECT deploy.id, deploy.tenant_id, c.position, c.purl, c.name, c.version
                FROM deploy, unnest(?::integer[], ?::text[], ?::text[], ?::text[])
                    AS c (position, purl, name, version))
            SELECT id FROM deploy""";

    private static final String KEY_STILL_ACTIVE =
            "SELECT 1 FROM api_keys WHERE id = ? AND revoked_at IS NULL FOR SHARE";

    private final TenantScope scope;
    private final TenantDirectory directory;
    private final EvidenceLog evidence;
    private final ArtefactStore artefacts;
    private final JdbcClient jdbc;

    public DeployRecorder(TenantScope scope, TenantDirectory directory, EvidenceLog evidence, ArtefactStore artefacts,
                          JdbcClient jdbc) {
        this.scope = scope;
        this.directory = directory;
        this.evidence = evidence;
        this.artefacts = artefacts;
        this.jdbc = jdbc;
    }

    /**
     * Records the upload and returns what the response reports.
     *
     * @param metadataBytes the {@code metadata} part exactly as received, which {@code metadata} was parsed from
     * @param sbomBytes     the {@code sbom} part exactly as received, which {@code sbom} was read from
     * @param reportBytes   the {@code report} part, already checked, or null when none was sent
     * @throws IllegalArgumentException when {@code sbom} was not read from {@code sbomBytes}; nothing is stored
     * @throws IllegalStateException    when the key's tenant or service does not exist, or the service is not the
     *                                  tenant's: a server bug, since the key lookup found them; nothing is
     *                                  recorded (the artefacts may be stored, unreferenced)
     */
    public DeployReceipt record(ApiKeyPrincipal key, UploadMetadata metadata, byte[] metadataBytes, ParsedSbom sbom,
                                byte[] sbomBytes, byte[] reportBytes) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(metadata, "metadata");
        Objects.requireNonNull(metadataBytes, "metadataBytes");
        Objects.requireNonNull(sbom, "sbom");
        Objects.requireNonNull(sbomBytes, "sbomBytes");
        if (!Sha256.hex(sbomBytes).equals(sbom.sha256())) {
            throw new IllegalArgumentException("the parsed SBOM was not read from these bytes");
        }
        // Stored before the transaction, so no database connection is held during the disk writes, and still
        // durable before the transaction that references them commits.
        String metadataSha256 = artefacts.put(metadataBytes);
        String sbomSha256 = artefacts.put(sbomBytes);
        String reportSha256 = reportBytes == null ? null : artefacts.put(reportBytes);
        return scope.call(key.tenantId(), () -> {
            TenantInfo tenant = directory.tenant(key.tenantId())
                    .orElseThrow(() -> new IllegalStateException("the API key's tenant does not exist"));
            ServiceInfo service = directory.service(key.tenantId(), key.serviceId())
                    .orElseThrow(() -> new IllegalStateException("the API key's service is not one of its tenant's"));

            // The key was checked before the body arrived, which can take minutes: a key revoked meanwhile
            // records nothing (scan F23). FOR SHARE makes a concurrent revocation wait for this transaction.
            if (jdbc.sql(KEY_STILL_ACTIVE).param(key.keyId()).query(Integer.class).optional().isEmpty()) {
                throw new IngestException(IngestError.UNAUTHORIZED);
            }

            List<ArtefactRef> refs = new ArrayList<>();
            refs.add(new ArtefactRef("metadata", metadataSha256));
            refs.add(new ArtefactRef("sbom", sbomSha256));
            if (reportSha256 != null) {
                refs.add(new ArtefactRef("report", reportSha256));
            }

            UUID deployId = UUID.randomUUID();
            long chain = tenant.evidenceChainId();
            for (UploadGap gap : metadata.gaps()) {
                evidence.append(chain, EvidenceType.UPLOAD_GAP_REPORTED, gapSubject(deployId, service, gap, key),
                        List.of(), ACTOR);
            }
            EvidenceEntry entry = evidence.append(chain, EvidenceType.DEPLOY,
                    deploySubject(deployId, service, metadata, sbom, key), refs, ACTOR);

            List<ParsedSbom.ComponentRow> rows = sbom.rows();
            jdbc.sql(INSERT_DEPLOY)
                    .params(deployId, tenant.id(), service.id(), metadata.environment(), metadata.event(),
                            metadata.commit(), timestamptz(metadata.reportedAt()), timestamptz(entry.recordedAt()),
                            sbomSha256, reportSha256, metadataSha256, sbom.format(), sbom.components(),
                            chain, entry.seq(), key.keyId(),
                            array("integer", rows.stream().map(ParsedSbom.ComponentRow::position)
                                    .toArray(Integer[]::new)),
                            array("text", rows.stream().map(ParsedSbom.ComponentRow::purl).toArray(String[]::new)),
                            array("text", rows.stream().map(ParsedSbom.ComponentRow::name).toArray(String[]::new)),
                            array("text", rows.stream().map(ParsedSbom.ComponentRow::version)
                                    .toArray(String[]::new)))
                    .query(UUID.class).single();

            return new DeployReceipt(deployId, service.id(), entry.recordedAt(), entry.seq(), entry.hash(),
                    sbomSha256, sbom.format(), sbom.components(), sbom.componentsWithPurl(), reportSha256,
                    metadata.gaps().size());
        });
    }

    /** The {@code deploy} entry's subject: exactly these keys, null where the upload left a member out. */
    private static Map<String, Object> deploySubject(UUID deployId, ServiceInfo service, UploadMetadata metadata,
                                                     ParsedSbom sbom, ApiKeyPrincipal key) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("deploy", deployId.toString());
        subject.put("service", service.id().toString());
        subject.put("serviceName", service.name());
        subject.put("environment", metadata.environment());
        subject.put("event", metadata.event());
        subject.put("commit", metadata.commit());
        subject.put("reportedAt", millis(metadata.reportedAt()));
        subject.put("client", metadata.clientName() == null
                ? null : metadata.clientName() + " " + metadata.clientVersion());
        subject.put("sbomFormat", sbom.format());
        subject.put("sbomSpecVersion", sbom.specVersion());
        subject.put("components", sbom.components());
        subject.put("componentsWithPurl", sbom.componentsWithPurl());
        subject.put("apiKey", key.prefix());
        subject.put("uploadVersion", 1);
        subject.put("gaps", metadata.gaps().size());
        return subject;
    }

    /**
     * An {@code upload_gap_reported} entry's subject. {@code deploy} is the upload that reported the gap;
     * {@code environment}, {@code event}, {@code commit} and {@code failedAt} are the failed upload's, by the CI's
     * clock (reported by customer).
     */
    private static Map<String, Object> gapSubject(UUID deployId, ServiceInfo service, UploadGap gap,
                                                  ApiKeyPrincipal key) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("deploy", deployId.toString());
        subject.put("service", service.id().toString());
        subject.put("serviceName", service.name());
        subject.put("environment", gap.environment());
        subject.put("event", gap.event());
        subject.put("commit", gap.commit());
        subject.put("failedAt", millis(gap.failedAt()));
        subject.put("reason", gap.reason());
        subject.put("apiKey", key.prefix());
        return subject;
    }

    /** Evidence times: UTC with millisecond precision. */
    private static String millis(Instant instant) {
        return instant == null ? null : MILLIS.format(instant);
    }

    /** Stored times have millisecond precision, as in evidence. */
    private static OffsetDateTime timestamptz(Instant instant) {
        return instant == null
                ? null : OffsetDateTime.ofInstant(instant.truncatedTo(ChronoUnit.MILLIS), ZoneOffset.UTC);
    }

    private static SqlTypeValue array(String elementType, Object[] elements) {
        return (ps, index, sqlType, typeName) ->
                ps.setArray(index, ps.getConnection().createArrayOf(elementType, elements));
    }
}
