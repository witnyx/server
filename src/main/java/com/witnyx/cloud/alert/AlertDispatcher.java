package com.witnyx.cloud.alert;

import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.radar.Finding;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.radar.ProductionDeploy;
import com.witnyx.cloud.radar.ProductionDeploys;
import com.witnyx.cloud.tenant.Identity;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.ServiceInfo;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;

/**
 * Sends the alert emails of one tenant (spec section 5; plan C3, rulings 3, 9, 10, 11 and 13). One run:
 * <ol>
 *   <li>decides, in one tenant scope, what each recipient gets: every open finding of their services that is not
 *       marked not affected for its latest deploy, and that is not acknowledged unless it is known exploited, with
 *       a reason. The reason is {@code exploited} when the finding is known exploited and no email with that reason
 *       reached the recipient, or else {@code new} when it is not acknowledged and no email about it reached them
 *       at all. An acknowledged finding that is known exploited gets {@code exploited} only (plan M9b, ruling 4).
 *       An email that failed is tried again, at most {@code max-attempts} times per finding, recipient and reason;
 *       one that was refused is not tried again;</li>
 *   <li>builds one email per recipient for the open findings and one for the acknowledged ones, each of at most
 *       {@code max-findings-per-message} findings (exploited ones first, then in the order they opened; the rest
 *       wait for a later run). Each open finding has one signed acknowledge link, valid for {@code ack-valid-for}
 *       from now; an acknowledged finding has no link and mints no token. The address comes from the identity
 *       table at this moment, so an erased person gets nothing;</li>
 *   <li>sends each email with no transaction open, since an SMTP exchange can take a while;</li>
 *   <li>records each email in a scope of its own: one {@code alert_sent} entry naming the email, the recipient's
 *       actor, the SMTP outcome and its findings with their reasons, and one {@code alert_deliveries} row per
 *       finding.</li>
 * </ol>
 * Evidence and the log never hold an email address, a name or a package URL. With alerts disabled, a run does
 * nothing at all.
 */
@Service
public class AlertDispatcher {

    /** The reason of a first alert about a finding. */
    static final String NEW = "new";
    /** The reason of an alert about a finding that has become known exploited. */
    static final String EXPLOITED = "exploited";

    private static final Logger LOG = LoggerFactory.getLogger(AlertDispatcher.class);
    private static final String ACTOR = "system";
    private static final String ACTOR_PREFIX = "user:";

    /** The package URL of each open finding's component, but not of a finding acknowledged and not exploited. */
    private static final String PURLS = """
            SELECT f.id, c.purl
            FROM findings f
            JOIN deploy_components c
              ON c.deploy_id = f.opened_deploy AND c.position = f.opened_component AND c.tenant_id = f.tenant_id
            WHERE f.tenant_id = ? AND f.closed_as IS NULL
              AND (f.acknowledged_seq IS NULL OR f.exploited_as_of IS NOT NULL)
            """;

    /** The earlier emails about each open finding (as above), counted per recipient and reason. */
    private static final String DELIVERIES = """
            SELECT d.finding_id, d.recipient, d.reason, count(*) AS attempts,
                   count(*) FILTER (WHERE d.delivery = 'accepted') AS accepted,
                   count(*) FILTER (WHERE d.delivery = 'refused') AS refused
            FROM alert_deliveries d
            JOIN findings f ON f.id = d.finding_id AND f.tenant_id = d.tenant_id
            WHERE d.tenant_id = ? AND f.closed_as IS NULL
              AND (f.acknowledged_seq IS NULL OR f.exploited_as_of IS NOT NULL)
            GROUP BY d.finding_id, d.recipient, d.reason
            """;

    private static final String INSERT_DELIVERY = """
            INSERT INTO alert_deliveries
                (tenant_id, message_id, finding_id, recipient, reason, delivery, alert_seq, attempted_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """;

    private final AlertProperties properties;
    private final AlertRecipients recipients;
    private final FindingStore findings;
    private final ProductionDeploys deploys;
    private final IdentityDirectory identities;
    private final TenantDirectory directory;
    private final TenantScope scope;
    private final EvidenceLog evidence;
    private final AckTokens tokens;
    private final AlertMailer mailer;
    private final JdbcClient jdbc;
    private final List<String> environments;
    private final Clock clock;

    public AlertDispatcher(AlertProperties properties, AlertRecipients recipients, FindingStore findings,
                           ProductionDeploys deploys, IdentityDirectory identities, TenantDirectory directory,
                           TenantScope scope, EvidenceLog evidence, AckTokens tokens, AlertMailer mailer,
                           JdbcClient jdbc, LedgerProperties ledger, Clock clock) {
        this.properties = properties;
        this.recipients = recipients;
        this.findings = findings;
        this.deploys = deploys;
        this.identities = identities;
        this.directory = directory;
        this.scope = scope;
        this.evidence = evidence;
        this.tokens = tokens;
        this.mailer = mailer;
        this.jdbc = jdbc;
        this.environments = ledger.productionEnvironments();
        this.clock = clock;
    }

    /**
     * Sends the tenant's alert emails and records them; nothing when alerts are disabled. A failure while recording
     * stops the run; the emails recorded before it stay recorded.
     *
     * @throws IllegalArgumentException for an unknown tenant
     * @throws IllegalStateException    when called inside a transaction: emails are sent outside any
     */
    public DispatchResult dispatchTenant(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        if (!properties.enabled()) {
            return DispatchResult.NONE;
        }
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            throw new IllegalStateException("alerts are sent outside any transaction");
        }
        TenantInfo info = directory.tenant(tenant).orElseThrow(() -> new IllegalArgumentException("unknown tenant"));
        Plan plan = scope.call(tenant, () -> plan(tenant));
        int accepted = 0;
        int refused = 0;
        int failed = 0;
        for (Email email : plan.emails()) {
            Delivery delivery = mailer.send(properties.from(), email.address(), email.subject(), email.text(),
                    email.id());
            scope.run(tenant, () -> record(tenant, info.evidenceChainId(), email, delivery));
            switch (delivery) {
                case ACCEPTED -> accepted++;
                case REFUSED -> refused++;
                case FAILED -> failed++;
            }
        }
        DispatchResult result = new DispatchResult(plan.emails().size(), accepted, refused, failed, plan.waiting());
        if (result.messages() > 0 || result.waiting() > 0) {
            LOG.info("alerts: tenant {}: {} emails ({} accepted, {} refused, {} failed), {} findings waiting",
                    tenant, result.messages(), accepted, refused, failed, result.waiting());
        }
        return result;
    }

    /** Inside the tenant's scope: who gets which findings, as ready-to-send emails. */
    private Plan plan(UUID tenant) {
        Map<UUID, String> serviceNames = new HashMap<>();
        for (ServiceInfo service : directory.services(tenant)) {
            serviceNames.put(service.id(), service.name());
        }
        Map<ServiceEnvironment, UUID> latest = new HashMap<>();
        for (ProductionDeploy deploy : deploys.latest(tenant, environments)) {
            latest.put(new ServiceEnvironment(deploy.serviceId(), deploy.environment()), deploy.deployId());
        }
        Map<UUID, String> purls = new HashMap<>();
        jdbc.sql(PURLS).param(tenant).query(rs -> {
            purls.put(rs.getObject("id", UUID.class), rs.getString("purl"));
        });
        Map<Attempt, Counts> history = new HashMap<>();
        jdbc.sql(DELIVERIES).param(tenant).query(rs -> {
            history.put(new Attempt(rs.getObject("finding_id", UUID.class), rs.getString("recipient"),
                            rs.getString("reason")),
                    new Counts(rs.getInt("attempts"), rs.getInt("accepted"), rs.getInt("refused")));
        });

        Map<UUID, List<String>> recipientsOf = new HashMap<>();
        Map<String, List<Candidate>> byRecipient = new TreeMap<>();
        for (Finding finding : findings.open(tenant)) {
            UUID latestDeploy = latest.get(new ServiceEnvironment(finding.serviceId(), finding.environment()));
            if ((finding.acknowledgedSeq() != null && finding.exploitedAsOf() == null)
                    || (latestDeploy != null && latestDeploy.equals(finding.notAffectedDeploy()))) {
                continue;
            }
            for (String actor : recipientsOf.computeIfAbsent(finding.serviceId(),
                    service -> recipients.forService(tenant, service))) {
                String reason = reason(finding, actor, history);
                if (reason != null) {
                    byRecipient.computeIfAbsent(actor, key -> new ArrayList<>()).add(new Candidate(finding, reason));
                }
            }
        }

        Instant expires = clock.instant().plus(properties.ackValidFor());
        List<Email> emails = new ArrayList<>();
        int waiting = 0;
        for (Map.Entry<String, List<Candidate>> entry : byRecipient.entrySet()) {
            String actor = entry.getKey();
            Optional<Identity> person = identities.resolve(tenant, actor);
            if (person.isEmpty()) {
                continue;
            }
            UUID identity = UUID.fromString(actor.substring(ACTOR_PREFIX.length()));
            // Open findings and acknowledged exploited ones go in emails of their own, each with its own cut.
            for (boolean acknowledged : new boolean[] {false, true}) {
                List<Candidate> candidates = new ArrayList<>();
                for (Candidate candidate : entry.getValue()) {
                    if ((candidate.finding().acknowledgedSeq() != null) == acknowledged) {
                        candidates.add(candidate);
                    }
                }
                if (candidates.isEmpty()) {
                    continue;
                }
                candidates.sort(Comparator.comparing(candidate -> !candidate.reason().equals(EXPLOITED)));
                List<Candidate> chosen = List.copyOf(
                        candidates.subList(0, Math.min(candidates.size(), properties.maxFindingsPerMessage())));
                int rest = candidates.size() - chosen.size();
                waiting += rest;
                UUID id = UUID.randomUUID();
                List<AlertMessages.Item> items = new ArrayList<>();
                for (Candidate candidate : chosen) {
                    Finding finding = candidate.finding();
                    String link = acknowledged ? null
                            : tokens.link(new AckToken(tenant, finding.id(), identity, id, expires));
                    items.add(new AlertMessages.Item(candidate.reason(), serviceNames.get(finding.serviceId()),
                            finding.environment(), finding.ids(), finding.exploitedAsOf(), finding.exploitedSource(),
                            purls.getOrDefault(finding.id(), ""), link,
                            acknowledged ? finding.acknowledgedAt() : null));
                }
                emails.add(new Email(id, actor, person.get().email(),
                        acknowledged ? AlertMessages.acknowledgedSubject(items.size())
                                : AlertMessages.subject(items.size()),
                        AlertMessages.body(items, rest), chosen));
            }
        }
        return new Plan(emails, waiting);
    }

    /** The reason to alert {@code actor} about the finding now (ruling 10), or null for none. */
    private String reason(Finding finding, String actor, Map<Attempt, Counts> history) {
        Counts asNew = history.getOrDefault(new Attempt(finding.id(), actor, NEW), Counts.NONE);
        Counts asExploited = history.getOrDefault(new Attempt(finding.id(), actor, EXPLOITED), Counts.NONE);
        String reason;
        Counts earlier;
        if (finding.exploitedAsOf() != null && asExploited.accepted() == 0) {
            reason = EXPLOITED;
            earlier = asExploited;
        } else if (finding.acknowledgedSeq() == null && asNew.accepted() == 0 && asExploited.accepted() == 0) {
            reason = NEW;
            earlier = asNew;
        } else {
            return null;
        }
        return earlier.refused() == 0 && earlier.attempts() < properties.maxAttempts() ? reason : null;
    }

    /** Inside the tenant's scope: the {@code alert_sent} entry and one delivery row per finding. */
    private void record(UUID tenant, long chain, Email email, Delivery delivery) {
        List<Map<String, Object>> listed = new ArrayList<>();
        for (Candidate candidate : email.findings()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("finding", candidate.finding().id().toString());
            item.put("reason", candidate.reason());
            listed.add(item);
        }
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("message", email.id().toString());
        subject.put("recipient", email.recipient());
        subject.put("delivery", delivery.wireName());
        subject.put("findings", listed);
        EvidenceEntry entry = evidence.append(chain, EvidenceType.ALERT_SENT, subject, List.of(), ACTOR);
        OffsetDateTime attemptedAt = OffsetDateTime.ofInstant(entry.recordedAt(), ZoneOffset.UTC);
        for (Candidate candidate : email.findings()) {
            jdbc.sql(INSERT_DELIVERY)
                    .params(tenant, email.id(), candidate.finding().id(), email.recipient(), candidate.reason(),
                            delivery.wireName(), entry.seq(), attemptedAt)
                    .update();
        }
    }

    private record ServiceEnvironment(UUID service, String environment) {
    }

    /** One finding, recipient and reason, as {@code alert_deliveries} counts them. */
    private record Attempt(UUID finding, String recipient, String reason) {
    }

    /** The emails tried for one {@link Attempt}, and how many were accepted and refused. */
    private record Counts(int attempts, int accepted, int refused) {
        static final Counts NONE = new Counts(0, 0, 0);
    }

    private record Candidate(Finding finding, String reason) {
    }

    /** One email, ready to send. {@code address} is personal data: it goes to the mailer and nowhere else. */
    private record Email(UUID id, String recipient, String address, String subject, String text,
                         List<Candidate> findings) {
    }

    private record Plan(List<Email> emails, int waiting) {
    }
}
