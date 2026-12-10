package com.witnyx.cloud.web;

import com.witnyx.cloud.alert.AlertRecipients;
import com.witnyx.cloud.dossier.DeployRecord;
import com.witnyx.cloud.dossier.FindingRecord;
import com.witnyx.cloud.dossier.TenantHistory;
import com.witnyx.cloud.dossier.UploadGapRecord;
import com.witnyx.cloud.tenant.ServiceInfo;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.core.report.TerminalText;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The tenant's services (plan C5A, interface 4 and rulings 13 and 16): the list, adding one, one service, the
 * signed-in person's alert switch for it, and its timeline of deploys and upload gaps. Services come from their
 * table; environments, open findings and the timeline from the tenant chain through {@link HistoryCache}. Every read
 * and write works in the session's tenant: another tenant's service answers {@code 404}, as one that does not
 * exist. Adding a service and the alert switch write no evidence, as the admin commands do not.
 */
@RestController
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class ServicesController {

    /** The fixed message for a name the services table would refuse. */
    private static final String NAME_RULE = "service name must match ^[a-z0-9][a-z0-9-]{0,62}$";
    private static final String LIMIT_RULE = "limit must be 1 to 200";
    private static final String BEFORE_RULE = "before must be 1 or more";
    private static final int MAX_LIMIT = 200;
    private static final Pattern NAME = Pattern.compile("[a-z0-9][a-z0-9-]{0,62}");
    private static final String DEPLOY_EVENT = "deploy";
    private static final String ALERTS_ON = "on";
    private static final String ALERTS_OFF = "off";
    private static final String ALERTS_FOR_ALL = "all-services";

    private final TenantDirectory directory;
    private final HistoryCache histories;
    private final AlertRecipients recipients;
    private final ProjectionReads projections;

    public ServicesController(TenantDirectory directory, HistoryCache histories, AlertRecipients recipients,
                              ProjectionReads projections) {
        this.directory = directory;
        this.histories = histories;
        this.recipients = recipients;
        this.projections = projections;
    }

    /** {@code GET /api/v1/services}: every service of the tenant, ordered by name. */
    @GetMapping(path = "/api/v1/services", produces = MediaType.APPLICATION_JSON_VALUE)
    public ServiceList services(@AuthenticationPrincipal WebUser user) {
        Activity activity = new Activity(histories.history(user.tenant()));
        List<ServiceSummary> services = new ArrayList<>();
        for (ServiceInfo service : directory.services(user.tenant())) {
            services.add(new ServiceSummary(service.id(), TerminalText.safe(service.name()), service.createdAt(),
                    activity.openFindings(service.id()), activity.environments(service.id())));
        }
        return new ServiceList(services);
    }

    /**
     * {@code POST /api/v1/services}: adds a service. A name the pattern refuses is {@code 400}; a name the tenant
     * already uses is {@code 409 name_taken}, also when another request adds it at the same moment (amendment A35:
     * the insert waits for that request and then finds the name taken). A tenant at {@code witnyx.limits.services-per-tenant}
     * gets {@code 409 limit_reached}.
     */
    @PostMapping(path = "/api/v1/services", produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.CREATED)
    public ServiceSummary add(@AuthenticationPrincipal WebUser user, @RequestBody NewService body) {
        if (body.name() == null || !NAME.matcher(body.name()).matches()) {
            throw ApiException.badRequest(NAME_RULE);
        }
        ServiceInfo service;
        try {
            service = directory.createService(user.tenant(), body.name());
        } catch (IllegalArgumentException e) {
            // the name passed the pattern and the session's tenant exists, so the name is taken
            throw ApiException.nameTaken();
        }
        return new ServiceSummary(service.id(), TerminalText.safe(service.name()), service.createdAt(), 0,
                List.of());
    }

    /** {@code GET /api/v1/services/{serviceId}}: one service, and the signed-in person's alert switch for it. */
    @GetMapping(path = "/api/v1/services/{serviceId}", produces = MediaType.APPLICATION_JSON_VALUE)
    public ServiceDetail service(@AuthenticationPrincipal WebUser user, @PathVariable("serviceId") UUID serviceId) {
        ServiceInfo service = ownService(user, serviceId);
        Activity activity = new Activity(histories.history(user.tenant()));
        String alerts = recipients.isRecipientForAll(user.tenant(), user.actor()) ? ALERTS_FOR_ALL
                : recipients.isRecipient(user.tenant(), user.actor(), serviceId) ? ALERTS_ON : ALERTS_OFF;
        return new ServiceDetail(service.id(), TerminalText.safe(service.name()), service.createdAt(),
                activity.openFindings(serviceId), activity.environments(serviceId), alerts);
    }

    /**
     * {@code PUT /api/v1/services/{serviceId}/alert-subscription}: the signed-in person gets this service's alert
     * emails (ruling 16). Turning it on twice changes nothing.
     *
     * @throws CredentialsExpiredException when the person was erased since the session checked them; answered
     *                                     {@code 401}
     */
    @PutMapping(path = "/api/v1/services/{serviceId}/alert-subscription", produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void subscribe(@AuthenticationPrincipal WebUser user, @PathVariable("serviceId") UUID serviceId) {
        ownService(user, serviceId);
        try {
            recipients.add(user.tenant(), user.actor(), serviceId);
        } catch (IllegalArgumentException e) {
            // the tenant and the service exist and are never deleted, so the person is gone
            throw new CredentialsExpiredException("the person no longer exists");
        }
    }

    /**
     * {@code DELETE /api/v1/services/{serviceId}/alert-subscription}: the signed-in person no longer gets this
     * service's alert emails through a row of their own for it. A row for all services stays (ruling 16): the
     * service then still shows {@code all-services}.
     */
    @DeleteMapping(path = "/api/v1/services/{serviceId}/alert-subscription",
            produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void unsubscribe(@AuthenticationPrincipal WebUser user, @PathVariable("serviceId") UUID serviceId) {
        ownService(user, serviceId);
        recipients.remove(user.tenant(), user.actor(), serviceId);
    }

    /**
     * {@code GET /api/v1/services/{serviceId}/timeline}: the service's deploys and upload gaps, newest first, in
     * pages. A page holds the {@code limit} events with the highest seqs below {@code before} (all of them when
     * {@code before} is absent); {@code nextBefore} asks for the next page.
     */
    @GetMapping(path = "/api/v1/services/{serviceId}/timeline", produces = MediaType.APPLICATION_JSON_VALUE)
    public Timeline timeline(@AuthenticationPrincipal WebUser user, @PathVariable("serviceId") UUID serviceId,
                             @RequestParam(name = "before", required = false) @Nullable Long before,
                             @RequestParam(name = "limit", defaultValue = "50") int limit) {
        if (limit < 1 || limit > MAX_LIMIT) {
            throw ApiException.badRequest(LIMIT_RULE);
        }
        if (before != null && before < 1) {
            throw ApiException.badRequest(BEFORE_RULE);
        }
        ownService(user, serviceId);
        TenantHistory history = histories.history(user.tenant());
        long below = before == null ? Long.MAX_VALUE : before;
        List<Item> items = new ArrayList<>();
        for (DeployRecord deploy : history.deploys()) {
            if (deploy.service().equals(serviceId) && deploy.entry().seq() < below) {
                items.add(new Item(deploy.entry().seq(), deploy, null));
            }
        }
        for (UploadGapRecord gap : history.uploadGaps()) {
            if (gap.service().equals(serviceId) && gap.entry().seq() < below) {
                items.add(new Item(gap.entry().seq(), null, gap));
            }
        }
        items.sort(Comparator.comparingLong(Item::seq).reversed());
        List<Item> page = items.subList(0, Math.min(limit, items.size()));
        Map<UUID, ProjectionReads.Upload> uploads = page.isEmpty() ? Map.of()
                : projections.uploads(user.tenant(), serviceId, page.getLast().seq(), page.getFirst().seq());
        List<TimelineEvent> events = new ArrayList<>(page.size());
        for (Item item : page) {
            events.add(item.deploy() != null ? deployEvent(item.deploy(), uploads) : gapEvent(item.gap()));
        }
        Long nextBefore = items.size() > limit ? page.getLast().seq() : null;
        return new Timeline(events, nextBefore);
    }

    /** The tenant's service with that id; {@code 404} for one it does not have, another tenant's included. */
    private ServiceInfo ownService(WebUser user, UUID serviceId) {
        return directory.service(user.tenant(), serviceId).orElseThrow(ApiException::notFound);
    }

    private static TimelineEvent deployEvent(DeployRecord deploy, Map<UUID, ProjectionReads.Upload> uploads) {
        ProjectionReads.Upload upload = uploads.get(deploy.deploy());
        if (upload == null) {
            throw new IllegalStateException("a deploy entry has no deploys row");
        }
        return new TimelineEvent(deploy.entry().seq(), deploy.entry().recordedAt(), "deploy",
                new DeployView(deploy.deploy(), TerminalText.safe(deploy.environment()),
                        TerminalText.safe(deploy.event()), TerminalText.safe(upload.commit()), upload.reportedAt(),
                        upload.sbomFormat(), upload.components(), upload.report(), upload.apiKeyPrefix()),
                null);
    }

    private static TimelineEvent gapEvent(UploadGapRecord gap) {
        return new TimelineEvent(gap.entry().seq(), gap.entry().recordedAt(), "upload_gap", null,
                new GapView(TerminalText.safe(gap.environment()), TerminalText.safe(gap.event()),
                        TerminalText.safe(gap.commit()), gap.failedAt(), TerminalText.safe(gap.reason())));
    }

    /** One event of a timeline: a deploy or an upload gap, with its seq. */
    private record Item(long seq, @Nullable DeployRecord deploy, @Nullable UploadGapRecord gap) {
    }

    /** What the tenant chain says about each service: its open findings and its environments. */
    private static final class Activity {

        private final Map<UUID, Integer> openFindings = new HashMap<>();
        private final Map<UUID, Map<String, DeployRecord>> latest = new HashMap<>();

        Activity(TenantHistory history) {
            for (FindingRecord finding : history.findings()) {
                if (finding.closed() == null && finding.notAffected().isEmpty()) {
                    openFindings.merge(finding.service(), 1, Integer::sum);
                }
            }
            for (DeployRecord deploy : history.deploys()) {
                if (DEPLOY_EVENT.equals(deploy.event())) {
                    // the history is in seq order, so the last one per environment is the latest
                    latest.computeIfAbsent(deploy.service(), service -> new TreeMap<>())
                            .put(deploy.environment(), deploy);
                }
            }
        }

        int openFindings(UUID service) {
            return openFindings.getOrDefault(service, 0);
        }

        List<EnvironmentView> environments(UUID service) {
            List<EnvironmentView> environments = new ArrayList<>();
            for (DeployRecord deploy : latest.getOrDefault(service, Map.of()).values()) {
                environments.add(new EnvironmentView(TerminalText.safe(deploy.environment()),
                        deploy.entry().recordedAt(), deploy.entry().seq()));
            }
            return environments;
        }
    }
}
