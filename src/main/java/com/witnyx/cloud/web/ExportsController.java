package com.witnyx.cloud.web;

import com.witnyx.cloud.dossier.DossierExporter;
import com.witnyx.cloud.dossier.DossierScope;
import com.witnyx.cloud.evidence.ChainVerification;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.feeds.Identifiers;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

/**
 * {@code POST /api/v1/exports}: a dossier export from the web app, by the signed-in person (plan C5A, ruling 17 and
 * amendments A15 to A17, A25 and A35). The web app submits a real form in a new tab, so the browser saves the zip as
 * it arrives and neither side holds it whole. In this order:
 * <ol>
 *   <li>while {@code witnyx.web.exports-enabled} is off, {@code 404}, whatever the form holds;</li>
 *   <li>the form is checked ({@code 400}) and a service must be the tenant's ({@code 404});</li>
 *   <li>{@link ExportGate}: another export of the tenant, or two in all, answer {@code 503 busy};</li>
 *   <li>the tenant's chain is verified, as the outermost transaction: a snapshot of the tenant's scope (plan M9b,
 *       ruling M9b-3); a broken chain answers {@code 503 integrity};</li>
 *   <li>the exporter appends the {@code export} entry with the person as its actor, names the download and begins the
 *       answer, then writes the zip to the answer as it is made.</li>
 * </ol>
 * Every refusal comes before the {@code export} entry is appended, as a JSON error. A failure after the answer has
 * begun cannot become one: it reaches Tomcat, which ends the connection without the answer's last chunk, so the
 * browser never keeps a download that looks complete (amendment A14). After the zip, the exporter's one log line
 * names the tenant, the {@code export} entry and the zip's SHA-256, so the operator can confirm a handover
 * (amendment A17); this controller adds a line only for a refusal of a broken chain and a failure after the answer
 * began, each with ids, fixed words and class names. {@code GET /api/v1/exports/availability} tells the web app
 * whether exports are on.
 */
@RestController
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class ExportsController {

    /** The export's address. */
    static final String PATH = "/api/v1/exports";
    /** Whether exports are offered. */
    static final String AVAILABILITY = PATH + "/availability";
    /** The answer's type. */
    static final String ZIP = "application/zip";

    private static final Logger log = LoggerFactory.getLogger(ExportsController.class);
    private static final String SERVICE = "service";
    private static final String VULNERABILITY = "vulnerability";

    private final WebProperties properties;
    private final TenantDirectory directory;
    private final EvidenceLog evidence;
    private final DossierExporter exporter;
    private final ExportGate gate;
    private final Clock clock;
    private final TenantScope tenantScope;

    public ExportsController(WebProperties properties, TenantDirectory directory, EvidenceLog evidence,
                             DossierExporter exporter, ExportGate gate, Clock clock, TenantScope scope) {
        this.properties = properties;
        this.directory = directory;
        this.evidence = evidence;
        this.exporter = exporter;
        this.gate = gate;
        this.clock = clock;
        this.tenantScope = scope;
    }

    /**
     * Whether the web app offers exports, so the page can say they are not available yet rather than show a form that
     * would answer {@code 404} (amendment A17, the controller's ruling on Task 4's question 1).
     */
    @GetMapping(path = AVAILABILITY, produces = MediaType.APPLICATION_JSON_VALUE)
    public ExportAvailability availability() {
        return new ExportAvailability(properties.exportsEnabled());
    }

    /**
     * Exports the dossier the form asks for and writes it as the answer. A form that cannot be bound (a date that is
     * not {@code uuuu-MM-dd}, a service that is not an id) leaves {@code form} null or {@code binding} with errors.
     */
    @PostMapping(path = PATH, consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE, produces = ZIP)
    public void export(@AuthenticationPrincipal WebUser user, @ModelAttribute @Nullable ExportForm form,
                       BindingResult binding, HttpServletResponse response) throws IOException {
        if (!properties.exportsEnabled()) {
            throw ApiException.notFound();
        }
        if (form == null || binding.hasErrors()) {
            throw ApiException.badRequest("service must be an id, and from and to dates in the form uuuu-MM-dd");
        }
        UUID tenant = user.tenant();
        DossierScope scope = scope(form);
        if (scope.kind() == DossierScope.Kind.SERVICE && directory.service(tenant, scope.service()).isEmpty()) {
            throw ApiException.notFound();
        }
        TenantInfo info = directory.tenant(tenant).orElseThrow(ApiException::notFound);
        try (ExportGate.Permit permit = gate.tryEnter(tenant).orElseThrow(ApiException::busy)) {
            ChainVerification chain = tenantScope.callInSnapshot(tenant,
                    () -> evidence.verify(info.evidenceChainId()));
            if (!chain.intact()) {
                log.error("web export: tenant {}: refused, its chain {} is broken at seq {}: {}", tenant,
                        chain.chainId(), chain.firstBadSeq(), chain.problem());
                throw ApiException.integrity();
            }
            try {
                exporter.export(tenant, scope, user.actor(), response.getOutputStream(),
                        folder -> begin(response, folder));
            } catch (RuntimeException e) {
                if (!response.isCommitted()) {
                    throw e;
                }
                Throwable cause = e.getCause();
                log.error("web export: tenant {}: failed after the answer began, with {}{}; the connection is ended",
                        tenant, e.getClass().getName(), cause == null ? "" : " (" + cause.getClass().getName() + ")");
                throw new ExportInterrupted();
            }
        }
    }

    /**
     * Lets {@link ExportInterrupted} past {@link ApiErrors}, whose catch-all would write a JSON error after the zip's
     * bytes and let the answer end normally: rethrown here, it reaches Tomcat (amendment A14).
     */
    @ExceptionHandler(ExportInterrupted.class)
    void interrupted(ExportInterrupted e) {
        throw e;
    }

    /**
     * The scope the form asks for. The period runs from {@code from}'s start of day, UTC, to the start of the day
     * after {@code to}, or to now if that is earlier.
     *
     * @throws ApiException {@code 400} for a form that does not describe one scope
     */
    private DossierScope scope(ExportForm form) {
        String vulnerability = blankAsNull(form.vulnerability());
        if (SERVICE.equals(form.scope())) {
            if (form.service() == null || form.from() == null || form.to() == null) {
                throw ApiException.badRequest("a service export needs service, from and to");
            }
            if (vulnerability != null) {
                throw ApiException.badRequest("a service export takes no vulnerability");
            }
            if (!plainDay(form.from()) || !plainDay(form.to())) {
                throw ApiException.badRequest("service must be an id, and from and to dates in the form uuuu-MM-dd");
            }
            if (form.from().isAfter(form.to())) {
                throw ApiException.badRequest("from must not be after to");
            }
            Instant now = clock.instant().truncatedTo(ChronoUnit.MILLIS);
            Instant from = form.from().atStartOfDay(ZoneOffset.UTC).toInstant();
            Instant end = form.to().plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant();
            Instant to = end.isAfter(now) ? now : end;
            if (!from.isBefore(to)) {
                throw ApiException.badRequest("the period must start before now");
            }
            return DossierScope.service(form.service(), from, to);
        }
        if (VULNERABILITY.equals(form.scope())) {
            if (vulnerability == null) {
                throw ApiException.badRequest("a vulnerability export needs vulnerability");
            }
            if (form.service() != null || form.from() != null || form.to() != null) {
                throw ApiException.badRequest("a vulnerability export takes no service, from or to");
            }
            if (!Identifiers.OSV_ID.matcher(vulnerability).matches()) {
                throw ApiException.badRequest("vulnerability must be an identifier such as CVE-2026-12345");
            }
            return DossierScope.vulnerability(vulnerability);
        }
        throw ApiException.badRequest("scope must be service or vulnerability");
    }

    /**
     * Names the download and sends the answer's status and headers, before the zip's first byte. From here on a
     * failure can no longer be answered as a JSON error.
     */
    private static void begin(HttpServletResponse response, String folder) {
        response.setContentType(ZIP);
        response.setHeader(HttpHeaders.CONTENT_DISPOSITION,
                ContentDisposition.attachment().filename(folder + ".zip").build().toString());
        try {
            response.flushBuffer();
        } catch (IOException e) {
            throw new UncheckedIOException("the answer could not be begun", e);
        }
    }

    /** A year of four digits: {@code uuuu-MM-dd} holds no other. */
    private static boolean plainDay(LocalDate day) {
        return day.getYear() >= 1 && day.getYear() <= 9999;
    }

    private static @Nullable String blankAsNull(@Nullable String value) {
        return value == null || value.isBlank() ? null : value;
    }

    /**
     * An export that failed after its answer began. Its message is fixed text, and it has no cause and no stack
     * trace, so Tomcat's log line about it names nothing else.
     */
    static final class ExportInterrupted extends RuntimeException {

        ExportInterrupted() {
            super("the export failed after its answer began", null, false, false);
        }
    }
}
