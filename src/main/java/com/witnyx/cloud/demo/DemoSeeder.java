package com.witnyx.cloud.demo;

import com.witnyx.cloud.anchor.AnchorJob;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.archiver.Archiver;
import com.witnyx.cloud.ledger.LedgerJobs;
import com.witnyx.cloud.radar.Finding;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.radar.RadarJob;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.ServiceInfo;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.web.WebProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.annotation.Profile;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

/**
 * Seeds the demo's data at each start on a new database (plan M9c, ruling M9c-7), then ends the start with the ready
 * line and the code line (ruling M9c-3). It runs on the {@link ApplicationReadyEvent}'s own thread, and Spring marks
 * the application ready only after it returns, so a ready demo is a seeded one. It takes the {@link DemoGuard}, whose
 * bean is made first: on a database that is not the demo's, the application stops before this runs.
 *
 * <p>Seeding makes the workspace, its service, the person who signs in through the demo's provider and one upload
 * key. It uploads spring-petclinic's SBOM over the app's own upload address, as a customer's CI would: deploy A to
 * production; then runs the archiver, the ledger's snapshot and the radar; then uploads deploy B to staging and to
 * production, runs the ledger's snapshot, the radar and the anchor; then revokes the key and logs one line that
 * counts the findings. The feeds come from the recording ({@link DemoConfig}), and the anchor from the demo's own
 * authority. The key is never logged; nor is the person's name or address. The code line is the one line that shows
 * the code, and the last of the start.
 */
@Component
@Profile("demo")
public class DemoSeeder {

    /** The demo's one workspace. */
    public static final String WORKSPACE = "Demo workspace";

    /** The workspace's one service: the sample's deploys are of spring-petclinic. */
    public static final String SERVICE = "petclinic";

    /** spring-petclinic's commit of 2022-02-23, on Spring Boot 2.6.3: deploy A, to production. */
    public static final String DEPLOY_A = "702747f4330073c6f73fbec426e0e0dcdaa2c33d";

    /** spring-petclinic's commit of 2022-05-19, on Spring Boot 2.7.0: deploy B, to staging, then to production. */
    public static final String DEPLOY_B = "1db99dbb58f670ef8e39e9f1edf134b21ce919d6";

    /** Deploy A's SBOM on the class path, made from {@link #DEPLOY_A} as {@code demo/SOURCES.md} says. */
    static final String SBOM_A = "demo/sboms/petclinic-a.cdx.json";

    /** Deploy B's SBOM on the class path, made from {@link #DEPLOY_B}. */
    static final String SBOM_B = "demo/sboms/petclinic-b.cdx.json";

    /** The upload contract's address, version 1. */
    private static final String UPLOAD_PATH = "/api/v1/deploys";

    private static final String PRODUCTION = "production";
    private static final String STAGING = "staging";
    private static final String CLIENT_NAME = "witnyx-demo";
    private static final String CLIENT_VERSION = "1";
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration UPLOAD_TIMEOUT = Duration.ofSeconds(60);
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Logger LOG = LoggerFactory.getLogger(DemoSeeder.class);

    private final DemoGuard guard;
    private final TenantDirectory tenants;
    private final IdentityDirectory identities;
    private final ApiKeys keys;
    private final Archiver archiver;
    private final LedgerJobs ledger;
    private final RadarJob radar;
    private final AnchorJob anchor;
    private final FindingStore findings;
    private final DemoSignInCode code;
    private final WebProperties web;
    private final URI uploads;

    public DemoSeeder(DemoGuard guard, TenantDirectory tenants, IdentityDirectory identities, ApiKeys keys,
                      Archiver archiver, LedgerJobs ledger, RadarJob radar, AnchorJob anchor, FindingStore findings,
                      DemoSignInCode code, WebProperties web, @Value("${server.port:8080}") int port) {
        this.guard = guard;
        this.tenants = tenants;
        this.identities = identities;
        this.keys = keys;
        this.archiver = archiver;
        this.ledger = ledger;
        this.radar = radar;
        this.anchor = anchor;
        this.findings = findings;
        this.code = code;
        this.web = web;
        this.uploads = URI.create("http://127.0.0.1:" + port + UPLOAD_PATH);
    }

    /** Seeds a {@link DemoGuard.State#FRESH} database, keeps an {@link DemoGuard.State#OWN} one, then says so. */
    @EventListener(ApplicationReadyEvent.class)
    public void onReady() {
        if (guard.state() == DemoGuard.State.FRESH) {
            seed();
        } else {
            LOG.info("demo: kept the data of the previous start");
        }
        LOG.info("demo: ready at {}", web.baseUrl());
        LOG.info("{}", code.logLine());
    }

    private void seed() {
        TenantInfo workspace = tenants.createTenant(WORKSPACE);
        ServiceInfo service = tenants.createService(workspace.id(), SERVICE);
        identities.create(workspace.id(), DemoOidcProvider.NAME, DemoOidcProvider.EMAIL);
        NewApiKey key = keys.create(workspace.id(), service.id());

        upload(key, PRODUCTION, DEPLOY_A, SBOM_A);
        archiver.runAll();
        ledger.snapshot();
        radar.run();

        upload(key, STAGING, DEPLOY_B, SBOM_B);
        upload(key, PRODUCTION, DEPLOY_B, SBOM_B);
        ledger.snapshot();
        radar.run();
        anchor.run();

        if (!keys.revoke(workspace.id(), service.id(), key.prefix())) {
            throw new IllegalStateException("demo: the seeding's upload key could not be revoked");
        }
        List<Finding> open = findings.open(workspace.id());
        long exploited = open.stream().filter(finding -> finding.exploitedSource() != null).count();
        LOG.info("demo: seeded 3 deploys of petclinic: {} open findings, {} of them known exploited", open.size(),
                exploited);
    }

    /**
     * Uploads one deploy as upload contract v1 says: {@code POST /api/v1/deploys} with the key and a multipart body
     * of the metadata and the SBOM, event {@code deploy}, the commit in full, the client {@code witnyx-demo} 1 and no
     * {@code reportedAt}.
     *
     * @throws IllegalStateException when the upload is not answered {@code 201}; the message holds only the status
     */
    private void upload(NewApiKey key, String environment, String commit, String sbom) {
        ObjectNode metadata = JSON.createObjectNode();
        metadata.put("uploadVersion", 1);
        metadata.put("environment", environment);
        metadata.put("event", "deploy");
        metadata.put("commit", commit);
        metadata.putObject("client").put("name", CLIENT_NAME).put("version", CLIENT_VERSION);
        String boundary = "witnyx-demo-" + UUID.randomUUID();
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        part(body, boundary, "metadata", JSON.writeValueAsBytes(metadata));
        part(body, boundary, "sbom", resource(sbom));
        body.writeBytes(("--" + boundary + "--\r\n").getBytes(StandardCharsets.US_ASCII));

        HttpRequest request = HttpRequest.newBuilder(uploads)
                .timeout(UPLOAD_TIMEOUT)
                .header("Authorization", "Bearer " + key.key())
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body.toByteArray()))
                .build();
        int status;
        try (HttpClient http = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(CONNECT_TIMEOUT)
                .build()) {
            status = http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
        } catch (IOException e) {
            throw new IllegalStateException("demo: a sample deploy could not be uploaded", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("demo: interrupted while uploading a sample deploy", e);
        }
        if (status != 201) {
            throw new IllegalStateException("demo: a sample deploy's upload was answered " + status);
        }
    }

    /**
     * One part with a file name: Tomcat reads a part without one as a form field, and its form limit is smaller than
     * an SBOM.
     */
    private static void part(ByteArrayOutputStream body, String boundary, String name, byte[] content) {
        body.writeBytes(("--" + boundary + "\r\n"
                + "Content-Disposition: form-data; name=\"" + name + "\"; filename=\"" + name + ".json\"\r\n"
                + "Content-Type: application/json\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        body.writeBytes(content);
        body.writeBytes(new byte[] {'\r', '\n'});
    }

    private static byte[] resource(String name) {
        try (InputStream in = DemoSeeder.class.getClassLoader().getResourceAsStream(name)) {
            if (in == null) {
                throw new IllegalStateException("demo: a sample SBOM is missing");
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new IllegalStateException("demo: a sample SBOM cannot be read", e);
        }
    }
}
