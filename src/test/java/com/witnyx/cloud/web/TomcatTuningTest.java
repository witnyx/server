package com.witnyx.cloud.web;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.ingest.IngestProperties;
import com.witnyx.cloud.tenant.ServiceInfo;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.testing.Multipart;
import org.apache.catalina.Context;
import org.apache.catalina.Valve;
import org.apache.catalina.session.StandardManager;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.valves.RemoteIpValve;
import org.apache.coyote.http11.AbstractHttp11Protocol;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.tomcat.TomcatWebServer;
import org.springframework.boot.web.servlet.DelegatingFilterProxyRegistrationBean;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tomcat's settings as the application starts with them (plan C5B1, rulings 4, 5 and R2, amendment A2): no proxy
 * address is set, so the forwarded headers are ignored; {@code 100 Continue} waits for the body to be read; a form
 * body is read up to 72 KiB; sessions are capped at the default.
 */
@Import(ClientSeen.class)
class TomcatTuningTest extends DatabaseTest {

    /** Well-formed, 47 characters, and never issued. */
    private static final String UNKNOWN_KEY = "wxk_" + "A".repeat(43);

    @LocalServerPort
    int port;

    @Autowired
    ApplicationContext context;

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    IngestProperties ingest;

    /**
     * Amendment A2: the empty setting reaches Tomcat, which then holds neither a pattern nor a CIDR set, so it trusts
     * no address. Tomcat's own default, which Spring Boot would keep without the setting, trusts every private range,
     * loopback included.
     */
    @Test
    void theValveReadsTheTwoHeadersAndTrustsNoAddressByDefault() {
        RemoteIpValve valve = valve();

        assertThat(valve.getInternalProxies()).isNull();
        assertThat(valve.getTrustedProxies()).isNull();
        assertThat(valve.getRemoteIpHeader()).isEqualTo("X-Forwarded-For");
        assertThat(valve.getProtocolHeader()).isEqualTo("X-Forwarded-Proto");
        assertThat(valve.getHostHeader()).isEqualTo("X-Forwarded-Host");
    }

    /** Ruling 4: with no proxy address set, the same headers from the loopback address change nothing. */
    @Test
    void withNoProxyAddressTheForwardedHeadersAreIgnored() throws Exception {
        assertThat(ClientSeen.ask(port, "X-Forwarded-For", "203.0.113.7", "X-Forwarded-Proto", "https",
                "X-Forwarded-Host", "witnyx.test"))
                .containsEntry("remote-address", "127.0.0.1")
                .containsEntry("secure", "false")
                .containsEntry("scheme", "http")
                .containsEntry("server-name", "127.0.0.1")
                .containsEntry("x-forwarded-for", "203.0.113.7");
    }

    @Test
    void theConnectorSends100ContinueOnlyWhenTheBodyIsRead() {
        AbstractHttp11Protocol<?> http = (AbstractHttp11Protocol<?>) tomcat().getService().findConnectors()[0]
                .getProtocolHandler();

        assertThat(http.getContinueResponseTiming()).isEqualTo("onRead").isEqualTo(TomcatTuning.CONTINUE_ON_READ);
    }

    /**
     * C2 follow-up: a client that sends {@code Expect: 100-continue} and waits gets the upload's {@code 401} before
     * it sends its body, and no {@code 100 Continue} first. The body never comes here: had the server asked for it,
     * the client would have had to send it.
     */
    @Test
    void anUploadThatAsksFor100ContinueWithARefusedKeyGets401AndNo100() throws IOException {
        String answer = headWithExpectContinue("Bearer " + UNKNOWN_KEY);

        assertThat(answer).startsWith("HTTP/1.1 401 ").doesNotContain("HTTP/1.1 100")
                .contains("\"code\":\"unauthorized\"");
    }

    /**
     * Ruling R2: Tomcat reads a form body of at most 72 KiB, down from Spring Boot's 2 MB, and allocates no more than
     * that for one. The web app's forms need far less (the export form's largest body is under 500 bytes, and the
     * acknowledge page's form is empty), but the same limit counts every multipart part without a file name, and the
     * upload's metadata part, sent without one, may be 64 KiB (next test).
     */
    @Test
    void aFormBodyIsReadUpTo72KiB() {
        assertThat(tomcat().getService().findConnectors()[0].getMaxPostSize()).isEqualTo(72 * 1024);
    }

    /**
     * Ruling R2 and the upload contract, version 1: the form limit still lets an upload through as the CLI sends it,
     * its {@code metadata} part without a file name, at that part's cap of 64 KiB.
     */
    @Test
    void anUploadWhoseMetadataHasNoFileNameAndIsAtItsCapIsRecorded() throws Exception {
        TenantInfo tenant = directory.createTenant("Form limit " + UUID.randomUUID());
        ServiceInfo service = directory.createService(tenant.id(), "shop-api");
        String key = keys.create(tenant.id(), service.id()).key();
        String minimal = "{\"uploadVersion\": 1, \"environment\": \"production\", \"event\": \"deploy\"}";
        byte[] metadata = (minimal + " ".repeat(ingest.maxMetadataBytes() - minimal.length()))
                .getBytes(StandardCharsets.US_ASCII);
        Multipart upload = new Multipart().part("metadata", null, metadata).part("sbom", sbom());

        HttpResponse<String> response;
        try (HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()) {
            response = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/v1/deploys"))
                    .header("Authorization", "Bearer " + key)
                    .header("Content-Type", upload.contentType())
                    .POST(HttpRequest.BodyPublishers.ofByteArray(upload.body())).build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        }

        assertThat(metadata).hasSize(65_536);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    }

    /** Ruling 5: 5,000 sessions by default, kept in memory only, as before. */
    @Test
    void sessionsAreCappedAtTheDefaultOf5000() {
        assertThat(tomcatContext().getManager()).isInstanceOf(StandardManager.class);
        StandardManager manager = (StandardManager) tomcatContext().getManager();

        assertThat(manager.getMaxActiveSessions()).isEqualTo(5_000);
        assertThat(manager.getPathname()).isNull();
    }

    @Autowired
    @Qualifier("sessionCapFilter")
    FilterRegistrationBean<?> sessionCapFilter;

    @Autowired
    DelegatingFilterProxyRegistrationBean springSecurity;

    /** The answer at the cap is the last filter before Spring Security's, so any filter before it refuses first. */
    @Test
    void theAnswerAtTheCapComesJustBeforeSpringSecurity() {
        assertThat(sessionCapFilter.getFilter()).isInstanceOf(SessionCapFilter.class);
        assertThat(sessionCapFilter.getOrder()).isEqualTo(springSecurity.getOrder() - 1)
                .isEqualTo(SessionCapFilter.ORDER);
    }

    /** A small CycloneDX SBOM that the upload accepts. */
    private static byte[] sbom() throws IOException {
        try (InputStream in = TomcatTuningTest.class.getResourceAsStream("/sbom/cyclonedx-small.json")) {
            if (in == null) {
                throw new IllegalStateException("no fixture cyclonedx-small.json");
            }
            return in.readAllBytes();
        }
    }

    private RemoteIpValve valve() {
        Valve[] valves = tomcat().getEngine().getPipeline().getValves();
        return Arrays.stream(valves).filter(RemoteIpValve.class::isInstance).map(RemoteIpValve.class::cast)
                .findFirst().orElseThrow(() -> new AssertionError("no RemoteIpValve on the engine"));
    }

    private Tomcat tomcat() {
        return ((TomcatWebServer) ((ServletWebServerApplicationContext) context).getWebServer()).getTomcat();
    }

    private Context tomcatContext() {
        return (Context) tomcat().getHost().findChildren()[0];
    }

    /**
     * Sends only the head of an upload that declares a 1 KiB body and {@code Expect: 100-continue}, then reads the
     * answer up to the end of its JSON body.
     */
    private String headWithExpectContinue(String authorization) throws IOException {
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            socket.setSoTimeout(10_000);
            String head = "POST /api/v1/deploys HTTP/1.1\r\n"
                    + "Host: localhost:" + port + "\r\n"
                    + "Content-Type: " + new Multipart().contentType() + "\r\n"
                    + "Content-Length: 1024\r\n"
                    + "Expect: 100-continue\r\n"
                    + "Authorization: " + authorization + "\r\n"
                    + "\r\n";
            OutputStream out = socket.getOutputStream();
            out.write(head.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = socket.getInputStream();
            ByteArrayOutputStream answer = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int read;
            while (!answer.toString(StandardCharsets.UTF_8).contains("}}") && (read = in.read(buffer)) != -1) {
                answer.write(buffer, 0, read);
            }
            return answer.toString(StandardCharsets.UTF_8);
        }
    }
}
