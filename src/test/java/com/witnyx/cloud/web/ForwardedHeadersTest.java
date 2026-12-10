package com.witnyx.cloud.web;

import com.witnyx.cloud.DatabaseTest;
import org.apache.catalina.valves.RemoteIpValve;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.tomcat.TomcatWebServer;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Ruling 4 and amendment A2 with the proxy's address set: the test itself, at {@code 127.0.0.1}, is the proxy, set
 * as compose sets it, through {@code WITNYX_PROXY_ADDRESS} as a CIDR block. From it, the forwarded headers give
 * the client's address, the scheme and the host that every filter and controller reads ({@link ClientSeen}), but
 * never the port (ruling R11).
 */
@Import(ClientSeen.class)
class ForwardedHeadersTest extends DatabaseTest {

    @LocalServerPort
    int port;

    @Autowired
    ApplicationContext context;

    @DynamicPropertySource
    static void theTestIsTheProxy(DynamicPropertyRegistry registry) {
        registry.add("WITNYX_PROXY_ADDRESS", () -> "127.0.0.1/32");
    }

    @Test
    void theProxysAddressReachesTheValveAsACidrBlock() {
        assertThat(valve().getInternalProxies()).isEqualTo("127.0.0.1/32");
    }

    @Test
    void fromTheProxyXForwardedProtoHttpsMakesTheRequestSecure() throws Exception {
        assertThat(ClientSeen.ask(port, "X-Forwarded-Proto", "https"))
                .containsEntry("secure", "true")
                .containsEntry("scheme", "https")
                .containsEntry("remote-address", "127.0.0.1");
    }

    /**
     * What a later filter or controller reads as the client's address is {@code request.getRemoteAddr()}: the
     * valve has set it from {@code X-Forwarded-For} and taken that header away.
     */
    @Test
    void fromTheProxyXForwardedForIsTheClientAddressTheApplicationReads() throws Exception {
        assertThat(ClientSeen.ask(port, "X-Forwarded-For", "203.0.113.7"))
                .containsEntry("remote-address", "203.0.113.7")
                .containsEntry("x-forwarded-for", "(none)")
                .containsEntry("secure", "false");
    }

    /**
     * Only the last address, the one the proxy added, counts: an address that a client put before it is not
     * believed. (The proxy replaces the header anyway; this holds even if it did not.)
     */
    @Test
    void anAddressAClientPutBeforeTheProxysIsNotBelieved() throws Exception {
        assertThat(ClientSeen.ask(port, "X-Forwarded-For", "198.51.100.1, 203.0.113.7"))
                .containsEntry("remote-address", "203.0.113.7");
    }

    /**
     * Ruling R11: the valve reads no port header. The empty setting reaches it as written: Spring Boot hands
     * {@code server.tomcat.remoteip.port-header} to {@code RemoteIpValve.setPortHeader} unchanged, and without the
     * setting it would hand on its own default, {@code X-Forwarded-Port}.
     */
    @Test
    void theValveReadsNoPortHeader() {
        assertThat(valve().getPortHeader()).isEmpty();
    }

    /**
     * Ruling R11: from the proxy, {@code X-Forwarded-Proto: https} makes the port 443, whatever
     * {@code X-Forwarded-Port} says. The valve looks for a header with an empty name, and no request holds one
     * ({@link #aHeaderWithAnEmptyNameIsRefused()}).
     */
    @Test
    void fromTheProxyXForwardedPortIsNotBelieved() throws Exception {
        assertThat(ClientSeen.ask(port, "X-Forwarded-Proto", "https", "X-Forwarded-Port", "8443"))
                .containsEntry("secure", "true")
                .containsEntry("server-port", "443");
    }

    /** Tomcat refuses a header line with an empty name with {@code 400}, so no request reaches the valve with one. */
    @Test
    void aHeaderWithAnEmptyNameIsRefused() throws IOException {
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            socket.setSoTimeout(10_000);
            socket.getOutputStream().write(("GET " + ClientSeen.PATH + " HTTP/1.1\r\n"
                    + "Host: localhost\r\n"
                    + "X-Forwarded-Proto: https\r\n"
                    + ": 8443\r\n"
                    + "\r\n").getBytes(StandardCharsets.US_ASCII));
            String statusLine = new String(socket.getInputStream().readNBytes(12), StandardCharsets.US_ASCII);

            assertThat(statusLine).isEqualTo("HTTP/1.1 400");
        }
    }

    @Test
    void fromTheProxyXForwardedHostIsTheServerName() throws Exception {
        assertThat(ClientSeen.ask(port, "X-Forwarded-Host", "witnyx.test"))
                .containsEntry("server-name", "witnyx.test");
    }

    @Test
    void fromTheProxyWithoutTheHeadersTheRequestIsAsSent() throws Exception {
        assertThat(ClientSeen.ask(port))
                .containsEntry("remote-address", "127.0.0.1")
                .containsEntry("secure", "false")
                .containsEntry("scheme", "http")
                .containsEntry("server-name", "127.0.0.1")
                .containsEntry("server-port", String.valueOf(port));
    }

    private RemoteIpValve valve() {
        TomcatWebServer server = (TomcatWebServer) ((ServletWebServerApplicationContext) context).getWebServer();
        return Arrays.stream(server.getTomcat().getEngine().getPipeline().getValves())
                .filter(RemoteIpValve.class::isInstance).map(RemoteIpValve.class::cast)
                .findFirst().orElseThrow(() -> new AssertionError("no RemoteIpValve on the engine"));
    }
}
