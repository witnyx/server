package com.witnyx.cloud.web;

import com.witnyx.cloud.testing.MutableClock;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The per-address limit on the sign-in (plan C5B1, ruling 6 and amendments A2, A7 and A29), without a server: a limit
 * of one request a minute, so the second request from an address is the first refused.
 */
@ExtendWith(OutputCaptureExtension.class)
class ClientLimitFilterTest {

    private static final String ADDRESS = "203.0.113.7";
    private static final String REFUSALS = "web: sign-in requests refused 429 from addresses over "
            + "witnyx.limits.sign-ins-per-minute (1) since the last such line: ";

    private final MutableClock clock = new MutableClock(Instant.parse("2026-11-16T07:15:00Z"));
    private final ClientLimitFilter filter = new ClientLimitFilter(
            new ClientLimits(new LimitProperties(1, 20, 4, 5_000, 10_000, 1_000, 100, 5, 50, 5, 100_000), clock), clock);
    private final AtomicInteger passedOn = new AtomicInteger();
    private final FilterChain chain = (request, response) -> passedOn.incrementAndGet();

    /** Any method, and the forms Tomcat decodes (a path parameter is kept here, as a servlet path may hold one). */
    @ParameterizedTest
    @CsvSource({
            "GET,     /oauth2/authorization/oidc",
            "HEAD,    /oauth2/authorization/oidc",
            "OPTIONS, /oauth2/authorization/oidc",
            "POST,    /oauth2/authorization/oidc",
            "GET,     /oauth2/authorization/oidc/",
            "GET,     /oauth2/authorization",
            "GET,     /oauth2/authorization/other",
            "GET,     /oauth2/authorization/oidc;x=1",
            "GET,     /oauth2;x=1/authorization/oidc",
            "GET,     /login/oauth2/code/oidc",
            "HEAD,    /login/oauth2/code/oidc",
            "POST,    /login/oauth2/code/oidc"})
    void everyMethodAndFormOfTheSignInsAddressesCounts(String method, String path) throws Exception {
        assertThat(send(method, path, ADDRESS).getStatus()).isEqualTo(200);

        assertThat(send(method, path, ADDRESS).getStatus()).isEqualTo(429);
        assertThat(passedOn).hasValue(1);
    }

    /** The sign-in's start and callback share one count. */
    @Test
    void theStartAndTheCallbackShareOneCount() throws Exception {
        send("GET", SignIn.START, ADDRESS);

        assertThat(send("GET", "/login/oauth2/code/oidc", ADDRESS).getStatus()).isEqualTo(429);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/", "/api/v1/me", "/api/v1/deploys", "/oauth2/authorizations", "/oauth2",
            "/login", "/login/oauth2", "/login/oauth2/codes", "/ack/abc", "/actuator/health"})
    void otherAddressesAreNeitherCountedNorRefused(String path) throws Exception {
        for (int i = 0; i < 5; i++) {
            assertThat(send("GET", path, ADDRESS).getStatus()).isEqualTo(200);
        }

        assertThat(passedOn).hasValue(5);
        assertThat(send("GET", SignIn.START, ADDRESS).getStatus()).as("still the first").isEqualTo(200);
    }

    /** Past the limit nothing else runs: no later filter, no session, no provider; only the short page. */
    @Test
    void pastTheLimitTheAnswerIs429WithRetryAfterAndTheShortPlainPage() throws Exception {
        send("GET", SignIn.START, ADDRESS);
        clock.advance(Duration.ofSeconds(15));
        MockHttpServletRequest request = request("GET", SignIn.START, ADDRESS);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, chain);

        assertThat(response.getStatus()).isEqualTo(429);
        assertThat(response.getContentType()).isEqualTo("text/plain;charset=UTF-8");
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(response.getHeader("Retry-After")).isEqualTo("45");
        assertThat(response.getContentAsString()).isEqualTo(ClientLimitFilter.TOO_MANY_PAGE)
                .isEqualTo("Too many sign-in requests from your address. Please try again in a minute.\n");
        assertThat(response.getCookies()).isEmpty();
        assertThat(request.getSession(false)).isNull();
        assertThat(passedOn).hasValue(1);
    }

    @Test
    void theLimitIsPerAddress() throws Exception {
        send("GET", SignIn.START, ADDRESS);

        assertThat(send("GET", SignIn.START, "203.0.113.8").getStatus()).isEqualTo(200);
        assertThat(send("GET", SignIn.START, ADDRESS).getStatus()).isEqualTo(429);
    }

    @Test
    void aNewMinuteLetsTheAddressInAgain() throws Exception {
        send("GET", SignIn.START, ADDRESS);
        assertThat(send("GET", SignIn.START, ADDRESS).getStatus()).isEqualTo(429);

        clock.advance(Duration.ofMinutes(1));

        assertThat(send("GET", SignIn.START, ADDRESS).getStatus()).isEqualTo(200);
    }

    /** One line, then the refusals of the next minute in the first line after it; never the address. */
    @Test
    void refusalsAreLoggedAtMostOnceAMinuteWithTheirCount(CapturedOutput output) throws Exception {
        int before = output.getAll().length();
        send("GET", SignIn.START, ADDRESS);
        send("GET", SignIn.START, ADDRESS);
        assertThat(refusalLines(output, before)).containsExactly(REFUSALS + "1");
        send("GET", SignIn.START, ADDRESS);
        send("HEAD", SignIn.START, ADDRESS);
        assertThat(refusalLines(output, before)).hasSize(1);

        clock.advance(Duration.ofMinutes(1));
        send("GET", SignIn.START, ADDRESS);
        send("GET", SignIn.START, ADDRESS);

        assertThat(refusalLines(output, before)).containsExactly(REFUSALS + "1", REFUSALS + "3");
        assertThat(output.getAll().substring(before)).doesNotContain(ADDRESS).doesNotContain("oauth2");
    }

    /**
     * Tomcat takes {@code X-Forwarded-For} away when it believes it, so a request that still carries it came from an
     * address that is not trusted: one fixed warning, at most once an hour, without the header's value.
     */
    @Test
    void forwardedHeadersThatWereNotBelievedAreReportedAtMostOnceAnHour(CapturedOutput output) throws Exception {
        int before = output.getAll().length();
        MockHttpServletRequest forwarded = request("GET", "/", ADDRESS);
        forwarded.addHeader("X-Forwarded-For", "198.51.100.99");

        filter.doFilter(forwarded, new MockHttpServletResponse(), chain);
        filter.doFilter(forwarded, new MockHttpServletResponse(), chain);
        clock.advance(Duration.ofMinutes(59));
        filter.doFilter(forwarded, new MockHttpServletResponse(), chain);
        assertThat(warnings(output, before)).hasSize(1);
        clock.advance(Duration.ofMinutes(1));
        filter.doFilter(forwarded, new MockHttpServletResponse(), chain);

        assertThat(warnings(output, before)).hasSize(2).allSatisfy(line -> assertThat(line)
                .containsPattern("\\bWARN\\b")
                .endsWith("web: forwarded headers arrived from an address that is not trusted; "
                        + "check WITNYX_PROXY_ADDRESS"));
        assertThat(output.getAll().substring(before)).doesNotContain("198.51.100.99").doesNotContain(ADDRESS);
        assertThat(passedOn).hasValue(4);
    }

    @Test
    void aRequestWithoutForwardedHeadersLogsNothing(CapturedOutput output) throws Exception {
        int before = output.getAll().length();

        send("GET", "/", ADDRESS);
        send("GET", SignIn.START, ADDRESS);

        assertThat(output.getAll().substring(before)).isEmpty();
    }

    @Test
    void theFilterComesBeforeTheSessionCapsAndSpringSecuritys() {
        assertThat(ClientLimitFilter.ORDER).isEqualTo(-102).isLessThan(SessionCapFilter.ORDER);
    }

    private MockHttpServletResponse send(String method, String path, String address) throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request(method, path, address), response, chain);
        return response;
    }

    /** A request as Tomcat hands it on: the decoded address is the servlet path, the client's address is set. */
    private static MockHttpServletRequest request(String method, String path, String address) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        request.setServletPath(path);
        request.setRemoteAddr(address);
        return request;
    }

    private static List<String> refusalLines(CapturedOutput output, int from) {
        return output.getAll().substring(from).lines()
                .filter(line -> line.contains("sign-in requests refused"))
                .map(line -> line.substring(line.indexOf("web: ")))
                .toList();
    }

    private static List<String> warnings(CapturedOutput output, int from) {
        return output.getAll().substring(from).lines().filter(line -> line.contains("forwarded headers")).toList();
    }
}
