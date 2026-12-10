package com.witnyx.cloud.web;

import com.witnyx.cloud.demo.DemoOidcController;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.web.BodyGateFilter.Verdict;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.Part;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterProperties;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import tools.jackson.databind.json.JsonMapper;

import java.io.BufferedReader;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The body gate (plan C5B1, review rulings R2 and R22), without a server: which method, address, {@code Content-Type}
 * and declared length pass, with exports off (the default) and on, and with the demo's forms on (plan M9c, ruling
 * M9c-4), and the answer to the others, given before anything touches the body.
 */
@ExtendWith(OutputCaptureExtension.class)
class BodyGateFilterTest {

    private static final String TYPE_ERROR = "{\"error\":{\"code\":\"bad_request\",\"message\":\"this address does "
            + "not take a body of this content type\"}}";
    private static final String LENGTH_ERROR = "{\"error\":{\"code\":\"bad_request\",\"message\":\"a form body here "
            + "must declare a Content-Length of at most 4096 bytes\"}}";
    private static final String FORM = "application/x-www-form-urlencoded";

    private final MutableClock clock = new MutableClock(Instant.parse("2026-11-16T07:15:00Z"));
    private final BodyGateFilter filter = new BodyGateFilter(JsonMapper.builder().build(), clock, false, false);
    private final BodyGateFilter exportsOn = new BodyGateFilter(JsonMapper.builder().build(), clock, true, false);
    private final BodyGateFilter demoOn = new BodyGateFilter(JsonMapper.builder().build(), clock, false, true);
    private final AtomicInteger passedOn = new AtomicInteger();
    private final FilterChain chain = (request, response) -> passedOn.incrementAndGet();

    /** The upload, the acknowledge button and every body of neither kind; exports are off. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "POST   | /api/v1/deploys                | multipart/form-data; boundary=b",
            "POST   | /api/v1/deploys;x=1            | multipart/form-data; boundary=b",
            "POST   | /api/v1/deploys                | multipart/mixed; boundary=b",
            "POST   | /api/v1/deploys                | application/x-www-form-urlencoded",
            "POST   | /ack/abc.DEF-123_x             | application/x-www-form-urlencoded",
            "POST   | /ack/abc;x=1                   | application/x-www-form-urlencoded",
            "POST   | /api/v1/exports                | application/json",
            "POST   | /api/v1/services               | application/json",
            "PUT    | /api/v1/services/x             | application/json",
            "POST   | /api/v1/keys                   | ''",
            "POST   | /logout                        | ''",
            "POST   | /oauth2/authorization/oidc     | application/octet-stream",
            "POST   | /login/oauth2/code/oidc        | text/plain",
            "GET    | /                              | ''",
            "DELETE | /api/v1/services/x             | multipart"})
    void theseRequestsPass(String method, String path, String contentType) throws Exception {
        MockHttpServletResponse response = send(filter, method, path, contentType);

        assertThat(passedOn).hasValue(1);
        assertThat(response.getStatus()).isEqualTo(200);
    }

    /** While exports are on, the export form passes too (review ruling R22). */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "/api/v1/exports      | application/x-www-form-urlencoded",
            "/api/v1/exports      | application/x-www-form-urlencoded; charset=UTF-8",
            "/api/v1/exports;x    | application/x-www-form-urlencoded",
            "/ack/abc             | application/x-www-form-urlencoded",
            "/api/v1/deploys      | multipart/form-data; boundary=b"})
    void whileExportsAreOnTheExportFormPassesToo(String path, String contentType) throws Exception {
        MockHttpServletResponse response = send(exportsOn, "POST", path, contentType);

        assertThat(passedOn).hasValue(1);
        assertThat(response.getStatus()).isEqualTo(200);
    }

    /** A multipart or form body anywhere else: the web app's API answers with its JSON error. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "POST   | /api/v1/exports                | application/x-www-form-urlencoded",
            "POST   | /api/v1/exports;x              | application/x-www-form-urlencoded",
            "POST   | /api/v1/deploys/x              | multipart/form-data; boundary=b",
            "POST   | /api/v1/deploys/               | multipart/form-data; boundary=b",
            "POST   | /api/v1/services               | multipart/form-data; boundary=b",
            "POST   | /api/v1/services               | application/x-www-form-urlencoded",
            "POST   | /api/v1/keys                   | application/x-www-form-urlencoded",
            "POST   | /api/v1/exports                | multipart/form-data; boundary=b",
            "POST   | /api/v1/exports/x              | application/x-www-form-urlencoded",
            "PUT    | /api/v1/exports                | application/x-www-form-urlencoded",
            "PUT    | /api/v1/services/x             | application/x-www-form-urlencoded",
            "DELETE | /api/v1/keys/x                 | application/x-www-form-urlencoded",
            "POST   | /api/v1                        | multipart/form-data; boundary=b"})
    void elsewhereUnderTheApiTheAnswerIs415WithTheApisError(String method, String path, String contentType)
            throws Exception {
        MockHttpServletResponse response = send(filter, method, path, contentType);

        assertThat(passedOn).hasValue(0);
        assertThat(response.getStatus()).isEqualTo(415);
        assertThat(response.getContentType()).isEqualTo("application/json");
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(response.getContentAsString()).isEqualTo(TYPE_ERROR);
    }

    /** With exports on, the export address still takes no multipart body, and no other method. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "POST   | /api/v1/exports                | multipart/form-data; boundary=b",
            "PUT    | /api/v1/exports                | application/x-www-form-urlencoded",
            "POST   | /api/v1/exports/x              | application/x-www-form-urlencoded"})
    void whileExportsAreOnTheExportAddressTakesOnlyAPostedForm(String method, String path, String contentType)
            throws Exception {
        MockHttpServletResponse response = send(exportsOn, method, path, contentType);

        assertThat(passedOn).hasValue(0);
        assertThat(response.getStatus()).isEqualTo(415);
        assertThat(response.getContentAsString()).isEqualTo(TYPE_ERROR);
    }

    /** Outside the web app's API, the sign-in's addresses included, the answer is a short plain page. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "POST   | /oauth2/authorization/oidc     | multipart/form-data; boundary=b",
            "POST   | /oauth2/authorization/oidc     | application/x-www-form-urlencoded",
            "POST   | /login/oauth2/code/oidc        | multipart/form-data; boundary=b",
            "POST   | /login/oauth2/code/oidc        | application/x-www-form-urlencoded",
            "POST   | /logout                        | application/x-www-form-urlencoded",
            "POST   | /ack/abc                       | multipart/form-data; boundary=b",
            "POST   | /ack                           | application/x-www-form-urlencoded",
            "POST   | /ack/                          | application/x-www-form-urlencoded",
            "POST   | /ack/abc/def                   | application/x-www-form-urlencoded",
            "PUT    | /ack/abc                       | application/x-www-form-urlencoded",
            "PUT    | /api/v1/deploys                | multipart/form-data; boundary=b",
            "GET    | /api/v1/deploys                | multipart/form-data; boundary=b",
            "PATCH  | /api/v1/deploys                | application/x-www-form-urlencoded",
            "post   | /api/v1/deploys                | multipart/form-data; boundary=b",
            "POST   | /                              | multipart/mixed; boundary=b",
            "POST   | /actuator/health               | application/x-www-form-urlencoded"})
    void elsewhereTheAnswerIs415WithAShortPlainPage(String method, String path, String contentType)
            throws Exception {
        MockHttpServletResponse response = send(filter, method, path, contentType);

        assertThat(passedOn).hasValue(0);
        assertThat(response.getStatus()).isEqualTo(415);
        assertThat(response.getContentType()).isEqualTo("text/plain;charset=UTF-8");
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(response.getContentAsString()).isEqualTo(BodyGateFilter.REFUSED_PAGE)
                .isEqualTo("This address does not take a body of this content type.\n");
    }

    /** Every spelling that Tomcat could read as one of the two kinds counts as it. */
    @ParameterizedTest
    @ValueSource(strings = {
            "Multipart/Form-Data; boundary=b",
            "MULTIPART/MIXED",
            "  multipart/form-data; boundary=b",
            "multipart / form-data; boundary=b",
            "multipart\t/\tform-data",
            "multipart/form-data, text/plain",
            "multipart/related; type=x",
            "Application/X-WWW-Form-Urlencoded",
            "application/x-www-form-urlencoded ; charset=UTF-8",
            "application / x-www-form-urlencoded",
            "application/x-www-form-urlencoded, text/plain"})
    void everySpellingOfTheTwoKindsIsRefusedWhereNoneIsTaken(String contentType) throws Exception {
        assertThat(send(filter, "POST", "/api/v1/services", contentType).getStatus()).isEqualTo(415);
        assertThat(passedOn).hasValue(0);
    }

    /**
     * Where a form is taken (the export address while exports are on, and the acknowledge address), it must declare
     * a length of at most 4 KiB; a chunked body declares none. A request with neither header has no body. The
     * upload's address keeps its contract, whatever the length.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "/api/v1/exports | 0       | false | PASS",
            "/api/v1/exports | 459     | false | PASS",
            "/api/v1/exports | 4096    | false | PASS",
            "/api/v1/exports | -1      | false | PASS",
            "/api/v1/exports | 4097    | false | TOO_LONG",
            "/api/v1/exports | 73000   | false | TOO_LONG",
            "/api/v1/exports | -1      | true  | TOO_LONG",
            "/api/v1/exports | 100     | true  | TOO_LONG",
            "/ack/abc        | 0       | false | PASS",
            "/ack/abc        | 4096    | false | PASS",
            "/ack/abc        | 5120    | false | TOO_LONG",
            "/ack/abc        | -1      | true  | TOO_LONG",
            "/api/v1/deploys | 62914560 | false | PASS",
            "/api/v1/deploys | -1      | true  | PASS",
            "/api/v1/services | 10     | false | TYPE_NOT_TAKEN"})
    void aTakenFormMustDeclareALengthOfAtMostFourKiB(String path, long length, boolean chunked, Verdict verdict) {
        assertThat(exportsOn.verdict("POST", path, FORM, length, chunked)).isEqualTo(verdict);
    }

    /** While exports are off, the export address takes no form, whatever its length. */
    @Test
    void whileExportsAreOffTheExportFormIsOfATypeNotTakenWhateverItsLength() {
        assertThat(filter.verdict("POST", "/api/v1/exports", FORM, 459, false)).isEqualTo(Verdict.TYPE_NOT_TAKEN);
        assertThat(filter.verdict("POST", "/api/v1/exports", FORM, -1, true)).isEqualTo(Verdict.TYPE_NOT_TAKEN);
        assertThat(filter.verdict("POST", "/ack/abc", FORM, 5120, false)).isEqualTo(Verdict.TOO_LONG);
    }

    /** Too long, or of no declared length: {@code 413}, the API's error under {@code /api/v1}. */
    @Test
    void aFormTooLongForTheExportIs413WithTheApisError() throws Exception {
        MockHttpServletRequest request = request("POST", "/api/v1/exports", FORM);
        request.setContent(new byte[4097]);
        MockHttpServletResponse response = new MockHttpServletResponse();

        exportsOn.doFilter(request, response, chain);

        assertThat(passedOn).hasValue(0);
        assertThat(response.getStatus()).isEqualTo(413);
        assertThat(response.getContentType()).isEqualTo("application/json");
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(response.getContentAsString()).isEqualTo(LENGTH_ERROR);
    }

    /** Outside the API, as on the acknowledge address, {@code 413} is a short plain page. */
    @Test
    void aChunkedFormToTheAcknowledgeAddressIs413WithAShortPlainPage() throws Exception {
        MockHttpServletRequest request = request("POST", "/ack/abc", FORM);
        request.addHeader("Transfer-Encoding", "chunked");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, chain);

        assertThat(passedOn).hasValue(0);
        assertThat(response.getStatus()).isEqualTo(413);
        assertThat(response.getContentType()).isEqualTo("text/plain;charset=UTF-8");
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(response.getContentAsString()).isEqualTo(BodyGateFilter.TOO_LONG_PAGE)
                .isEqualTo("A form body here must declare a Content-Length of at most 4096 bytes.\n");
    }

    /** The answer comes without a read of the body, a parameter or a part. */
    @Test
    void aRefusalNeverTouchesTheBody() throws Exception {
        for (Map.Entry<String, String> refused : Map.of("/api/v1/services", "multipart/form-data; boundary=b",
                "/ack/abc", FORM).entrySet()) {
            MockHttpServletRequest request = new Untouchable("POST", refused.getKey());
            request.setContentType(refused.getValue());
            request.addHeader("Transfer-Encoding", "chunked");
            MockHttpServletResponse response = new MockHttpServletResponse();

            exportsOn.doFilter(request, response, chain);

            assertThat(response.getStatus()).isIn(413, 415);
            assertThat(request.getSession(false)).isNull();
        }
        assertThat(passedOn).hasValue(0);
    }

    /**
     * One line per status, then the refusals of the next minute in the first line after it; never the address, the
     * type or the length.
     */
    @Test
    void theRefusalsAreLoggedAtMostOnceAMinuteWithTheirCount(CapturedOutput output) throws Exception {
        String types = "web: requests refused 415 with a multipart or form body where none is taken since the last "
                + "such line: ";
        String lengths = "web: requests refused 413 with a form body over 4096 bytes or of no declared length since "
                + "the last such line: ";
        send(filter, "POST", "/api/v1/services", "multipart/form-data; boundary=SECRETMARKER");
        send(filter, "POST", "/oauth2/authorization/oidc", FORM);
        tooLong("/ack/SECRETTOKEN");
        tooLong("/ack/SECRETTOKEN");
        clock.advance(Duration.ofSeconds(59));
        send(filter, "POST", "/logout", FORM);
        clock.advance(Duration.ofSeconds(1));

        send(filter, "POST", "/api/v1/services", FORM);
        tooLong("/ack/SECRETTOKEN");

        assertThat(output.getAll().lines().filter(each -> each.contains("refused 41")))
                .satisfiesExactly(
                        each -> assertThat(each).endsWith(types + 1),
                        each -> assertThat(each).endsWith(lengths + 1),
                        each -> assertThat(each).endsWith(types + 3),
                        each -> assertThat(each).endsWith(lengths + 2));
        assertThat(output.getAll()).doesNotContain("SECRETMARKER").doesNotContain("SECRETTOKEN")
                .doesNotContain("/api/v1/services").doesNotContain("/logout");
    }

    /**
     * Plan M9c, ruling M9c-4: the demo's provider takes its code and its token request as forms, so in the demo, and
     * only there, its two form addresses take a posted form. Its other addresses, and other methods and types, still
     * take none.
     */
    @ParameterizedTest
    @ValueSource(strings = {"/demo/oidc/authorize", "/demo/oidc/token"})
    void theDemoFormsPassOnlyWhenTheDemoIsOn(String path) throws Exception {
        MockHttpServletResponse on = send(demoOn, "POST", path, FORM);

        assertThat(on.getStatus()).isEqualTo(200);
        assertThat(passedOn).hasValue(1);
        assertThat(demoOn.verdict("POST", path, FORM, 4096, false)).isEqualTo(Verdict.PASS);

        MockHttpServletResponse off = send(filter, "POST", path, FORM);

        assertThat(off.getStatus()).isEqualTo(415);
        assertThat(off.getContentAsString()).isEqualTo(BodyGateFilter.REFUSED_PAGE);
        assertThat(passedOn).hasValue(1);
        assertThat(exportsOn.verdict("POST", path, FORM, 10, false)).isEqualTo(Verdict.TYPE_NOT_TAKEN);
        assertThat(demoOn.verdict("POST", path, "multipart/form-data; boundary=b", 10, false))
                .isEqualTo(Verdict.TYPE_NOT_TAKEN);
        assertThat(demoOn.verdict("PUT", path, FORM, 10, false)).isEqualTo(Verdict.TYPE_NOT_TAKEN);
    }

    /** In the demo, its other addresses still take no form. */
    @ParameterizedTest
    @ValueSource(strings = {"/demo/oidc/jwks", "/demo/tsa", "/demo/oidc/authorize/x", "/demo/oidc", "/demo"})
    void theDemosOtherAddressesTakeNoForm(String path) {
        assertThat(demoOn.verdict("POST", path, FORM, 10, false)).isEqualTo(Verdict.TYPE_NOT_TAKEN);
    }

    /** As on the acknowledge address: at most 4 KiB, declared; {@code 413} with the short plain page past it. */
    @ParameterizedTest
    @ValueSource(strings = {"/demo/oidc/authorize", "/demo/oidc/token"})
    void aDemoFormOver4096BytesIsTooLong(String path) throws Exception {
        MockHttpServletRequest request = request("POST", path, FORM);
        request.setContent(new byte[4097]);
        MockHttpServletResponse response = new MockHttpServletResponse();

        demoOn.doFilter(request, response, chain);

        assertThat(passedOn).hasValue(0);
        assertThat(response.getStatus()).isEqualTo(413);
        assertThat(response.getContentType()).isEqualTo("text/plain;charset=UTF-8");
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(response.getContentAsString()).isEqualTo(BodyGateFilter.TOO_LONG_PAGE);
        assertThat(demoOn.verdict("POST", path, FORM, 73000, false)).isEqualTo(Verdict.TOO_LONG);
    }

    /**
     * A chunked form declares no length: {@code 413}, on the token address too. The sign-in's own token request
     * declares its length, so it passes ({@code DemoSignInTest}).
     */
    @ParameterizedTest
    @ValueSource(strings = {"/demo/oidc/authorize", "/demo/oidc/token"})
    void aChunkedDemoFormIsTooLong(String path) {
        assertThat(demoOn.verdict("POST", path, FORM, -1, true)).isEqualTo(Verdict.TOO_LONG);
        assertThat(demoOn.verdict("POST", path, FORM, 100, true)).isEqualTo(Verdict.TOO_LONG);
    }

    /** The gate names the demo's addresses itself, outside the demo's package; they are the controller's. */
    @Test
    void theDemoAddressesAreTheControllers() {
        assertThat(BodyGateFilter.DEMO_AUTHORIZE_PATH).isEqualTo(DemoOidcController.AUTHORIZE_PATH)
                .isEqualTo("/demo/oidc/authorize");
        assertThat(BodyGateFilter.DEMO_TOKEN_PATH).isEqualTo(DemoOidcController.TOKEN_PATH)
                .isEqualTo("/demo/oidc/token");
    }

    /** First of all: before the per-address limits, the session cap and Spring Security. */
    @Test
    void theGateComesBeforeEveryOtherFilterThatDoesAnyWork() {
        assertThat(BodyGateFilter.ORDER).isEqualTo(-103)
                .isLessThan(ClientLimitFilter.ORDER)
                .isLessThan(SessionCapFilter.ORDER)
                .isLessThan(SecurityFilterProperties.DEFAULT_FILTER_ORDER);
    }

    private void tooLong(String path) throws Exception {
        MockHttpServletRequest request = request("POST", path, FORM);
        request.setContent(new byte[5120]);
        filter.doFilter(request, new MockHttpServletResponse(), chain);
    }

    private MockHttpServletResponse send(BodyGateFilter gate, String method, String path, String contentType)
            throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        gate.doFilter(request(method, path, contentType), response, chain);
        return response;
    }

    private static MockHttpServletRequest request(String method, String path, String contentType) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        request.setServletPath(path);
        if (!contentType.isEmpty()) {
            request.setContentType(contentType);
        }
        return request;
    }

    /** A request whose body, parameters and parts must not be asked for. */
    private static final class Untouchable extends MockHttpServletRequest {

        Untouchable(String method, String path) {
            super(method, path);
            setServletPath(path);
        }

        @Override
        public ServletInputStream getInputStream() {
            throw new AssertionError("the body was read");
        }

        @Override
        public BufferedReader getReader() {
            throw new AssertionError("the body was read");
        }

        @Override
        public String getParameter(String name) {
            throw new AssertionError("a parameter was read");
        }

        @Override
        public Map<String, String[]> getParameterMap() {
            throw new AssertionError("the parameters were read");
        }

        @Override
        public Collection<Part> getParts() {
            throw new AssertionError("the parts were read");
        }
    }
}
