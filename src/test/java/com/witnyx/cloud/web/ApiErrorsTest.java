package com.witnyx.cloud.web;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.RequestDispatcher;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.TypeMismatchException;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.mock.http.MockHttpInputMessage;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.web.csrf.MissingCsrfTokenException;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.servlet.resource.NoResourceFoundException;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** The API's JSON errors (plan C5A, ruling 12 and amendments A2, A17 and A20), without a server. */
@ExtendWith(OutputCaptureExtension.class)
class ApiErrorsTest {

    private final ApiErrors errors = new ApiErrors(JsonMapper.builder().build(), java.time.Clock.systemUTC());

    @Test
    void theFactoriesGiveTheirCodesAndFixedMessages() {
        assertThat(List.of(ApiException.notFound(), ApiException.badRequest("the name must be 1 to 64 characters"),
                ApiException.nameTaken(), ApiException.busy(), ApiException.integrity()))
                .extracting(e -> e.code().status() + " " + e.code().code() + ": " + e.getMessage())
                .containsExactly(
                        "404 not_found: nothing is here",
                        "400 bad_request: the name must be 1 to 64 characters",
                        "409 name_taken: the name is already taken",
                        "503 busy: the service is busy; try again shortly",
                        "503 integrity: the evidence did not pass its integrity check, so nothing was done");
    }

    @Test
    void aRefusalIsAnsweredWithItsCodeAndMessageAndNoStore() {
        ResponseEntity<ApiError> answer = errors.refused(ApiException.badRequest("the scope must be service or "
                + "vulnerability"));

        assertThat(answer.getStatusCode().value()).isEqualTo(400);
        assertThat(answer.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(answer.getHeaders().getContentType()).hasToString("application/json");
        assertThat(answer.getBody()).isEqualTo(new ApiError(new ApiError.Body("bad_request",
                "the scope must be service or vulnerability")));
    }

    @ParameterizedTest
    @CsvSource({"400, bad_request, 400", "401, unauthenticated, 401", "403, bad_request, 400",
            "404, not_found, 404", "405, method_not_allowed, 405", "406, not_acceptable, 406",
            "409, bad_request, 400", "413, bad_request, 400", "415, bad_request, 400", "500, internal, 500",
            "502, internal, 500", "503, busy, 503"})
    void aStatusChosenBySpringOrTomcatKeepsItsCodeOrFallsBack(int status, String code, int answered) {
        ApiErrorCode chosen = ApiErrorCode.forStatus(status);

        assertThat(chosen.code()).isEqualTo(code);
        assertThat(chosen.status()).isEqualTo(answered);
    }

    @Test
    void springMvcsRefusalsKeepTheirStatus() {
        assertThat(code(errors.failed(new HttpRequestMethodNotSupportedException("PATCH"))))
                .isEqualTo("405 method_not_allowed");
        assertThat(code(errors.failed(new HttpMediaTypeNotAcceptableException("text/html"))))
                .isEqualTo("406 not_acceptable");
        assertThat(code(errors.failed(new HttpMediaTypeNotSupportedException("text/plain"))))
                .isEqualTo("400 bad_request");
        assertThat(code(errors.failed(new NoResourceFoundException(HttpMethod.GET, "/api/v1/nope", "nope"))))
                .isEqualTo("404 not_found");
        assertThat(code(errors.unreadable(new HttpMessageNotReadableException("bad json",
                new MockHttpInputMessage(new byte[0]))))).isEqualTo("400 bad_request");
        assertThat(code(errors.unreadable(new TypeMismatchException("x", UUID.class))))
                .isEqualTo("400 bad_request");
        assertThat(code(errors.unauthenticated(new InsufficientAuthenticationException("gone"))))
                .isEqualTo("401 unauthenticated");
        assertThat(code(errors.denied(new MissingCsrfTokenException(null)))).isEqualTo("403 csrf");
        assertThat(code(errors.denied(new AccessDeniedException("no")))).isEqualTo("404 not_found");
    }

    /** A failure is logged by its class name only; its message could quote outside text. */
    @Test
    void anyOtherFailureIsInternalAndLoggedByItsClassOnly(CapturedOutput output) {
        ResponseEntity<ApiError> answer = errors.failed(new IllegalStateException("failed for Example GmbH"));

        assertThat(code(answer)).isEqualTo("500 internal");
        assertThat(answer.getBody().error().message()).isEqualTo("an internal error stopped the request");
        assertThat(output.getAll())
                .contains("web: a request failed with java.lang.IllegalStateException; answered internal")
                .doesNotContain("Example GmbH");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/v1", "/api/v1/", "/api/v1/me", "/api/v1/deploys/", "/api/v1/deploys/x",
            "/api/v1/services/abc", "/api/v1/services;x=1", "/api/v1;x/me"})
    void theApiIsEverythingUnderApiV1(String path) {
        assertThat(ApiErrors.isApi(path)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/v1/deploys", "/api/v1/deploys;x", "/api/v1/deploys;jsessionid=1", "/api/v10",
            "/api/v1x", "/api", "/", "/services/abc", "/ack/x"})
    void theUploadAndEverythingElseAreNot(String path) {
        assertThat(ApiErrors.isApi(path)).isFalse();
    }

    @Test
    void theEntryPointAnswers401UnderTheApiAnd404Elsewhere() throws Exception {
        MockHttpServletResponse api = new MockHttpServletResponse();
        MockHttpServletResponse page = new MockHttpServletResponse();

        errors.commence(request("/api/v1/me", "/api/v1/me"), api, new BadCredentialsException("x"));
        errors.commence(request("/nope", "/nope"), page, new BadCredentialsException("x"));

        assertThat(api.getStatus()).isEqualTo(401);
        assertThat(api.getContentAsString()).isEqualTo(WebSecurityTest.SIGNED_OUT);
        assertThat(api.getContentType()).isEqualTo("application/json");
        assertThat(api.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(page.getStatus()).isEqualTo(404);
        assertThat(page.getContentAsString()).isEqualTo(WebSecurityTest.NOT_FOUND);
    }

    /**
     * R1: the entry point reads the address decoded, as the chain's rules matched it, so an encoded address that
     * reached it under the API is still answered {@code 401}, and an encoded one elsewhere {@code 404}.
     */
    @Test
    void theEntryPointReadsTheDecodedAddress() throws Exception {
        MockHttpServletResponse api = new MockHttpServletResponse();
        MockHttpServletResponse page = new MockHttpServletResponse();

        errors.commence(request("/%61pi/v1/me", "/api/v1/me"), api, new BadCredentialsException("x"));
        errors.commence(request("/%6Eope", "/nope"), page, new BadCredentialsException("x"));

        assertThat(api.getStatus()).isEqualTo(401);
        assertThat(api.getContentAsString()).isEqualTo(WebSecurityTest.SIGNED_OUT);
        assertThat(page.getStatus()).isEqualTo(404);
    }

    @Test
    void theDecodedAddressIsTheServletPathAndThePathInfo() {
        MockHttpServletRequest split = request("/%61pi/v1/me", "/api");
        split.setPathInfo("/v1/me");

        assertThat(ApiErrors.path(split)).isEqualTo("/api/v1/me");
        assertThat(ApiErrors.path(request("/%61pi/v1/me", "/api/v1/me"))).isEqualTo("/api/v1/me");
    }

    @Test
    void theDeniedHandlerAnswers403ForTheCsrfCheckAnd404Otherwise() throws Exception {
        MockHttpServletResponse csrf = new MockHttpServletResponse();
        MockHttpServletResponse other = new MockHttpServletResponse();

        errors.handle(new MockHttpServletRequest("POST", "/logout"), csrf, new MissingCsrfTokenException(null));
        errors.handle(new MockHttpServletRequest("POST", "/nope"), other, new AccessDeniedException("no"));

        assertThat(csrf.getStatus()).isEqualTo(403);
        assertThat(csrf.getContentAsString()).isEqualTo(WebSecurityTest.CSRF_REFUSED);
        assertThat(other.getStatus()).isEqualTo(404);
        assertThat(other.getContentAsString()).isEqualTo(WebSecurityTest.NOT_FOUND);
    }

    @Test
    void anErrorDispatchUnderTheApiIsAnsweredWithItsCode() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        boolean answered = errors.answerErrorDispatch(errorDispatch("/api/v1/services", 405), response);

        assertThat(answered).isTrue();
        assertThat(response.getStatus()).isEqualTo(405);
        assertThat(response.getContentAsString()).isEqualTo("{\"error\":{\"code\":\"method_not_allowed\","
                + "\"message\":\"this method is not allowed at this address\"}}");
    }

    /** R1 and amendment A2: the failed request's raw address is decoded before it is read. */
    @Test
    void anErrorDispatchReadsTheFailedAddressDecoded() throws Exception {
        MockHttpServletResponse nope = new MockHttpServletResponse();
        MockHttpServletResponse method = new MockHttpServletResponse();
        MockHttpServletResponse upload = new MockHttpServletResponse();
        MockHttpServletResponse malformed = new MockHttpServletResponse();

        assertThat(errors.answerErrorDispatch(errorDispatch("/%61pi/v1/nope", 404), nope)).isTrue();
        assertThat(errors.answerErrorDispatch(errorDispatch("/api/v%31/services", 405), method)).isTrue();
        assertThat(errors.answerErrorDispatch(errorDispatch("/api/v1/%64eploys", 405), upload)).isFalse();
        assertThat(errors.answerErrorDispatch(errorDispatch("/api/v1/a%zzb", 400), malformed)).isTrue();

        assertThat(nope.getStatus()).isEqualTo(404);
        assertThat(nope.getContentAsString()).isEqualTo(WebSecurityTest.NOT_FOUND);
        assertThat(method.getStatus()).isEqualTo(405);
        assertThat(upload.getContentAsString()).isEmpty();
        assertThat(malformed.getContentAsString()).isEqualTo(WebSecurityTest.BAD_REQUEST);
    }

    @Test
    void anErrorDispatchForTheUploadOrAPageIsLeftToSpringBoot() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockHttpServletRequest notAnErrorDispatch = new MockHttpServletRequest("GET", "/api/v1/services");

        assertThat(errors.answerErrorDispatch(errorDispatch("/api/v1/deploys", 405), response)).isFalse();
        assertThat(errors.answerErrorDispatch(errorDispatch("/index.html", 404), response)).isFalse();
        assertThat(errors.answerErrorDispatch(notAnErrorDispatch, response)).isFalse();
        assertThat(response.getContentAsString()).isEmpty();
    }

    /** A request as Tomcat hands it on: the raw address, and the decoded one as the servlet path. */
    private static MockHttpServletRequest request(String raw, String decoded) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", raw);
        request.setServletPath(decoded);
        return request;
    }

    private static MockHttpServletRequest errorDispatch(String uri, int status) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/error");
        request.setDispatcherType(DispatcherType.ERROR);
        request.setAttribute(RequestDispatcher.ERROR_REQUEST_URI, uri);
        request.setAttribute(RequestDispatcher.ERROR_STATUS_CODE, status);
        return request;
    }

    private static String code(ResponseEntity<ApiError> answer) {
        return answer.getStatusCode().value() + " " + answer.getBody().error().code();
    }
}
