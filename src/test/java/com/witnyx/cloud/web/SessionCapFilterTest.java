package com.witnyx.cloud.web;

import com.witnyx.cloud.testing.MutableClock;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.catalina.session.TooManyActiveSessionsException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AuthenticationServiceException;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The answer at the session cap (plan C5B1, ruling 5 and amendments A5 and A29), without a server. */
@ExtendWith(OutputCaptureExtension.class)
class SessionCapFilterTest {

    private static final String LINE = "web: the session cap of 3 (witnyx.limits.max-sessions) is reached; "
            + "requests that needed a new session answered 503 busy since the last such line: ";

    private final MutableClock clock = new MutableClock(Instant.parse("2026-11-16T07:15:00Z"));
    private final SessionCapFilter filter = new SessionCapFilter(3, clock);

    /**
     * The sign-in's start hands on its failure wrapped as an authentication failure; whatever the request had set
     * before (here a header and a cookie) is gone from the answer.
     */
    @Test
    void aSignInStartAtTheCapGets503AndTheShortPlainPageOnly() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request(), response, (request, answer) -> {
            HttpServletResponse http = (HttpServletResponse) answer;
            http.setHeader("X-Set-Before", "1");
            http.addCookie(new Cookie("set-before", "1"));
            throw new AuthenticationServiceException("Authorization Request failed", full());
        });

        assertThat(response.getStatus()).isEqualTo(503);
        assertThat(response.getContentType()).isEqualTo("text/plain;charset=UTF-8");
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(response.getContentAsString()).isEqualTo(SessionCapFilter.BUSY_PAGE)
                .isEqualTo("The service is busy. Please try again in a few minutes.\n");
        assertThat(response.getHeader("X-Set-Before")).isNull();
        assertThat(response.getCookies()).isEmpty();
    }

    /** A refusal that reaches the filter inside another failure, as from a controller, gets the same page. */
    @Test
    void theCapsRefusalIsFoundAmongTheFailuresCauses() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request(), response, failing(new ServletException("Request processing failed", full())));

        assertThat(response.getStatus()).isEqualTo(503);
        assertThat(response.getContentAsString()).isEqualTo(SessionCapFilter.BUSY_PAGE);
    }

    @Test
    void theFirstRefusalLogsOneWarningNamingTheCapAndNothingOfTheFailure(CapturedOutput output) throws Exception {
        int before = output.getAll().length();

        refuse();

        String logged = output.getAll().substring(before);
        assertThat(logged.lines().toList()).singleElement().satisfies(line -> assertThat(line)
                .containsPattern("\\bWARN\\b").endsWith(LINE + "1"));
        assertThat(logged).doesNotContain("Too many active sessions").doesNotContain("Exception");
    }

    /** Amendment A29: at most one line a minute, by the injected clock, with the refusals since the last line. */
    @Test
    void theWarningIsWrittenAtMostOnceAMinuteWithTheRefusalsSinceTheLastOne(CapturedOutput output)
            throws Exception {
        int before = output.getAll().length();

        refuse();
        clock.advance(Duration.ofSeconds(30));
        refuse();
        refuse();
        clock.advance(Duration.ofSeconds(29));
        refuse();
        clock.advance(Duration.ofSeconds(1));
        refuse();

        assertThat(lines(output, before)).hasSize(2).satisfiesExactly(
                first -> assertThat(first).endsWith(LINE + "1"),
                second -> assertThat(second).endsWith(LINE + "4"));
    }

    /** A clock that went back, as a test's does between tests, counts as a minute passed. */
    @Test
    void aClockThatWentBackWritesTheNextWarning(CapturedOutput output) throws Exception {
        int before = output.getAll().length();

        refuse();
        clock.advance(Duration.ofSeconds(-1));
        refuse();

        assertThat(lines(output, before)).hasSize(2).satisfiesExactly(
                first -> assertThat(first).endsWith(LINE + "1"),
                second -> assertThat(second).endsWith(LINE + "1"));
    }

    @Test
    void anyOtherFailurePassesOnUntouched(CapturedOutput output) {
        MockHttpServletResponse response = new MockHttpServletResponse();
        IllegalStateException other = new IllegalStateException("something else");
        int before = output.getAll().length();

        assertThatThrownBy(() -> filter.doFilter(request(), response, failing(other))).isSameAs(other);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(lines(output, before)).isEmpty();
    }

    @Test
    void aFailureAtTheCapAfterTheAnswerBeganPassesOn() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        TooManyActiveSessionsException full = full();
        response.setCommitted(true);

        assertThatThrownBy(() -> filter.doFilter(request(), response, failing(full))).isSameAs(full);
    }

    @Test
    void aRequestThatFailsNothingPassesThrough() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request(), response, (request, answer) -> ((HttpServletResponse) answer).setStatus(302));

        assertThat(response.getStatus()).isEqualTo(302);
    }

    /** One sign-in start refused at the cap. */
    private void refuse() throws Exception {
        filter.doFilter(request(), new MockHttpServletResponse(), failing(full()));
    }

    /** The session cap's warning lines written since {@code before}. */
    private static List<String> lines(CapturedOutput output, int before) {
        return output.getAll().substring(before).lines().filter(line -> line.contains("session cap")).toList();
    }

    /** What Tomcat throws at the cap. */
    private static TooManyActiveSessionsException full() {
        return new TooManyActiveSessionsException("createSession: Too many active sessions", 3);
    }

    private static MockHttpServletRequest request() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", SignIn.START);
        request.setServletPath(SignIn.START);
        return request;
    }

    private static FilterChain failing(Exception failure) {
        return (request, response) -> {
            if (failure instanceof ServletException servlet) {
                throw servlet;
            }
            throw (RuntimeException) failure;
        };
    }
}
