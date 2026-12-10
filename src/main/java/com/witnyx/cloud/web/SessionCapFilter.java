package com.witnyx.cloud.web;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.catalina.session.TooManyActiveSessionsException;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterProperties;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * The answer at the session cap (plan C5B1, ruling 5 and amendment A5). When Tomcat already keeps
 * {@code witnyx.limits.max-sessions} sessions, it refuses a request's new session with
 * {@link TooManyActiveSessionsException}. The one request that creates a session for a signed-out browser is the
 * sign-in's start, which hands the refusal on to this filter ({@link SignIn}); an API request never creates one.
 * This filter, just outside Spring Security, answers it {@code 503} with a short fixed page in plain text, so neither
 * Spring Boot's {@code 500} page nor a stack trace appears. Any other failure passes on untouched.
 *
 * <p>It logs one warning line naming the cap, at most once a minute by the injected clock, with the number of
 * refusals since the last such line (amendment A29); never the exception's message or a stack trace. Refusals after
 * the last line are counted in the next one.
 */
final class SessionCapFilter implements Filter {

    /** Just before Spring Security's filters (-100), and after the per-address limits (-102, amendment A15). */
    static final int ORDER = SecurityFilterProperties.DEFAULT_FILTER_ORDER - 1;

    /** The page that answers a request at the cap. */
    static final String BUSY_PAGE = "The service is busy. Please try again in a few minutes.\n";

    /** The shortest time between two warning lines. */
    static final Duration LOG_INTERVAL = Duration.ofMinutes(1);

    /** How many causes deep a failure is searched for the cap's exception. */
    private static final int MAX_CAUSES = 16;

    private static final Logger log = LoggerFactory.getLogger(SessionCapFilter.class);

    private final int maxSessions;
    private final Clock clock;

    /** When the last warning line was written; null before the first. Guarded by {@code this}. */
    private @Nullable Instant lastLine;

    /** Refusals since the last warning line. Guarded by {@code this}. */
    private long refusals;

    /**
     * @param maxSessions the cap, named in the warning line
     * @param clock       the injected clock, which spaces the warning lines
     */
    SessionCapFilter(int maxSessions, Clock clock) {
        this.maxSessions = maxSessions;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        try {
            chain.doFilter(request, response);
        } catch (IOException | ServletException | RuntimeException failure) {
            if (!atTheCap(failure) || response.isCommitted()) {
                throw failure;
            }
            refused();
            writeBusyPage((HttpServletResponse) response);
        }
    }

    /**
     * Writes the {@code 503} page in place of anything the answer holds so far, such as headers and cookies set
     * before the refusal.
     */
    static void writeBusyPage(HttpServletResponse response) throws IOException {
        byte[] page = BUSY_PAGE.getBytes(StandardCharsets.UTF_8);
        response.reset();
        response.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
        response.setContentType("text/plain;charset=UTF-8");
        response.setHeader(HttpHeaders.CACHE_CONTROL, CacheControl.noStore().getHeaderValue());
        response.setContentLength(page.length);
        response.getOutputStream().write(page);
    }

    /**
     * Counts a refusal, and writes the warning line when none was written in the last minute. A clock that went
     * back counts as a minute passed.
     */
    private synchronized void refused() {
        refusals++;
        Instant now = clock.instant();
        if (lastLine != null && !now.isBefore(lastLine) && now.isBefore(lastLine.plus(LOG_INTERVAL))) {
            return;
        }
        log.warn("web: the session cap of {} (witnyx.limits.max-sessions) is reached; requests that needed a new "
                + "session answered 503 busy since the last such line: {}", maxSessions, refusals);
        lastLine = now;
        refusals = 0;
    }

    /** True when {@code failure}, or one of its causes, is Tomcat's refusal of a new session at the cap. */
    private static boolean atTheCap(Throwable failure) {
        Throwable cause = failure;
        for (int depth = 0; cause != null && depth < MAX_CAUSES; depth++) {
            if (cause instanceof TooManyActiveSessionsException) {
                return true;
            }
            cause = cause.getCause();
        }
        return false;
    }
}
