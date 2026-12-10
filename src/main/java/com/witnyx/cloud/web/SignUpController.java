package com.witnyx.cloud.web;

import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.core.report.TerminalText;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Conditional;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Objects;

/**
 * Self-service sign-up (plan M7; clean-slate spec section 8.4): the two documents to accept, and making the workspace.
 * The controller exists only while {@code witnyx.signup.enabled} is true, so with it false nothing here answers
 * and every address keeps the answer it had. Both addresses take only a session that holds a {@link PendingSignUp}
 * ({@link SignUpCheck}), and refuse with {@code 404} while {@link SignUpSwitch} keeps sign-up off.
 *
 * <p>A submission counts against the sign-up's {@value PendingSignUp#MAX_ATTEMPTS} attempts in {@link SignUpCheck},
 * before its body is read, then is checked (both names, both boxes, the versions), then {@link SignUps} makes the
 * workspace in one transaction that has committed when it returns. One session's own requests make it one at a time:
 * a second that arrives meanwhile waits, and finds the sign-up gone. Then the session id and the CSRF token change,
 * the session holds only the signed-in person, as after a sign-in, and the owner's notice goes out on its own thread.
 * Every log line has fixed words and ids only: never a name, an address or a subject.
 */
@RestController
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@Conditional(SignUpEnabledCondition.class)
public class SignUpController {

    /** The one address of the sign-up's API. */
    public static final String PATH = "/api/v1/signup";

    static final String NAME_RULE = "workspaceName must be 1 to 200 characters, not blank, without control characters";
    static final String DISPLAY_NAME_RULE =
            "displayName must be 1 to 200 characters, not blank, without control characters";
    static final String ACCEPT_RULE = "both documents must be accepted";

    private static final Logger log = LoggerFactory.getLogger(SignUpController.class);

    private final SignUpSwitch signUp;
    private final SignUps signUps;
    private final SignUpNotices notices;
    private final PendingSignIns places;
    private final SignIn signIn;
    private final Clock clock;
    private final SecurityContextRepository contexts = new HttpSessionSecurityContextRepository();
    private final SecurityContextHolderStrategy holder = SecurityContextHolder.getContextHolderStrategy();

    public SignUpController(SignUpSwitch signUp, SignUps signUps, SignUpNotices notices, PendingSignIns places,
                            SignIn signIn, Clock clock) {
        this.signUp = signUp;
        this.signUps = signUps;
        this.notices = notices;
        this.places = places;
        this.signIn = signIn;
        this.clock = clock;
    }

    /** {@code GET /api/v1/signup}: the two documents, each with its address and version. */
    @GetMapping(path = PATH, produces = MediaType.APPLICATION_JSON_VALUE)
    public SignUpTerms terms(HttpServletRequest request) {
        pending(request);
        SignUpProperties settings = signUp.properties();
        return new SignUpTerms(signUp.termsUrl().toString(), settings.termsVersion(), signUp.dpaUrl().toString(),
                settings.dpaVersion());
    }

    /**
     * {@code POST /api/v1/signup}: makes the workspace and signs the person in.
     *
     * @throws CredentialsExpiredException when the session ended before its sign-in; answered {@code 401}
     */
    @PostMapping(path = PATH, produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.CREATED)
    public MeView create(@RequestBody NewWorkspace body, HttpServletRequest request, HttpServletResponse response) {
        PendingSignUp pending = pending(request);
        if (!TenantDirectory.isPlainText(body.workspaceName(), TenantDirectory.MAX_NAME)) {
            throw ApiException.badRequest(NAME_RULE);
        }
        if (!TenantDirectory.isPlainText(body.displayName(), TenantDirectory.MAX_NAME)) {
            throw ApiException.badRequest(DISPLAY_NAME_RULE);
        }
        if (body.termsVersion() == null || body.dpaVersion() == null) {
            throw ApiException.badRequest(ACCEPT_RULE);
        }
        SignUpProperties settings = signUp.properties();
        if (!body.termsVersion().equals(settings.termsVersion()) || !body.dpaVersion().equals(settings.dpaVersion())) {
            throw ApiException.versionsChanged();
        }
        synchronized (pending) {
            if (PendingSignUp.of(request.getSession(false)) != pending) {
                throw ApiException.notFound();
            }
            return make(pending, body, settings, request, response);
        }
    }

    /** Makes the workspace and answers; called with the sign-up's lock held, one request of its session at a time. */
    private MeView make(PendingSignUp pending, NewWorkspace body, SignUpProperties settings, HttpServletRequest request,
                        HttpServletResponse response) {
        Instant at = clock.instant().truncatedTo(ChronoUnit.MILLIS);
        SignUps.Result result = signUps.signUp(pending, body.displayName(), body.workspaceName(),
                settings.termsVersion(), settings.dpaVersion(), at, settings.maxWorkspaces(), settings.maxPerDay());
        switch (result.outcome()) {
            case CREATED -> {
                WebUser user = Objects.requireNonNull(result.user(), "user");
                // The workspace exists: its log line and the owner's notice come first, so a session that ends before
                // the sign-in cannot lose them.
                log.info("web sign-up identity={} tenant={}", user.identity(), user.tenant());
                notices.sendLater(new SignUpNotices.Notice(user.tenant(), user.actor(), body.workspaceName(), at));
                signIn(request, response, user, at, Objects.requireNonNull(result.linkedAt(), "linkedAt"));
                return new MeView(user.identity(), TerminalText.safe(body.displayName()),
                        new TenantView(user.tenant(), TerminalText.safe(body.workspaceName())), false);
            }
            case FULL -> {
                log.info("web sign-up refused: the beta is full ({} workspaces)", settings.maxWorkspaces());
                throw ApiException.betaFull();
            }
            case DAILY_LIMIT -> {
                log.info("web sign-up refused: the daily limit is reached ({} in 24 hours)", settings.maxPerDay());
                throw ApiException.betaFull();
            }
            case ALREADY_LINKED -> {
                log.info("web sign-up refused: the account is linked already");
                endIfStill(request, pending);
                throw ApiException.signInAgain();
            }
            case INVITED -> {
                log.info("web sign-up refused: the address is invited");
                endIfStill(request, pending);
                throw ApiException.signInAgain();
            }
            default -> throw new IllegalStateException("an outcome this code does not know");
        }
    }

    /**
     * Ends the session only while it still holds {@code pending}: a second submission of the same sign-up must not end
     * the session the first one just signed in.
     */
    static void endIfStill(HttpServletRequest request, PendingSignUp pending) {
        HttpSession session = request.getSession(false);
        if (PendingSignUp.of(session) == pending) {
            SignUpCheck.end(session);
        }
    }

    /** The session's pending sign-up; {@code 404} while sign-up is off or the session holds none. */
    private PendingSignUp pending(HttpServletRequest request) {
        PendingSignUp pending = PendingSignUp.of(request.getSession(false));
        if (!signUp.on() || pending == null || holder.getContext().getAuthentication() instanceof WebAuthentication) {
            throw ApiException.notFound();
        }
        return pending;
    }

    /**
     * The session becomes a signed-in one, as {@code SignIn.Succeeded} makes it: a new id, a new CSRF token, the
     * 8-hour idle timeout, and only a {@link WebAuthentication} in it.
     */
    private void signIn(HttpServletRequest request, HttpServletResponse response, WebUser user, Instant at,
                        Instant linkedAt) {
        HttpSession session = request.getSession(false);
        if (session == null) {
            throw new CredentialsExpiredException("the sign-up's session has ended");
        }
        session.removeAttribute(PendingSignUp.ATTRIBUTE);
        places.finished(session);
        request.changeSessionId();
        session.setMaxInactiveInterval(request.getServletContext().getSessionTimeout() * 60);
        SecurityContext context = holder.createEmptyContext();
        context.setAuthentication(new WebAuthentication(user, at, linkedAt));
        holder.setContext(context);
        contexts.saveContext(context, request, response);
        this.signIn.renewCsrf(request, response);
        this.signIn.signedIn(user, session);
    }
}
