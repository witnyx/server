package com.witnyx.cloud.alert;

import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * The acknowledge link of an alert email (ruling 14). Mail scanners follow links, so {@code GET /ack/{token}} only
 * shows the finding and a button; the button's {@code POST /ack/{token}} records the acknowledgement. Answers:
 * {@code 200} for a page shown or an outcome, {@code 404} for a token this service did not sign, {@code 410} for an
 * expired link or a finding or person that is gone.
 *
 * <p>Every address under {@code /ack} is answered with {@link AckPages}, so Spring Boot's own error answer, which
 * names the request's path, never quotes a token: any other address is the {@code 404} page, and
 * {@link AckMethodFilter} answers any other method with the {@code 405} page before the request gets here. Nothing
 * here logs; the token is a capability.
 */
@Controller
public class AckController {

    static final String PATH = "/ack/{token}";

    private final AckTokens tokens;
    private final Acknowledgements acknowledgements;

    public AckController(AckTokens tokens, Acknowledgements acknowledgements) {
        this.tokens = tokens;
        this.acknowledgements = acknowledgements;
    }

    /** The confirmation page; records nothing. */
    @GetMapping(PATH)
    public ResponseEntity<String> show(@PathVariable("token") String token) {
        AckTokens.Verification verification = tokens.verify(token);
        return switch (verification.status()) {
            case INVALID -> AckPages.invalid();
            case EXPIRED -> AckPages.expired();
            case VALID -> acknowledgements.view(verification.token())
                    .map(AckPages::confirmation)
                    .orElseGet(AckPages::gone);
        };
    }

    /** Records the acknowledgement and shows what happened. */
    @PostMapping(PATH)
    public ResponseEntity<String> acknowledge(@PathVariable("token") String token) {
        AckTokens.Verification verification = tokens.verify(token);
        return switch (verification.status()) {
            case INVALID -> AckPages.invalid();
            case EXPIRED -> AckPages.expired();
            case VALID -> AckPages.outcome(acknowledgements.acknowledge(verification.token()));
        };
    }

    /** Any other address under {@code /ack}: an empty or extra path segment, or a trailing slash. */
    @RequestMapping({"/ack", "/ack/**"})
    public ResponseEntity<String> elsewhere() {
        return AckPages.invalid();
    }
}
