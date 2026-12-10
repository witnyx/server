package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

import java.net.URI;
import java.util.List;
import java.util.Locale;

/**
 * The web app's addresses of the service's legal pages (plan C5B2, ruling 12). The pages themselves are on the
 * website, at {@code witnyx.web.website-url}, so this repository names no host. Each address answers {@code 302}
 * to its page there, signed out or in, so the web app's footer and the summary email can link to it. With no website
 * address they answer {@code 404}, as an unknown address does.
 *
 * <p>{@code GET} and {@code HEAD} only (Spring MVC answers {@code HEAD} with the {@code GET} method): the web chain
 * permits nothing else here, so any other method gets what any other address gets ({@link WebSecurity}). The answers
 * start no session and set no cookie: {@link WebSecurity} reads no CSRF token under {@code /legal/} (amendment A12).
 * The redirect's address comes from the setting alone, never from the request. With the web off, the web chain
 * answers {@code 404} before this runs.
 */
@Controller
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class LegalPages {

    /** The service's privacy notice: the website's {@code service-privacy.html}. */
    public static final String PRIVACY = "/legal/privacy";

    /** The processing agreement: the website's {@code processing-agreement.html}. */
    public static final String PROCESSING_AGREEMENT = "/legal/processing-agreement";

    /** The list of sub-processors: the website's {@code sub-processors.html}. */
    public static final String SUB_PROCESSORS = "/legal/sub-processors";

    /** The three addresses, for the web chain's rules. */
    static final List<String> PATHS = List.of(PRIVACY, PROCESSING_AGREEMENT, SUB_PROCESSORS);

    private final @Nullable URI website;

    public LegalPages(WebProperties properties) {
        this.website = properties.websiteUrl();
    }

    /** {@code 302} to the privacy notice. */
    @GetMapping(PRIVACY)
    public ResponseEntity<Void> privacy() {
        return redirect("service-privacy.html");
    }

    /** {@code 302} to the processing agreement. */
    @GetMapping(PROCESSING_AGREEMENT)
    public ResponseEntity<Void> processingAgreement() {
        return redirect("processing-agreement.html");
    }

    /** {@code 302} to the list of sub-processors. */
    @GetMapping(SUB_PROCESSORS)
    public ResponseEntity<Void> subProcessors() {
        return redirect("sub-processors.html");
    }

    /**
     * {@code <website-url>/<page>}: the website's scheme, in lower case, and its authority, then one slash and the
     * page, whether or not the setting ends with a slash.
     */
    static URI page(URI website, String page) {
        return URI.create(website.getScheme().toLowerCase(Locale.ROOT) + "://" + website.getRawAuthority() + "/"
                + page);
    }

    private ResponseEntity<Void> redirect(String page) {
        if (website == null) {
            throw ApiException.notFound();
        }
        return ResponseEntity.status(HttpStatus.FOUND).location(page(website, page)).build();
    }
}
