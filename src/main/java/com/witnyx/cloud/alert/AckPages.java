package com.witnyx.cloud.alert;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

/**
 * The acknowledge pages (ruling 14): fixed HTML written here. The only values a page holds are a finding's service
 * name, environment and vulnerability identifiers, each escaped. No page names the tenant or a person, shows a
 * package URL, or holds the token: the confirmation form has no {@code action}, so the browser posts it to the
 * page's own address. No page has a script or a style, so the content security policy allows nothing but the
 * form. Every answer carries the same five headers.
 */
final class AckPages {

    static final MediaType HTML = MediaType.parseMediaType("text/html; charset=UTF-8");
    static final String CONTENT_SECURITY_POLICY = "default-src 'none'; form-action 'self'; frame-ancestors 'none'";
    static final String ALLOWED_METHODS = "GET, HEAD, POST";

    private AckPages() {
    }

    /**
     * {@code 200}: the finding and, while it is open and not acknowledged, the button that posts the
     * acknowledgement.
     */
    static ResponseEntity<String> confirmation(AckView view) {
        String title;
        String text;
        String form = "";
        if (view.acknowledged()) {
            title = "Already acknowledged";
            text = "Someone has already acknowledged this finding. There is nothing more to do with this link.";
        } else if (!view.open()) {
            title = "Finding closed";
            text = "A later deploy closed this finding: it was fixed, its component was removed, or it no longer "
                    + "applies. There is nothing to acknowledge.";
        } else {
            title = "Acknowledge this finding";
            text = "An alert email named this finding. Acknowledging it records in the evidence log that you have "
                    + "seen it, and when.";
            form = """
                    <form method="post">
                    <button type="submit">Acknowledge</button>
                    </form>
                    """;
        }
        return response(HttpStatus.OK, page(title, "<p>" + text + "</p>\n" + details(view) + form));
    }

    /** The answer to the button: {@code 200}, or {@code 410} when the finding or the person is gone. */
    static ResponseEntity<String> outcome(AckOutcome outcome) {
        return switch (outcome) {
            case ACKNOWLEDGED -> response(HttpStatus.OK, page("Acknowledgement recorded",
                    "<p>Your acknowledgement of this finding is recorded in the evidence log.</p>\n"));
            case ALREADY_ACKNOWLEDGED -> response(HttpStatus.OK, page("Already acknowledged",
                    "<p>Someone had already acknowledged this finding. Nothing new was recorded.</p>\n"));
            case CLOSED -> response(HttpStatus.OK, page("Finding closed",
                    "<p>A later deploy closed this finding: it was fixed, its component was removed, or it no "
                            + "longer applies. Nothing was recorded.</p>\n"));
            case GONE -> gone();
        };
    }

    /** {@code 410}: the finding, or the person the link was sent to, is no longer on record. */
    static ResponseEntity<String> gone() {
        return response(HttpStatus.GONE, page("Link no longer works",
                "<p>The finding, or the person this link was sent to, is no longer on record. "
                        + "Nothing was recorded.</p>\n"));
    }

    /** {@code 410}: the link's time is over. */
    static ResponseEntity<String> expired() {
        return response(HttpStatus.GONE, page("Link expired",
                "<p>This acknowledge link has expired. Nothing was recorded.</p>\n"));
    }

    /** {@code 404}: not a link this service signed, or not an acknowledge address at all. */
    static ResponseEntity<String> invalid() {
        return response(HttpStatus.NOT_FOUND, page("Link not valid",
                "<p>This acknowledge link is not valid. Check that the whole link from the email was used. "
                        + "Nothing was recorded.</p>\n"));
    }

    /** {@code 405} with {@code Allow}: a method other than GET, HEAD or POST. */
    static ResponseEntity<String> notAllowed() {
        return headers(HttpStatus.METHOD_NOT_ALLOWED)
                .header(HttpHeaders.ALLOW, ALLOWED_METHODS)
                .body(page("Method not allowed", "<p>Open this link in a web browser. Nothing was recorded.</p>\n"));
    }

    /** {@code 500}: something failed. It may have failed before or after recording, so the page claims neither. */
    static ResponseEntity<String> failed() {
        return response(HttpStatus.INTERNAL_SERVER_ERROR, page("Something went wrong",
                "<p>The request could not be completed. Open the link again later to see the finding's state.</p>\n"));
    }

    /** Escapes text for HTML content and quoted attribute values: {@code & < > " '}. */
    static String escape(String text) {
        StringBuilder escaped = new StringBuilder(text.length() + 16);
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '&' -> escaped.append("&amp;");
                case '<' -> escaped.append("&lt;");
                case '>' -> escaped.append("&gt;");
                case '"' -> escaped.append("&quot;");
                case '\'' -> escaped.append("&#39;");
                default -> escaped.append(c);
            }
        }
        return escaped.toString();
    }

    private static String details(AckView view) {
        StringBuilder ids = new StringBuilder();
        for (String id : view.ids()) {
            ids.append("<li>").append(escape(id)).append("</li>\n");
        }
        return """
                <dl>
                <dt>Service</dt>
                <dd>%s</dd>
                <dt>Environment</dt>
                <dd>%s</dd>
                <dt>Vulnerability</dt>
                <dd><ul>
                %s</ul></dd>
                <dt>State</dt>
                <dd>%s</dd>
                </dl>
                """.formatted(escape(view.serviceName()), escape(view.environment()), ids, state(view));
    }

    private static String state(AckView view) {
        return (view.open() ? "open" : "closed") + ", " + (view.acknowledged() ? "acknowledged" : "not acknowledged");
    }

    private static String page(String title, String body) {
        return """
                <!DOCTYPE html>
                <html lang="en">
                <head>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <meta name="referrer" content="no-referrer">
                <title>%1$s - Witnyx</title>
                </head>
                <body>
                <h1>%1$s</h1>
                %2$s</body>
                </html>
                """.formatted(title, body);
    }

    private static ResponseEntity<String> response(HttpStatus status, String html) {
        return headers(status).body(html);
    }

    /** The status and the five headers every page carries. */
    private static ResponseEntity.BodyBuilder headers(HttpStatus status) {
        return ResponseEntity.status(status)
                .contentType(HTML)
                .header("Content-Security-Policy", CONTENT_SECURITY_POLICY)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .header("X-Content-Type-Options", "nosniff")
                .header("Referrer-Policy", "no-referrer");
    }
}
