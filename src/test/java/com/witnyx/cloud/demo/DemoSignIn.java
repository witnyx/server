package com.witnyx.cloud.demo;

import com.witnyx.cloud.web.SignIn;
import com.witnyx.cloud.web.WebSession;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.net.http.HttpResponse;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A browser's sign-in through the demo's provider, for tests (plan M9c, ruling M9c-2): the sign-in's start, the
 * provider's form, the form posted with a code, the callback and the landing page, each fetched by a
 * {@link WebSession} at its own address, as a browser on that address does. Every redirect is followed by its path
 * and query on the session's address.
 */
final class DemoSignIn {

    /** The most redirects after the form: the callback, then the landing page. */
    private static final int MAX_REDIRECTS = 5;

    /** The form's hidden field, which holds the request's id. */
    private static final Pattern REQUEST_FIELD =
            Pattern.compile("<input type=\"hidden\" name=\"request\" value=\"([^\"]*)\">");

    private DemoSignIn() {
    }

    /**
     * Signs in with {@code code}: starts at {@code /oauth2/authorization/oidc}, posts the provider's form with the
     * code and follows the redirects. Answers where that ended, as a path and query: {@code /} after a sign-in, or the
     * form's own address when the code was refused.
     */
    static URI signIn(WebSession session, String code) {
        HttpResponse<byte[]> posted = submit(session, form(session), code);
        URI at = URI.create(DemoOidcController.AUTHORIZE_PATH);
        String location = redirect(posted);
        for (int i = 0; location != null; i++) {
            if (i == MAX_REDIRECTS) {
                throw new IllegalStateException("the sign-in took more than " + MAX_REDIRECTS + " redirects");
            }
            at = pathAndQuery(location);
            location = redirect(session.get(at.toString()));
        }
        return at;
    }

    /** Follows the sign-in's start to the provider and answers its form page. */
    static HttpResponse<String> form(WebSession session) {
        String location = redirect(session.get(SignIn.START));
        if (location == null) {
            throw new IllegalStateException("the sign-in's start did not redirect");
        }
        return session.get(pathAndQuery(location).toString());
    }

    /** Posts the form of {@code page} as a browser does, with {@code code} in its field. */
    static HttpResponse<byte[]> submit(WebSession session, HttpResponse<String> page, String code) {
        return session.postForm(DemoOidcController.AUTHORIZE_PATH,
                Map.of("request", requestId(page.body()), "code", code));
    }

    /** The request id the form {@code page} carries in its hidden field. */
    static String requestId(String page) {
        Matcher field = REQUEST_FIELD.matcher(page);
        if (!field.find()) {
            throw new IllegalStateException("the page holds no sign-in form");
        }
        return field.group(1);
    }

    /** A code of the same length and symbols as {@code code} that is not it. */
    static String wrongCode(String code) {
        return (code.charAt(0) == '2' ? "3" : "2") + code.substring(1);
    }

    /** The path and query of {@code location}, an absolute or relative address. */
    static URI pathAndQuery(String location) {
        URI address = URI.create(location);
        return URI.create(address.getRawPath() + (address.getRawQuery() == null ? "" : "?" + address.getRawQuery()));
    }

    /** The {@code Location} of a redirect, or null when {@code response} is not one. */
    private static @Nullable String redirect(HttpResponse<?> response) {
        return response.statusCode() / 100 == 3 ? response.headers().firstValue("Location").orElse(null) : null;
    }
}
