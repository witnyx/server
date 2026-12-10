package com.witnyx.cloud.web;

import org.apache.catalina.Context;
import org.apache.catalina.Manager;
import org.apache.catalina.Session;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.tomcat.TomcatWebServer;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.net.URI;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Base class for the web tests with sign-up on (plan M7): the web of {@link WebTest}, a website address, the two
 * versions, and caps no test reaches. The subclasses without a property source of their own share one context;
 * {@code ApiDocumentTest} is one of them, so the API document describes the sign-up's address too.
 */
public abstract class SignUpWebTest extends WebTest {

    /** The website the page links the documents on. */
    protected static final String WEBSITE = "https://website.example.com";

    /** The beta terms' version the settings name. */
    protected static final String TERMS = "2027-01-15";

    /** The processing agreement's version the settings name. */
    protected static final String DPA = "2027-01-16";

    /**
     * The setting a subclass's own {@code @DynamicPropertySource} sets to give {@code max-workspaces} another value:
     * Spring calls this class's after the subclass's, as {@link WebTest#APP_LOCATION} explains.
     */
    protected static final String MAX_WORKSPACES = "witnyx.test.max-workspaces";

    /** As {@link #MAX_WORKSPACES}, for {@code max-per-day}. */
    protected static final String MAX_PER_DAY = "witnyx.test.max-per-day";

    @Autowired
    ApplicationContext context;

    @DynamicPropertySource
    static void signUpOn(DynamicPropertyRegistry registry) {
        registry.add("witnyx.signup.enabled", () -> "true");
        registry.add("witnyx.signup.max-workspaces", () -> "${" + MAX_WORKSPACES + ":1000000}");
        registry.add("witnyx.signup.max-per-day", () -> "${" + MAX_PER_DAY + ":1000000}");
        registry.add("witnyx.signup.terms-version", () -> TERMS);
        registry.add("witnyx.signup.dpa-version", () -> DPA);
        registry.add("witnyx.signup.notify-to", () -> "owner@example.com");
        registry.add("witnyx.web.website-url", () -> WEBSITE);
    }

    /** Signs in as a new account with a verified address no one knows; asserts the sign-up was offered. */
    protected WebSession offered(String subject, String email) {
        WebSession session = signIn(subject, email);
        assertThat(session.landing()).as("where the sign-in ended").isEqualTo(URI.create(SignIn.SIGN_UP));
        return session;
    }

    /** The body the page sends with both boxes ticked. */
    protected static String form(String workspaceName, String displayName) {
        return "{\"workspaceName\":\"" + workspaceName + "\",\"displayName\":\"" + displayName
                + "\",\"termsVersion\":\"" + TERMS + "\",\"dpaVersion\":\"" + DPA + "\"}";
    }

    /** Tomcat's session behind {@code browser}'s cookie, or null. */
    protected Session session(WebSession browser) throws IOException {
        TomcatWebServer server = (TomcatWebServer) ((ServletWebServerApplicationContext) context).getWebServer();
        Manager manager = ((Context) server.getTomcat().getHost().findChildren()[0]).getManager();
        return manager.findSession(browser.cookie(WebSecurity.SESSION_COOKIE));
    }
}
