package com.witnyx.cloud.demo;

import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.BrowserType;
import com.microsoft.playwright.ConsoleMessage;
import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Playwright;
import com.microsoft.playwright.options.AriaRole;
import com.witnyx.cloud.e2e.EndToEndCondition;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The demo, end to end (plan M9c, Task 7): the real web app in headless Chromium against the demo as it runs. A person
 * opens the demo's address, signs in with the code from the log through the demo's own provider, and reads the
 * recorded findings, with the "Demo" strip on every page (ruling M9c-10). It runs only with
 * {@code -Dwitnyx.e2e=true} and the web build in place ({@link EndToEndCondition}).
 */
@ExtendWith(EndToEndCondition.class)
class DemoE2eTest extends DemoTest {

    private static final String BANNER = "Demo: sample data that is deleted when the demo stops. "
            + "The vulnerability data is a recording, not live.";

    @Test
    void theDemoSignsInWithTheCodeAndShowsFindings() {
        List<String> problems = Collections.synchronizedList(new ArrayList<>());
        try (Playwright playwright = Playwright.create();
             Browser browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true));
             BrowserContext context = browser.newContext(new Browser.NewContextOptions().setBaseURL(baseUrl()))) {
            context.onConsoleMessage(message -> {
                if ("error".equals(message.type()) && !isTheSignedOutMe(message)) {
                    problems.add("console error at " + message.location() + ": " + message.text());
                }
            });
            context.onWebError(error -> problems.add("uncaught error: " + error.error()));
            Page page = context.newPage();

            page.navigate("/");
            assertThat(page.getByText(BANNER)).isVisible();
            Locator signIn = page.getByRole(AriaRole.LINK, new Page.GetByRoleOptions().setName("Sign in").setExact(true));
            assertThat(signIn).isVisible();
            signIn.click();

            assertThat(page).hasTitle("Witnyx demo: sign in");
            assertThat(page.getByRole(AriaRole.HEADING, new Page.GetByRoleOptions().setName("Witnyx demo: sign in")))
                    .isVisible();
            page.getByLabel("Sign-in code").fill(code());
            page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName("Sign in").setExact(true)).click();

            assertThat(page.getByRole(AriaRole.HEADING, new Page.GetByRoleOptions().setName("Services").setLevel(1)))
                    .isVisible();
            assertThat(page).hasURL(baseUrl() + "/");
            Locator row = page.getByRole(AriaRole.ROW).filter(new Locator.FilterOptions().setHasText("petclinic"));
            assertThat(row.getByRole(AriaRole.CELL).nth(1)).hasText(Pattern.compile("^[1-9][0-9]*$"));

            row.getByRole(AriaRole.LINK, new Locator.GetByRoleOptions().setName("petclinic")).click();
            assertThat(page.getByText("Exploited", new Page.GetByTextOptions().setExact(true)).first()).isVisible();
            assertThat(page.getByText(BANNER)).isVisible();

            assertThat(context.cookies().stream().map(cookie -> cookie.name).toList())
                    .containsExactlyInAnyOrder("__Host-witnyx", "__Host-XSRF-TOKEN");
        }
        assertThat(problems).as("console errors and uncaught errors of the pages").isEmpty();
    }

    /** The browser's report of the {@code 401} that {@code GET /api/v1/me} answers while signed out (amendment A18). */
    private boolean isTheSignedOutMe(ConsoleMessage message) {
        return message.location().startsWith(baseUrl() + "/api/v1/me:")
                && message.text().startsWith("Failed to load resource: the server responded with a status of 401");
    }
}
