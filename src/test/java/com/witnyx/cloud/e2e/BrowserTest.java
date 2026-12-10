package com.witnyx.cloud.e2e;

import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.BrowserType;
import com.microsoft.playwright.ConsoleMessage;
import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Playwright;
import com.microsoft.playwright.options.AriaRole;
import com.witnyx.cloud.web.WebTest;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Base class of the end-to-end tests (plan C5A, ruling 21, amendments A18 and A27): the real web app, as pnpm built it
 * and Maven copied it into {@code target/classes/static/}, in headless Chromium driven by Playwright for Java, against
 * this test context's application, the test database and {@link com.witnyx.cloud.testing.TestOidcProvider}. Web
 * exports are on, so the export form is there.
 * <ul>
 *   <li>The tests run only with {@code -Dwitnyx.e2e=true} and the web build in place; otherwise every one is
 *       skipped, before the database, the application or a browser starts ({@link EndToEndCondition}).</li>
 *   <li>Playwright 1.56.0 uses the Chromium build already installed; Surefire forbids it a download
 *       ({@code PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD}), so a missing browser fails at once.</li>
 *   <li>Each test runs in a new browser context, with no cookie or storage, and fails on any console error or
 *       uncaught error of its pages, except the browser's report of the {@code 401} that {@code GET /api/v1/me}
 *       answers while signed out.</li>
 *   <li>The injected clock starts each test at the system time, not {@link #TEST_START}: the export form checks its
 *       days against the browser's clock, and the ID token's times come from the system clock anyway.</li>
 * </ul>
 */
@ExtendWith(EndToEndCondition.class)
abstract class BrowserTest extends WebTest {

    private static @Nullable Playwright playwright;
    private static @Nullable Browser browser;

    /** This test's browser context: its own cookies and storage. */
    protected BrowserContext context;

    /** This test's first page. */
    protected Page page;

    private final List<String> problems = Collections.synchronizedList(new ArrayList<>());

    @DynamicPropertySource
    static void theBuiltWebAppWithExports(DynamicPropertyRegistry registry) {
        registry.add(APP_LOCATION, () -> "classpath:/static/");
        registry.add("witnyx.web.exports-enabled", () -> "true");
    }

    @BeforeAll
    static void startChromium() {
        playwright = Playwright.create();
        browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true));
    }

    @AfterAll
    static void stopChromium() {
        if (browser != null) {
            browser.close();
            browser = null;
        }
        if (playwright != null) {
            playwright.close();
            playwright = null;
        }
    }

    @BeforeEach
    void openABrowserContext() {
        clock.set(Instant.now().truncatedTo(ChronoUnit.MILLIS));
        context = browser().newContext(new Browser.NewContextOptions().setBaseURL(baseUrl()));
        context.onConsoleMessage(message -> {
            if ("error".equals(message.type()) && !isTheSignedOutMe(message)) {
                problems.add("console error at " + message.location() + ": " + message.text());
            }
        });
        context.onWebError(error -> problems.add("uncaught error: " + error.error()));
        page = context.newPage();
    }

    @AfterEach
    void closeTheContextAndCheckTheConsole() {
        context.close();
        assertThat(problems).as("console errors and uncaught errors of the pages").isEmpty();
    }

    /** {@code http://localhost:<port>}, the application's address, as {@code witnyx.web.base-url} has it. */
    protected String baseUrl() {
        return "http://localhost:" + port;
    }

    /**
     * Signs a new person of {@code tenant} in through the browser, from the signed-out page: the provider approves
     * their account with their invited, verified address. The page then shows the services.
     *
     * @return the person's identity id
     */
    protected UUID signInAsANewPerson(UUID tenant) {
        String email = newEmail();
        UUID identity = newPerson(tenant, email);
        PROVIDER.signInAs(newSubject(), email, true, "Provider Name");
        page.navigate("/");
        link("Sign in").click();
        assertThat(button("Sign out")).isVisible();
        assertThat(page.getByRole(AriaRole.HEADING, new Page.GetByRoleOptions().setName("Services").setLevel(1)))
                .isVisible();
        return identity;
    }

    /** The link named exactly {@code name}. */
    protected Locator link(String name) {
        return page.getByRole(AriaRole.LINK, new Page.GetByRoleOptions().setName(name).setExact(true));
    }

    /** The button named exactly {@code name}. */
    protected Locator button(String name) {
        return page.getByRole(AriaRole.BUTTON, new Page.GetByRoleOptions().setName(name).setExact(true));
    }

    /** The heading named exactly {@code name}. */
    protected Locator heading(String name) {
        return page.getByRole(AriaRole.HEADING, new Page.GetByRoleOptions().setName(name).setExact(true));
    }

    /** The part of a page under the heading named exactly {@code name}: each part of the service page is a section. */
    protected Locator section(String name) {
        return page.locator("section").filter(new Locator.FilterOptions().setHas(heading(name)));
    }

    /**
     * The one console error a test may see (amendment A18): Chromium reports the {@code 401} of
     * {@code GET /api/v1/me}, which is how the shell learns it is signed out.
     */
    private boolean isTheSignedOutMe(ConsoleMessage message) {
        return message.location().startsWith(baseUrl() + "/api/v1/me:")
                && message.text().startsWith("Failed to load resource: the server responded with a status of 401");
    }

    private static Browser browser() {
        if (browser == null) {
            throw new IllegalStateException("Chromium was not started");
        }
        return browser;
    }
}
