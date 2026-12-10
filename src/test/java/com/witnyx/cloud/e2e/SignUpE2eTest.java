package com.witnyx.cloud.e2e;

import com.microsoft.playwright.Page;
import com.microsoft.playwright.options.AriaRole;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;

/**
 * Self-service sign-up in a real browser (plan M7; clean-slate spec section 8.4): a verified account no one knows
 * signs in, is offered the form, ticks both boxes, creates the workspace and lands on the first steps signed in, then
 * adds a service and reaches its upload keys. A context of its own, with sign-up on.
 */
class SignUpE2eTest extends BrowserTest {

    @DynamicPropertySource
    static void signUpOn(DynamicPropertyRegistry registry) {
        registry.add("witnyx.signup.enabled", () -> "true");
        registry.add("witnyx.signup.max-workspaces", () -> "1000000");
        registry.add("witnyx.signup.max-per-day", () -> "1000000");
        registry.add("witnyx.signup.terms-version", () -> "2027-01-15");
        registry.add("witnyx.signup.dpa-version", () -> "2027-01-16");
        registry.add("witnyx.web.website-url", () -> "https://website.example.com");
    }

    @Test
    void aNewPersonCreatesTheirWorkspaceAndReachesTheFirstSteps() {
        PROVIDER.signInAs(newSubject(), newEmail(), true, "Provider Name");
        page.navigate("/");

        link("Sign in").click();

        assertThat(page).hasURL(baseUrl() + "/signup");
        assertThat(heading("Create your workspace")).isVisible();
        assertThat(link("beta terms")).hasAttribute("href", "https://website.example.com/beta-terms.html");
        page.getByRole(AriaRole.TEXTBOX, new Page.GetByRoleOptions().setName("Workspace name")).fill("Acme");
        page.getByRole(AriaRole.TEXTBOX, new Page.GetByRoleOptions().setName("Your name")).fill("Dana Example");
        page.getByRole(AriaRole.CHECKBOX, new Page.GetByRoleOptions()
                .setName("I accept the beta terms, version 2027-01-15.")).check();
        page.getByRole(AriaRole.CHECKBOX, new Page.GetByRoleOptions().setName("I accept the processing agreement, "
                + "version 2027-01-16, for the personal data my workspace holds.")).check();
        button("Create your workspace").click();

        assertThat(heading("Your workspace is ready")).isVisible();
        assertThat(page).hasURL(baseUrl() + "/welcome");
        assertThat(button("Sign out")).isVisible();
        assertThat(page.getByText("Dana Example", new Page.GetByTextOptions().setExact(true))).isVisible();
        page.getByRole(AriaRole.TEXTBOX, new Page.GetByRoleOptions().setName("Service name")).fill("shop-api");
        button("Add service").click();
        link("Upload keys for shop-api").click();
        assertThat(heading("Upload keys")).isVisible();
    }
}
