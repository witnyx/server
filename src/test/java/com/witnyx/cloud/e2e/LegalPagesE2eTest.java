package com.witnyx.cloud.e2e;

import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.options.AriaRole;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.util.UUID;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;

/**
 * The footer's links to the legal pages in a real browser (plan C5B2, ruling 12 and amendment A18): on the
 * signed-out page and on the signed-in pages, with the server's own addresses. A website address is set here: the
 * footer shows the links only when the server says the legal pages exist ({@code GET /api/v1/instance}, plan M9b,
 * ruling M9b-5). The tests never follow them: no website runs, and the redirect itself is
 * tested in {@code LegalPagesTest}.
 */
class LegalPagesE2eTest extends BrowserTest {

    @DynamicPropertySource
    static void aWebsite(DynamicPropertyRegistry registry) {
        registry.add("witnyx.web.website-url", () -> "https://website.example.com");
    }

    @Test
    void theSignedOutPageLinksToTheThreeLegalPages() {
        page.navigate("/");
        assertThat(heading("Sign in to Witnyx")).isVisible();

        assertTheFooterLinksToTheThreeLegalPages();
    }

    @Test
    void theSignedInPagesLinkToTheThreeLegalPages() {
        UUID tenant = newTenant().id();
        directory.createService(tenant, "shop-api");
        signInAsANewPerson(tenant);
        assertTheFooterLinksToTheThreeLegalPages();

        link("shop-api").click();

        assertThat(heading("Open findings")).isVisible();
        assertTheFooterLinksToTheThreeLegalPages();
    }

    private void assertTheFooterLinksToTheThreeLegalPages() {
        Locator footer = page.getByRole(AriaRole.NAVIGATION, new Page.GetByRoleOptions().setName("Legal pages"));
        assertThat(footer.getByRole(AriaRole.LINK))
                .hasText(new String[] {"Privacy notice", "Processing agreement", "Sub-processors"});
        assertThat(link("Privacy notice")).hasAttribute("href", "/legal/privacy");
        assertThat(link("Processing agreement")).hasAttribute("href", "/legal/processing-agreement");
        assertThat(link("Sub-processors")).hasAttribute("href", "/legal/sub-processors");
    }
}
