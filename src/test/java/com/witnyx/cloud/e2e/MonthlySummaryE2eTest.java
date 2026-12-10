package com.witnyx.cloud.e2e;

import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.options.AriaRole;
import com.witnyx.cloud.summary.SummaryRecipients;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.util.UUID;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The person's own monthly summary switch on the home page, in a real browser (plan C5B2, ruling 11 and amendment
 * A18), as {@code ServicesE2eTest} checks the alert switch.
 */
class MonthlySummaryE2eTest extends BrowserTest {

    @Autowired
    private SummaryRecipients recipients;

    @Test
    void theSwitchOnTheHomePageTurnsThePersonsMonthlySummaryOnAndOff() {
        UUID tenant = newTenant().id();
        String actor = "user:" + signInAsANewPerson(tenant);
        Locator summary = page.getByRole(AriaRole.SWITCH,
                new Page.GetByRoleOptions().setName("Email me the monthly summary"));
        Locator section = section("Monthly summary");
        assertThat(summary).not().isChecked();
        assertThat(section.getByText("Off", new Locator.GetByTextOptions().setExact(true))).isVisible();

        summary.click();

        assertThat(summary).isChecked();
        assertThat(section.getByText("On", new Locator.GetByTextOptions().setExact(true))).isVisible();
        assertThat(recipients.isRecipient(tenant, actor)).isTrue();

        page.reload();
        assertThat(summary).isChecked();
        summary.click();

        assertThat(summary).not().isChecked();
        assertThat(section.getByText("Off", new Locator.GetByTextOptions().setExact(true))).isVisible();
        assertThat(recipients.isRecipient(tenant, actor)).isFalse();
    }
}
