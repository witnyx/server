package com.witnyx.cloud.e2e;

import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.options.AriaRole;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.radar.Finding;
import org.junit.jupiter.api.Test;

import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;

/**
 * A finding's page in a real browser (plan C5A, rulings 14, 19, 20 and 21): reached from its service's page, its
 * timeline from the evidence, its known-when, and a reload of its own address.
 */
class FindingE2eTest extends BrowserTest {

    @Test
    void aFindingsTimelineShowsWhatHappenedAndItsAddressReloads() {
        UUID tenant = newTenant().id();
        UUID service = directory.createService(tenant, "shop-api").id();
        DeployReceipt deploy = fixtures.deploy(tenant, service, "production", "pkg:npm/left-pad@1.3.0");
        // An identifier no source of the shared test database lists, so the finding has no known-when rows.
        String vulnerability = "CVE-2026-" + ThreadLocalRandom.current().nextInt(900_000, 1_000_000);
        Finding finding = fixtures.openFinding(tenant, service, "production", deploy.deployId(), 0, vulnerability);
        signInAsANewPerson(tenant);
        link("shop-api").click();
        assertThat(heading("Open findings")).isVisible();

        link(vulnerability).click();

        assertThat(page).hasURL(baseUrl() + "/findings/" + finding.id());
        assertThat(heading("Finding")).isVisible();
        assertThat(link("shop-api")).isVisible();
        Locator events = page.getByRole(AriaRole.TABLE, new Page.GetByRoleOptions().setName("Events"));
        assertThat(events.getByRole(AriaRole.ROW).filter(new Locator.FilterOptions().setHasText("Finding opened")))
                .hasCount(1);
        assertThat(heading("When it was known")).isVisible();
        assertThat(page.getByText("No source has been recorded as listing this vulnerability.")).isVisible();
        assertThat(heading("Response times")).isVisible();
        assertThat(page.getByText("Dossier for " + vulnerability)).isVisible();

        page.reload();

        assertThat(heading("Finding")).isVisible();
        assertThat(events.getByRole(AriaRole.ROW).filter(new Locator.FilterOptions().setHasText("Finding opened")))
                .hasCount(1);
    }
}
