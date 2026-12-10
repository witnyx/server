package com.witnyx.cloud.e2e;

import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.options.AriaRole;
import com.witnyx.cloud.alert.AlertRecipients;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.tenant.ServiceInfo;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.UUID;
import java.util.regex.Pattern;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The services list, adding a service, a service's timeline with an upload gap, and the alert switch, in a real
 * browser (plan C5A, rulings 16, 19 and 21). The evidence comes from
 * {@link com.witnyx.cloud.web.EvidenceFixtures}, written through the real recorders.
 */
class ServicesE2eTest extends BrowserTest {

    /** How the pages write a time (UTC, to the minute). */
    private static final DateTimeFormatter SHOWN = DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm 'UTC'")
            .withZone(ZoneOffset.UTC);

    @Autowired
    private AlertRecipients recipients;

    @Test
    void theServicesListShowsEachServiceWithItsLastDeploy() {
        UUID tenant = newTenant().id();
        UUID shop = directory.createService(tenant, "shop-api").id();
        directory.createService(tenant, "billing");
        DeployReceipt deploy = fixtures.deploy(tenant, shop, "production", "pkg:npm/left-pad@1.3.0");

        signInAsANewPerson(tenant);

        assertThat(row("shop-api")).containsText("production: " + SHOWN.format(deploy.receivedAt()));
        assertThat(row("billing")).containsText("No deploys yet");
        assertThat(link("shop-api")).hasAttribute("href", "/services/" + shop);
    }

    @Test
    void anAddedServiceAppearsInTheListAndOpensItsPage() {
        UUID tenant = newTenant().id();
        signInAsANewPerson(tenant);

        page.getByRole(AriaRole.TEXTBOX, new Page.GetByRoleOptions().setName("Service name")).fill("checkout-api");
        button("Add service").click();

        assertThat(link("checkout-api")).isVisible();
        assertThat(directory.services(tenant)).extracting(ServiceInfo::name).containsExactly("checkout-api");
        link("checkout-api").click();
        assertThat(heading("checkout-api")).isVisible();
        assertThat(section("Environments")).containsText("No deploys yet.");
        assertThat(section("Open findings")).containsText("No open findings.");
        assertThat(section("Timeline")).containsText("No deploys yet.");
    }

    @Test
    void aServicesTimelineShowsAnUploadGapBesideTheDeploys() {
        UUID tenant = newTenant().id();
        UUID service = directory.createService(tenant, "shop-api").id();
        fixtures.deploy(tenant, service, "production", "pkg:npm/left-pad@1.3.0");
        Instant failedAt = clock.instant().minus(Duration.ofMinutes(30));
        clock.advance(Duration.ofMinutes(1));
        fixtures.gap(tenant, service, "production", "timeout", failedAt, "pkg:npm/left-pad@1.3.1");
        signInAsANewPerson(tenant);

        link("shop-api").click();

        Locator events = section("Timeline").getByRole(AriaRole.LISTITEM);
        assertThat(events).hasCount(3);
        Locator gap = events.filter(new Locator.FilterOptions().setHasText(Pattern.compile("^Upload gap")));
        assertThat(gap).hasCount(1);
        assertThat(gap).containsText("A deploy upload for production failed in your CI and was not received.");
        assertThat(gap).containsText("Failed at " + SHOWN.format(failedAt) + ". Reason given: timeout.");
        assertThat(events.filter(new Locator.FilterOptions().setHasText(Pattern.compile("^Deploy")))).hasCount(2);
    }

    @Test
    void theAlertSwitchTurnsThePersonsEmailsForTheServiceOnAndOff() {
        UUID tenant = newTenant().id();
        UUID service = directory.createService(tenant, "shop-api").id();
        String actor = "user:" + signInAsANewPerson(tenant);
        link("shop-api").click();
        Locator alerts = page.getByRole(AriaRole.SWITCH,
                new Page.GetByRoleOptions().setName("Email me about new findings in this service"));
        assertThat(alerts).not().isChecked();
        assertThat(page.getByText("Off", new Page.GetByTextOptions().setExact(true))).isVisible();

        alerts.click();

        assertThat(alerts).isChecked();
        assertThat(page.getByText("On", new Page.GetByTextOptions().setExact(true))).isVisible();
        assertThat(recipients.isRecipient(tenant, actor, service)).isTrue();

        page.reload();
        assertThat(alerts).isChecked();
        alerts.click();

        assertThat(alerts).not().isChecked();
        assertThat(page.getByText("Off", new Page.GetByTextOptions().setExact(true))).isVisible();
        assertThat(recipients.isRecipient(tenant, actor, service)).isFalse();
    }

    /** The services table's row of the service named {@code name}. */
    private Locator row(String name) {
        return page.getByRole(AriaRole.ROW).filter(new Locator.FilterOptions().setHas(link(name)));
    }
}
