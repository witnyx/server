package com.witnyx.cloud.e2e;

import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.options.AriaRole;
import com.witnyx.cloud.apikey.ApiKeys;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.util.UUID;
import java.util.regex.Pattern;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * A service's upload keys in a real browser (plan C5A, rulings 15 and 21): a new key is shown once, in its dialog,
 * then only its prefix; it is a working upload key until it is revoked.
 */
class KeysE2eTest extends BrowserTest {

    @Autowired
    private ApiKeys keys;

    @Test
    void aNewKeyIsShownOnceThenListedByItsPrefixAndCanBeRevoked() {
        UUID tenant = newTenant().id();
        UUID service = directory.createService(tenant, "shop-api").id();
        signInAsANewPerson(tenant);
        link("shop-api").click();
        link("Upload keys").click();
        assertThat(heading("Upload keys")).isVisible();
        assertThat(page.getByText("This service has no keys yet.")).isVisible();

        button("Create a key").click();

        Locator dialog = page.getByRole(AriaRole.DIALOG, new Page.GetByRoleOptions().setName("Your new upload key"));
        assertThat(dialog).containsText("Copy this key now. You will not see it again.");
        String key = dialog.locator("code").innerText();
        assertThat(key).matches("wxk_[A-Za-z0-9_-]{43}");
        String prefix = key.substring(0, 12);
        assertThat(keys.authenticate("Bearer " + key)).hasValueSatisfying(principal -> {
            assertThat(principal.serviceId()).isEqualTo(service);
            assertThat(principal.prefix()).isEqualTo(prefix);
        });
        // Escape would throw the key away, so only "Done" closes the dialog (R14). A dialog that closes may stay in
        // the page for its exit animation, so the check waits until nothing animates, then finds it still open.
        page.keyboard().press("Escape");
        page.waitForFunction("() => document.getAnimations().length === 0");
        assertThat(dialog).isVisible();
        assertThat(dialog).hasAttribute("data-state", "open");
        assertThat(dialog).containsText(key);
        dialog.getByRole(AriaRole.BUTTON, new Locator.GetByRoleOptions().setName("Done")).click();

        assertThat(dialog).hasCount(0);
        assertThat(page.getByText(key)).hasCount(0);
        Locator row = keyRow(prefix);
        assertThat(row).containsText("Active");
        page.reload();
        assertThat(row).containsText("Active");
        assertThat(page.getByText(key)).hasCount(0);

        button("Revoke key " + prefix).click();
        Locator confirm = page.getByRole(AriaRole.ALERTDIALOG,
                new Page.GetByRoleOptions().setName("Revoke this key?"));
        confirm.getByRole(AriaRole.BUTTON, new Locator.GetByRoleOptions().setName("Yes, revoke")).click();

        assertThat(row).containsText(Pattern.compile("Revoked \\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2} UTC"));
        assertThat(button("Revoke key " + prefix)).hasCount(0);
        assertThat(keys.list(tenant, service)).singleElement().satisfies(view -> {
            assertThat(view.prefix()).isEqualTo(prefix);
            assertThat(view.revokedAt()).isNotNull();
        });
        assertThat(keys.authenticate("Bearer " + key)).isEmpty();
    }

    /** The keys table's row of the key with {@code prefix}. */
    private Locator keyRow(String prefix) {
        return page.getByRole(AriaRole.TABLE, new Page.GetByRoleOptions().setName("Keys")).getByRole(AriaRole.ROW)
                .filter(new Locator.FilterOptions().setHasText(prefix));
    }
}
