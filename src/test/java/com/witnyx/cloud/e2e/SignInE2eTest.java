package com.witnyx.cloud.e2e;

import com.microsoft.playwright.Page;
import com.microsoft.playwright.options.Cookie;
import com.microsoft.playwright.options.SameSiteAttribute;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.web.WebSecurity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Signing in, being refused, and signing out, in a real browser (plan C5A, rulings 5, 8, 10 and 21): the provider's
 * round trip, the shell's three states, and what the browser keeps.
 */
class SignInE2eTest extends BrowserTest {

    @Test
    void anInvitedPersonSignsInAndTheBrowserKeepsOnlyTheTwoCookies() {
        TenantInfo tenant = newTenant();
        page.navigate("/");
        assertThat(heading("Sign in to Witnyx")).isVisible();

        signInAsANewPerson(tenant.id());

        assertThat(page).hasURL(baseUrl() + "/");
        assertThat(page.getByText(tenant.name(), new Page.GetByTextOptions().setExact(true))).isVisible();
        assertThat(page.getByText(PERSON_NAME, new Page.GetByTextOptions().setExact(true))).isVisible();
        assertThat(page.getByText("No services yet. Add your first service below.")).isVisible();

        Map<String, Cookie> cookies = byName(context.cookies());
        assertThat(cookies).containsOnlyKeys(WebSecurity.SESSION_COOKIE, WebSecurity.CSRF_COOKIE);
        Cookie session = cookies.get(WebSecurity.SESSION_COOKIE);
        assertThat(session.httpOnly).isTrue();
        assertThat(session.secure).isTrue();
        assertThat(session.sameSite).isEqualTo(SameSiteAttribute.LAX);
        assertThat(session.path).isEqualTo("/");
        Cookie csrf = cookies.get(WebSecurity.CSRF_COOKIE);
        assertThat(csrf.httpOnly).isFalse();
        assertThat(csrf.secure).isTrue();
        assertThat(csrf.sameSite).isEqualTo(SameSiteAttribute.LAX);

        Object stored = page.evaluate("async () => localStorage.length + sessionStorage.length"
                + " + (await indexedDB.databases()).length");
        assertThat(stored).as("entries in localStorage, sessionStorage and IndexedDB").isEqualTo(0);
    }

    @Test
    void aPersonWhoIsNotInvitedIsToldSoAndStaysSignedOut() {
        PROVIDER.signInAs(newSubject(), newEmail(), true, "Not Invited");
        page.navigate("/");

        link("Sign in").click();

        assertThat(page).hasURL(baseUrl() + "/?signin=not-invited");
        assertThat(page.getByText("This account is not invited. Sign-in is by invitation"))
                .isVisible();
        assertThat(heading("Sign in to Witnyx")).isVisible();
        assertThat(link("Sign in")).isVisible();
        assertThat(button("Sign out")).hasCount(0);
    }

    @Test
    void signingOutEndsTheSessionAndShowsTheSignInPageAgain() {
        UUID tenant = newTenant().id();
        UUID service = directory.createService(tenant, "shop-api").id();
        signInAsANewPerson(tenant);
        assertThat(link("shop-api")).isVisible();

        button("Sign out").click();

        assertThat(heading("Sign in to Witnyx")).isVisible();
        assertThat(byName(context.cookies())).doesNotContainKey(WebSecurity.SESSION_COOKIE);
        page.navigate("/services/" + service);
        assertThat(heading("Sign in to Witnyx")).isVisible();
        assertThat(link("shop-api")).hasCount(0);
    }

    private static Map<String, Cookie> byName(List<Cookie> cookies) {
        return cookies.stream().collect(Collectors.toMap(cookie -> cookie.name, cookie -> cookie));
    }
}
