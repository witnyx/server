package com.witnyx.cloud.web;

import com.witnyx.cloud.testing.TestOidcProvider;
import com.witnyx.cloud.testing.TestOidcProvider.Mode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The sign-in with no UserInfo address (plan C5A, amendment A7 and R4): the set-up the owner's guide tries first.
 * The email address and whether it is verified come from the ID token alone.
 */
@ExtendWith(OutputCaptureExtension.class)
class SignInWithoutUserInfoTest extends WebTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Autowired
    WebProperties properties;

    @DynamicPropertySource
    static void noUserInfo(DynamicPropertyRegistry registry) {
        registry.add(TestOidcProvider.USER_INFO_URI_SETTING, () -> "");
    }

    @Test
    void theVerifiedEmailInTheIdTokenAloneLinksThePerson() {
        UUID tenant = newTenant().id();
        String email = newEmail();
        UUID identity = newPerson(tenant, email);

        WebSession session = signIn(newSubject(), email);

        assertThat(properties.oidc().userInfoUri()).isNull();
        assertThat(session.landing()).isEqualTo(URI.create("/"));
        assertThat(JSON.readTree(session.get("/api/v1/me").body()).get("identity").asString())
                .isEqualTo(identity.toString());
    }

    /** Without the address, UserInfo is never read: an email address only there links no one. */
    @Test
    void anEmailOnlyInUserInfoLinksNoOne(CapturedOutput output) {
        String email = newEmail();
        newPerson(newTenant().id(), email);

        PROVIDER.signInAs(newSubject(), email, true, "Provider Name", Mode.EMAIL_ONLY_IN_USER_INFO);
        WebSession session = WebSession.signIn(port, PROVIDER);

        assertThat(session.landing()).isEqualTo(URI.create("/?signin=not-invited"));
        assertThat(output).contains("web sign-in refused: not invited");
    }

    @Test
    void anUnverifiedEmailInTheIdTokenLinksNoOne(CapturedOutput output) {
        String email = newEmail();
        newPerson(newTenant().id(), email);

        PROVIDER.signInAs(newSubject(), email, false, "Provider Name");
        WebSession session = WebSession.signIn(port, PROVIDER);

        assertThat(session.landing()).isEqualTo(URI.create("/?signin=not-invited"));
        assertThat(output).contains("web sign-in refused: email not verified");
    }
}
