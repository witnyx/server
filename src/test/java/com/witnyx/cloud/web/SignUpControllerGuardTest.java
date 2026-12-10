package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

/** Plan M7: a refusal ends the session only while it still holds the sign-up it refused. */
class SignUpControllerGuardTest {

    private static PendingSignUp offer() {
        return new PendingSignUp("https://idp.example.com", "subject", "dana@example.com", Instant.EPOCH);
    }

    @Test
    void aSessionThatHoldsAnotherSignUpOrNoneStays() {
        MockHttpSession session = new MockHttpSession();
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setSession(session);
        PendingSignUp refused = offer();
        session.setAttribute(PendingSignUp.ATTRIBUTE, offer());

        SignUpController.endIfStill(request, refused);
        session.removeAttribute(PendingSignUp.ATTRIBUTE);
        SignUpController.endIfStill(request, refused);

        assertThat(session.isInvalid()).isFalse();
    }

    @Test
    void aSessionThatHoldsTheRefusedSignUpEnds() {
        MockHttpSession session = new MockHttpSession();
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setSession(session);
        PendingSignUp refused = offer();
        session.setAttribute(PendingSignUp.ATTRIBUTE, refused);

        SignUpController.endIfStill(request, refused);

        assertThat(session.isInvalid()).isTrue();
    }
}
