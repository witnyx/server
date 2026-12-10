package com.witnyx.cloud.web;

import com.witnyx.cloud.summary.SummaryRecipients;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * The signed-in person's own switch for the tenant's monthly summary (plan C5B2, ruling 11 and interface 6), like the
 * alert switch of {@link ServicesController}: {@code PUT} and {@code DELETE /api/v1/summary-subscription}, with no
 * body either way and {@code 204} in answer. {@code GET /api/v1/me} says whether it is on. The owner's
 * {@code summary-recipient-add} writes the same row, so the person may turn off what the owner turned on. Like the
 * alert switch, it writes no evidence.
 */
@RestController
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class SummarySubscriptionController {

    private final SummaryRecipients recipients;

    public SummarySubscriptionController(SummaryRecipients recipients) {
        this.recipients = recipients;
    }

    /**
     * {@code PUT /api/v1/summary-subscription}: the signed-in person gets the monthly summary. Turning it on twice
     * changes nothing.
     *
     * @throws CredentialsExpiredException when the person was erased since the session checked them; answered
     *                                     {@code 401}
     */
    @PutMapping(path = "/api/v1/summary-subscription", produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void subscribe(@AuthenticationPrincipal WebUser user) {
        try {
            recipients.add(user.tenant(), user.actor());
        } catch (IllegalArgumentException e) {
            // the session's tenant exists and is never deleted, so the person is gone
            throw new CredentialsExpiredException("the person no longer exists");
        }
    }

    /**
     * {@code DELETE /api/v1/summary-subscription}: the signed-in person no longer gets the monthly summary. Turning it
     * off twice changes nothing.
     */
    @DeleteMapping(path = "/api/v1/summary-subscription", produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void unsubscribe(@AuthenticationPrincipal WebUser user) {
        recipients.remove(user.tenant(), user.actor());
    }
}
