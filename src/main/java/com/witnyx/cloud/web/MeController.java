package com.witnyx.cloud.web;

import com.witnyx.cloud.summary.SummaryRecipients;
import com.witnyx.cloud.tenant.Identity;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.core.report.TerminalText;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * {@code GET /api/v1/me}: who is signed in, and in which tenant (plan C5A, interface 3), and whether they get the
 * monthly summary (plan C5B2, ruling 11). The web app asks it first, and a {@code 401} means signed out. Names are
 * outside text, so they pass {@code TerminalText.safe}, as in {@code dossier.json}.
 */
@RestController
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class MeController {

    private final IdentityDirectory identities;
    private final TenantDirectory tenants;
    private final SummaryRecipients summaryRecipients;

    public MeController(IdentityDirectory identities, TenantDirectory tenants, SummaryRecipients summaryRecipients) {
        this.identities = identities;
        this.tenants = tenants;
        this.summaryRecipients = summaryRecipients;
    }

    /**
     * The signed-in person.
     *
     * @throws CredentialsExpiredException when the person was erased since the session checked them; answered
     *                                     {@code 401}, and the next request ends the session
     */
    @GetMapping(path = "/api/v1/me", produces = MediaType.APPLICATION_JSON_VALUE)
    public MeView me(@AuthenticationPrincipal WebUser user) {
        Identity identity = identities.resolve(user.tenant(), user.actor())
                .orElseThrow(() -> new CredentialsExpiredException("the person no longer exists"));
        TenantInfo tenant = tenants.tenant(user.tenant())
                .orElseThrow(() -> new CredentialsExpiredException("the tenant no longer exists"));
        return new MeView(user.identity(), TerminalText.safe(identity.displayName()),
                new TenantView(tenant.id(), TerminalText.safe(tenant.name())),
                summaryRecipients.isRecipient(user.tenant(), user.actor()));
    }
}
