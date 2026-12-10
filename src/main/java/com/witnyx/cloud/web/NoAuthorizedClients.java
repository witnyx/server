package com.witnyx.cloud.web;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.stereotype.Component;

/**
 * Keeps no authorized client (plan C5A, ruling 8 and amendment A4). Spring Security would keep the provider's
 * access and refresh tokens after a sign-in, in the session or in memory, so that the application could call the
 * provider again. This application never does: after the sign-in it holds only the person and their tenant. As a
 * bean, it also stands in for Spring Boot's in-memory {@link OAuth2AuthorizedClientService}, which then never
 * exists; {@code SignIn} passes it to the sign-in as its repository.
 */
@Component
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class NoAuthorizedClients implements OAuth2AuthorizedClientService, OAuth2AuthorizedClientRepository {

    /** Always null: nothing is kept. */
    @Override
    public <T extends OAuth2AuthorizedClient> T loadAuthorizedClient(String clientRegistrationId,
                                                                     String principalName) {
        return null;
    }

    /** Keeps nothing. */
    @Override
    public void saveAuthorizedClient(OAuth2AuthorizedClient authorizedClient, Authentication principal) {
        // The tokens are dropped here, unread.
    }

    /** Nothing to remove. */
    @Override
    public void removeAuthorizedClient(String clientRegistrationId, String principalName) {
        // Nothing was kept.
    }

    /** Always null: nothing is kept. */
    @Override
    public <T extends OAuth2AuthorizedClient> T loadAuthorizedClient(String clientRegistrationId,
                                                                     Authentication principal,
                                                                     HttpServletRequest request) {
        return null;
    }

    /** Keeps nothing. */
    @Override
    public void saveAuthorizedClient(OAuth2AuthorizedClient authorizedClient, Authentication principal,
                                     HttpServletRequest request, HttpServletResponse response) {
        // The tokens are dropped here, unread.
    }

    /** Nothing to remove. */
    @Override
    public void removeAuthorizedClient(String clientRegistrationId, Authentication principal,
                                       HttpServletRequest request, HttpServletResponse response) {
        // Nothing was kept.
    }
}
