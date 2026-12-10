package com.witnyx.cloud.web;

import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

/**
 * A service's upload keys in the web app (plan C5A, ruling 15 and interface 4): list them, make one and revoke one,
 * in the session's tenant only. A service of another tenant answers {@code 404}, as one that does not exist. Making
 * or revoking a key writes no evidence, as with the admin commands. The key itself appears in the one answer that
 * makes it, with {@code Cache-Control: no-store}; nothing here logs it.
 */
@RestController
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class KeysController {

    /** The keys of one service. */
    static final String PATH = "/api/v1/services/{serviceId}/keys";

    private final ApiKeys keys;

    public KeysController(ApiKeys keys) {
        this.keys = keys;
    }

    /** The service's active keys and its 50 most recently revoked ones, newest first. */
    @GetMapping(path = PATH, produces = MediaType.APPLICATION_JSON_VALUE)
    public KeyList list(@AuthenticationPrincipal WebUser user, @PathVariable UUID serviceId) {
        try {
            return new KeyList(keys.list(user.tenant(), serviceId).stream().map(KeyView::of).toList());
        } catch (IllegalArgumentException unknownService) {
            throw ApiException.notFound();
        }
    }

    /**
     * Makes a key for the service and answers it once. {@code Cache-Control: no-store} is set here rather than left
     * to Spring Security's default, which holds it too: this answer is the one that carries a secret. A service at
     * its active-key limit, or a tenant at its daily one, gets {@code 409 limit_reached}.
     */
    @PostMapping(path = PATH, produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.CREATED)
    public NewKeyView create(@AuthenticationPrincipal WebUser user, @PathVariable UUID serviceId,
                             HttpServletResponse response) {
        NewApiKey key;
        try {
            key = keys.create(user.tenant(), serviceId);
        } catch (IllegalArgumentException unknownService) {
            throw ApiException.notFound();
        }
        response.setHeader(HttpHeaders.CACHE_CONTROL, CacheControl.noStore().getHeaderValue());
        return new NewKeyView(key.prefix(), key.key(), key.createdAt());
    }

    /** Revokes the service's active key with that prefix; {@code 404} when the service has none. */
    @DeleteMapping(path = PATH + "/{prefix}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@AuthenticationPrincipal WebUser user, @PathVariable UUID serviceId,
                       @PathVariable String prefix) {
        if (!keys.revoke(user.tenant(), serviceId, prefix)) {
            throw ApiException.notFound();
        }
    }
}
