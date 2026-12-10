package com.witnyx.cloud.apikey;

import java.util.UUID;

/**
 * Who an authenticated upload comes from: an active key, the tenant it belongs to and the one service it may
 * upload for (spec section 8).
 *
 * @param keyId     the key's row ID, which the rate limit counts by
 * @param prefix    the key's prefix, which evidence may name; never the key
 * @param tenantId  the key's tenant
 * @param serviceId the key's service
 */
public record ApiKeyPrincipal(UUID keyId, String prefix, UUID tenantId, UUID serviceId) {
}
