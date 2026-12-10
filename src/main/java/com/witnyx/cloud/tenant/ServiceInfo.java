package com.witnyx.cloud.tenant;

import java.time.Instant;
import java.util.UUID;

/** A tenant's service: what its CI deploys and uploads for (spec section 5). */
public record ServiceInfo(UUID id, UUID tenantId, String name, Instant createdAt) {
}
