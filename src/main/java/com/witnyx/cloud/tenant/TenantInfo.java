package com.witnyx.cloud.tenant;

import java.time.Instant;
import java.util.UUID;

/** A tenant and the ID of its evidence chain (ruling 7). */
public record TenantInfo(UUID id, String name, long evidenceChainId, Instant createdAt) {
}
