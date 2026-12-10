package com.witnyx.cloud.web;

import java.util.UUID;

/**
 * {@code GET /api/v1/me}: the signed-in person (plan C5A, interface 3 and amendment A33; plan C5B2, interface 6). No
 * email address.
 *
 * @param identity       the person's id; evidence names them {@code user:<identity>}
 * @param displayName    the person's name, outside text, through {@code TerminalText.safe}
 * @param tenant         the person's tenant
 * @param monthlySummary whether the person gets the tenant's monthly summary by email (plan C5B2, ruling 11)
 */
public record MeView(UUID identity, String displayName, TenantView tenant, boolean monthlySummary) {
}
