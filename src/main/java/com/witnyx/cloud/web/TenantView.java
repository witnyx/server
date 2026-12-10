package com.witnyx.cloud.web;

import java.util.UUID;

/**
 * A tenant in an API answer (plan C5A, interface 3).
 *
 * @param id   the tenant's id
 * @param name the tenant's name, outside text, through {@code TerminalText.safe}
 */
public record TenantView(UUID id, String name) {
}
