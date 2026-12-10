package com.witnyx.cloud.web;

import java.util.List;

/**
 * {@code GET /api/v1/services}: the tenant's services (plan C5A, interface 4).
 *
 * @param services every service of the tenant, ordered by name
 */
public record ServiceList(List<ServiceSummary> services) {
}
