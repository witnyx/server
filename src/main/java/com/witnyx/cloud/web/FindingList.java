package com.witnyx.cloud.web;

import java.util.List;

/**
 * {@code GET /api/v1/findings}: the tenant's findings that the filters select, newest opened first (plan C5A,
 * interface 4).
 *
 * @param findings the findings
 */
public record FindingList(List<FindingSummary> findings) {
}
