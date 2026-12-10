package com.witnyx.cloud.web;

import java.util.List;

/**
 * {@code GET /api/v1/services/{serviceId}/keys}: a service's upload keys, active and revoked, newest first (plan C5A,
 * interface 4).
 *
 * @param keys the keys
 */
public record KeyList(List<KeyView> keys) {
}
