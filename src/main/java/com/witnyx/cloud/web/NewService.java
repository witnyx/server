package com.witnyx.cloud.web;

/**
 * The body of {@code POST /api/v1/services} (plan C5A, interface 4).
 *
 * @param name the new service's name: {@code ^[a-z0-9][a-z0-9-]{0,62}$}, not yet used in the tenant
 */
public record NewService(String name) {
}
