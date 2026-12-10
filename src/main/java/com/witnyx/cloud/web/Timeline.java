package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * {@code GET /api/v1/services/{serviceId}/timeline}: one page of a service's deploys and upload gaps, newest first
 * (plan C5A, interface 4).
 *
 * @param events     the page's events, by seq, highest first
 * @param nextBefore the {@code before} that asks for the next, older page; null on the last page
 */
public record Timeline(List<TimelineEvent> events, @Nullable Long nextBefore) {
}
