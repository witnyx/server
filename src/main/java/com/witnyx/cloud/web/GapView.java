package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;

import java.time.Instant;

/**
 * One upload that failed in the customer's CI, as a later upload reported it (plan C5A, interface 4 and amendment
 * A12). Every member is outside text, reported by customer, through {@code TerminalText.safe}.
 *
 * @param environment the environment
 * @param event       {@code deploy} or {@code release}
 * @param commit      the commit, or null
 * @param failedAt    when the CI says the upload failed, or null
 * @param reason      the reason the CI gave ({@code network}, {@code timeout}, {@code http_status},
 *                    {@code rate_limited}, {@code rejected} or {@code other}), or null
 */
public record GapView(String environment, String event, @Nullable String commit, @Nullable Instant failedAt,
                      @Nullable String reason) {
}
