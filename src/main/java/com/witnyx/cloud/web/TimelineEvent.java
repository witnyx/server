package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;

import java.time.Instant;

/**
 * One entry of a service's timeline (plan C5A, interface 4): exactly one of {@code deploy} and {@code gap} is set.
 *
 * @param seq        the entry's seq in the tenant chain
 * @param recordedAt the entry's {@code recordedAt}, the service's own time
 * @param kind       {@code deploy} (a {@code deploy} entry, whose event is {@code deploy} or {@code release}) or
 *                   {@code upload_gap} (an {@code upload_gap_reported} entry)
 * @param deploy     the upload, for {@code deploy}; otherwise null
 * @param gap        the failed upload, for {@code upload_gap}; otherwise null
 */
public record TimelineEvent(long seq, Instant recordedAt, String kind, @Nullable DeployView deploy,
                            @Nullable GapView gap) {
}
