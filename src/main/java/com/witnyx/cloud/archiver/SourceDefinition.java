package com.witnyx.cloud.archiver;

import com.witnyx.cloud.feeds.FeedFetcher;

import java.net.URI;
import java.util.regex.Pattern;

/**
 * One source the archiver snapshots (spec section 6.3, ruling 2). Adding a source is a configuration change.
 *
 * @param id           1 to 40 of {@code [a-z0-9-]}; the {@code source} value in evidence
 * @param url          what is fetched; the production fetcher accepts only {@code https} (ruling 14)
 * @param maxBytes     the byte cap for the body, from 1 to {@link FeedFetcher#MAX_CAP}
 * @param itemsPointer an RFC 6901 JSON Pointer to the array of items; {@code ""} is the whole document
 * @param minItems     the fewest items a valid snapshot has, at least 1
 */
public record SourceDefinition(String id, URI url, long maxBytes, String itemsPointer, int minItems) {

    private static final Pattern ID = Pattern.compile("[a-z0-9-]{1,40}");

    public SourceDefinition {
        if (id == null || !ID.matcher(id).matches()) {
            throw new IllegalArgumentException("witnyx.archiver.sources: id must match [a-z0-9-]{1,40}");
        }
        if (url == null) {
            throw new IllegalArgumentException("witnyx.archiver.sources: url is required");
        }
        if (maxBytes < 1 || maxBytes > FeedFetcher.MAX_CAP) {
            throw new IllegalArgumentException(
                    "witnyx.archiver.sources: max-bytes must be between 1 and " + FeedFetcher.MAX_CAP);
        }
        SnapshotValidator.referenceTokens(itemsPointer);
        if (minItems < 1) {
            throw new IllegalArgumentException("witnyx.archiver.sources: min-items must be at least 1");
        }
    }
}
