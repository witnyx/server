package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;

/**
 * The body of {@code POST /api/v1/signup} (plan M7, interface M7-3). A version is the one the page showed beside its
 * box, sent only when the person ticked that box.
 *
 * @param workspaceName the new workspace's name: 1 to 200 characters, not blank, without control characters
 * @param displayName   the person's name, by the same rule
 * @param termsVersion  the beta terms' version the person accepted; null when not ticked
 * @param dpaVersion    the processing agreement's version the person accepted; null when not ticked
 */
public record NewWorkspace(String workspaceName, String displayName, @Nullable String termsVersion,
                           @Nullable String dpaVersion) {
}
